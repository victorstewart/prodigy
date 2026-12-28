#pragma once

// How machines leave a cluster whose operator lists them: the cluster first
// moves what they run elsewhere (prodigy/machine.leave.h), and only then are
// they removed and wiped. Mothership keeps asking until they are empty.

#include <prodigy/machine.leave.h>
#include <prodigy/mothership/mothership.cluster.reconcile.h>
#include <prodigy/version.h>

#include <cstring>

enum class MothershipMachineLeaveMode : uint8_t {
  whenEmpty,
  now,
  // Also when a database loses its majority.
  acceptDataLoss
};

struct MothershipMachineLeaveOptions {
  static constexpr uint32_t defaultWaitSeconds = 1800;
  static constexpr uint32_t maxWaitSeconds = 86'400;

  MothershipMachineLeaveMode mode = MothershipMachineLeaveMode::whenEmpty;
  uint32_t waitSeconds = defaultWaitSeconds;
};

// At most one of --wait=seconds, --now and --accept-data-loss.
static inline bool mothershipParseMachineLeaveOptions(int argc, char *argv[], MothershipMachineLeaveOptions& options)
{
  options = {};
  if (argc == 0) return true;
  if (argc != 1 || argv[0] == nullptr) return false;
  if (std::strcmp(argv[0], "--now") == 0)
  {
    options.mode = MothershipMachineLeaveMode::now;
    return true;
  }
  if (std::strcmp(argv[0], "--accept-data-loss") == 0)
  {
    options.mode = MothershipMachineLeaveMode::acceptDataLoss;
    return true;
  }
  if (std::strncmp(argv[0], "--wait=", 7) != 0) return false;
  uint32_t seconds = 0;
  for (const char *digit = argv[0] + 7; *digit != '\0'; ++digit)
  {
    if (*digit < '0' || *digit > '9') return false;
    seconds = seconds * 10 + uint32_t(*digit - '0');
    if (seconds > MothershipMachineLeaveOptions::maxWaitSeconds) return false;
  }
  options.waitSeconds = seconds;
  return seconds > 0;
}

static inline bool mothershipMasterMovesWorkOffMachines(const ClusterStatusReport& report)
{
  for (const MachineStatusReport& machine : report.machineReports)
  {
    if (!machine.currentMaster || machine.runningProdigyVersion.empty()) continue;
    uint64_t version = 0;
    for (uint64_t index = 0; index < machine.runningProdigyVersion.size(); ++index)
    {
      const uint8_t digit = machine.runningProdigyVersion.data()[index];
      if (digit < '0' || digit > '9' || version > 1'000'000) return false;
      version = version * 10 + uint64_t(digit - '0');
    }
    return version >= ProdigyMachineLeaveMinimumVersion;
  }
  return false;
}

static inline ProdigyMachinesLeave mothershipMachinesLeaving(uint128_t clusterUUID, const AddMachines& request)
{
  ProdigyMachinesLeave leaving = {};
  leaving.clusterUUID = clusterUUID;
  for (const ClusterMachine& machine : request.removedMachines)
    if (machine.uuid != 0) leaving.machines.emplace_back().machineUUID = machine.uuid;
  return leaving;
}

// A cluster refuses an even number of Brains when one joins, so a Brain that
// replaces another joins in the request that removes it.
static inline bool mothershipMachinesMayJoinFirst(const ClusterTopology& topology, const AddMachines& request)
{
  if (request.adoptedMachines.empty() || request.removedMachines.empty()) return false;
  uint32_t joining = 0;
  for (const ClusterMachine& machine : request.adoptedMachines) joining += machine.isBrain;
  return joining == 0 || clusterTopologyBrainCountSatisfiesQuorum(clusterTopologyBrainCount(topology) + joining);
}

static inline String mothershipDescribeLeavingMachines(const ProdigyMachinesLeave& reply)
{
  String text = {};
  for (const ProdigyLeavingMachine& machine : reply.machines)
  {
    if (machine.state != ProdigyMachineLeaveState::busy && machine.state != ProdigyMachineLeaveState::noRoom) continue;
    if (!text.empty()) text.append("; "_ctv);
    String uuid = {};
    uuid.assignItoh(machine.machineUUID);
    text.snprintf_add<"machine {} still runs {itoa} containers"_ctv>(uuid, uint64_t(machine.containers));
    if (machine.reason.empty()) continue;
    text.append(": "_ctv);
    text.append(machine.reason);
  }
  return text;
}

// Asks until the machines can go, and otherwise keeps them all. With
// roomComesLater, machines join in the request that removes these, so what
// finds no room now is started there: it stops for a moment, but a machine
// that nothing else can move from does not hold its own replacement up.
template <typename Ask, typename Say, typename Now, typename Sleep>
static inline bool mothershipEmptyMachines(ProdigyMachinesLeave request, uint32_t waitSeconds, bool roomComesLater, Ask&& ask, Say&& say,
                                           Now&& nowMs, Sleep&& sleepMs, String& failure, bool allowNow = true)
{
  constexpr int64_t pollMs = 2'000;
  // Nothing moved for this long, so nothing more will.
  constexpr int64_t stillMs = 20'000;
  const int64_t deadlineMs = nowMs() + int64_t(waitSeconds) * 1000;
  request.action = ProdigyMachineLeaveAction::drain;
  String told = {}, open = {};
  int64_t openSinceMs = nowMs();
  while (nowMs() < deadlineMs)
  {
    ProdigyMachinesLeave reply = {};
    String now = {}, askFailure = {};
    bool busy = true, waitsForRoom = false;
    if (ask(request, reply, askFailure) && prodigyMachinesLeaveReplyValid(request, reply))
    {
      busy = false;
      for (const ProdigyLeavingMachine& machine : reply.machines)
      {
        busy = busy || machine.state == ProdigyMachineLeaveState::busy;
        waitsForRoom = waitsForRoom || machine.state == ProdigyMachineLeaveState::noRoom;
      }
      now = mothershipDescribeLeavingMachines(reply);
    }
    else
    {
      // The master may be changing, also because it leaves itself.
      now.assign("the cluster does not answer: "_ctv);
      now.append(askFailure.empty() ? String("invalid answer"_ctv) : askFailure);
    }
    if (nowMs() >= deadlineMs)
    {
      if (open.empty()) open.assign("the cluster did not answer in time"_ctv);
      break;
    }
    if (!busy && !waitsForRoom) return true;
    if (!now.equals(open))
    {
      open = now;
      openSinceMs = nowMs();
    }
    if (!busy && roomComesLater && nowMs() - openSinceMs >= stillMs)
    {
      say(String("what still runs on the machines that leave starts again on those that join"_ctv));
      return true;
    }
    if (!open.equals(told))
    {
      told = open;
      say(told);
    }
    const int64_t leftMs = deadlineMs - nowMs();
    if (leftMs > 0) sleepMs(std::min(pollMs, leftMs));
  }

  // Without this they would take work again a minute later.
  request.action = ProdigyMachineLeaveAction::keep;
  ProdigyMachinesLeave kept = {};
  String keepFailure = {};
  (void)ask(request, kept, keepFailure);
  failure.snprintf<"no machine was removed, because they were not empty after {itoa} s: {}. Repeat the command to wait longer or add a machine for the work"_ctv>(
      uint64_t(waitSeconds), open);
  if (allowNow) failure.append(". To remove them at once use --now"_ctv);
  return false;
}
