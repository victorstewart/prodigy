#pragma once

// MothershipTopic::drainMachines: machines are about to leave the cluster for
// good. Mothership repeats the request until each of them is empty, and only
// then removes them. The request is the whole state: a new master learns it
// from the next one, and machines that are not named again go back to work.

#include <prodigy/types.h>

enum class ProdigyMachineLeaveAction : uint8_t {
  // Empty these machines and place nothing new on them.
  drain = 0,
  // They stay after all.
  keep = 1,
  // The operator removes them at once, whatever is lost with them.
  abandon = 2
};

enum class ProdigyMachineLeaveState : uint8_t {
  // It still runs something, or is not ready to say.
  busy = 0,
  // Nothing on it would be lost or interrupted.
  empty = 1,
  // It does not serve, so there is nothing to move off it.
  down = 2,
  // The cluster has no such machine.
  unknown = 3,
  // What it still runs can move, but no other machine has room for it.
  noRoom = 4
};

struct ProdigyLeavingMachine {
  static constexpr uint32_t reasonLimit = 512;

  uint128_t machineUUID = 0;
  ProdigyMachineLeaveState state = ProdigyMachineLeaveState::busy;
  uint32_t containers = 0;
  String reason; // what it waits for, or empty
};

template <typename S>
static void serialize(S&& serializer, ProdigyLeavingMachine& machine)
{
  serializer.value16b(machine.machineUUID);
  serializer.value1b(machine.state);
  serializer.value4b(machine.containers);
  serializer.text1b(machine.reason, ProdigyLeavingMachine::reasonLimit);
}

// One shared payload for request and reply.
struct ProdigyMachinesLeave {
  static constexpr uint32_t machineLimit = 256;
  static constexpr uint32_t failureLimit = 1024;
  static constexpr uint32_t maximumRequestBytes = 16 * 1024;
  // How long a machine is kept free without another request.
  static constexpr int64_t leaseMs = 60'000;

  uint128_t clusterUUID = 0;
  ProdigyMachineLeaveAction action = ProdigyMachineLeaveAction::drain;
  Vector<ProdigyLeavingMachine> machines; // a request sets only machineUUID
  bool success = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, ProdigyMachinesLeave& leave)
{
  serializer.value16b(leave.clusterUUID);
  serializer.value1b(leave.action);
  serializer.container(leave.machines, ProdigyMachinesLeave::machineLimit,
                       [](auto& nested, ProdigyLeavingMachine& machine) { nested.object(machine); });
  serializer.value1b(leave.success);
  serializer.text1b(leave.failure, ProdigyMachinesLeave::failureLimit);
}

static inline bool prodigyMachinesLeaveRequestValid(const ProdigyMachinesLeave& request)
{
  if (request.clusterUUID == 0 || request.action > ProdigyMachineLeaveAction::abandon || request.machines.empty() ||
      request.success || !request.failure.empty()) return false;
  bytell_hash_set<uint128_t> seen;
  for (const ProdigyLeavingMachine& machine : request.machines)
    if (machine.machineUUID == 0 || machine.state != ProdigyMachineLeaveState::busy || machine.containers != 0 ||
        !machine.reason.empty() || !seen.insert(machine.machineUUID).second) return false;
  return true;
}

static inline bool prodigyMachinesLeaveReplyValid(const ProdigyMachinesLeave& request, const ProdigyMachinesLeave& reply)
{
  if (reply.clusterUUID != request.clusterUUID || reply.action != request.action || reply.success != reply.failure.empty()) return false;
  if (!reply.success) return true;
  if (reply.machines.size() != request.machines.size()) return false;
  for (uint32_t index = 0; index < request.machines.size(); ++index)
    if (reply.machines[index].machineUUID != request.machines[index].machineUUID ||
        reply.machines[index].state > ProdigyMachineLeaveState::noRoom) return false;
  return true;
}
