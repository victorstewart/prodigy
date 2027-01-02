#pragma once

#include <algorithm>
#include <prodigy/machine.retire.h>
#include <prodigy/mothership/mothership.machine.leave.h>

struct MothershipRetireOptions {
  RetireMachineTypeAction action = RetireMachineTypeAction::begin;
  uint32_t waitSeconds = 7200; // Installing bare metal alone can take an hour.
};

static inline bool mothershipParseRetireOptions(int argc, char *argv[], MothershipRetireOptions& options)
{
  options = {};
  if (argc < 2 || !argv[1] || !argv[1][0] || std::strlen(argv[1]) > GrowMachines::schemaLimit ||
      std::strncmp(argv[1], "--", 2) == 0) return false;
  bool wait = false;
  for (int i = 2; i < argc; ++i)
  {
    if (!argv[i]) return false;
    if (!std::strcmp(argv[i], "--cancel") && argc == 3) options.action = RetireMachineTypeAction::cancel;
    else if (!std::strcmp(argv[i], "--check") && options.action == RetireMachineTypeAction::begin)
      options.action = RetireMachineTypeAction::check;
    else
    {
      MothershipMachineLeaveOptions leave = {};
      if (wait || !mothershipParseMachineLeaveOptions(1, argv + i, leave) ||
          leave.mode != MothershipMachineLeaveMode::whenEmpty) return false;
      options.waitSeconds = leave.waitSeconds;
      wait = true;
    }
  }
  return true;
}

// The master empties the worker only while its type is marked, so that step is
// one of the retirement. It can keep the worker at any time.
template <typename Send>
static inline bool mothershipSendRetirementDrain(const String& schema, const ProdigyMachinesLeave& question, Send&& send)
{
  if (question.action != ProdigyMachineLeaveAction::drain) return send(MothershipTopic::drainMachines, question);
  RetireMachineType step = {};
  step.clusterUUID = question.clusterUUID;
  step.schema = schema;
  step.action = RetireMachineTypeAction::drain;
  step.machineUUID = question.machines.front().machineUUID;
  return send(MothershipTopic::retireMachineType, step);
}

// The master owns the plan. Ask again after every order and immediately
// before removing an emptied worker, even if the same master still answers.
template <typename Ask, typename Membership, typename Say, typename Now, typename Sleep>
static inline bool mothershipRetireMachineType(uint128_t clusterUUID, const char *schema, MothershipRetireOptions options,
                                               Ask&& ask, Membership&& membership, Say&& say, Now&& nowMs, Sleep&& sleepMs, String& failure)
{
  using Action = RetireMachineTypeAction;
  const int64_t deadline = nowMs() + int64_t(options.waitSeconds) * 1000;
  RetireMachineType request = {}, reply = {};
  request.clusterUUID = clusterUUID;
  request.schema.assign(schema);
  // The plan and the reason to wait that were printed last.
  String planned = {}, waitingFor = {};
  auto query = [&](Action action) {
    request.action = action;
    reply = {};
    if (!ask(MothershipTopic::retireMachineType, request, reply, failure))
    {
      // requestTopicRoundTrip also returns false for an explicit refusal.
      if (!reply.success && !reply.plan.empty() && prodigyRetireMachineTypeReplyValid(request, reply)) say(reply.plan);
      return false;
    }
    if (!prodigyRetireMachineTypeReplyValid(request, reply))
    {
      failure.assign("invalid retireMachineType response"_ctv);
      return false;
    }
    if (!reply.plan.empty() && (action == Action::check || !reply.success)) say(reply.plan);
    if (reply.success && action == Action::check) (reply.waiting ? waitingFor : planned) = reply.plan;
    if (!reply.success) failure = reply.failure;
    return reply.success;
  };
  if (options.action == Action::cancel) return query(Action::cancel);
  if (!query(Action::check)) return false;
  if (options.action == Action::check) return true;
  if (!query(Action::begin)) return false;

  // The master waits for something that passes. Say once for what.
  auto wait = [&](String reason) {
    if (reason.empty()) reason.assign("waiting for replacement machines to be ready"_ctv);
    if (!waitingFor.equals(reason)) say(reason);
    waitingFor = reason;
    failure.clear();
    sleepMs(2000);
  };
  while (nowMs() < deadline)
  {
    if (!query(Action::next)) return false;
    if (reply.done) return true;
    if (nowMs() >= deadline) break;
    if (reply.waiting)
    {
      wait(reply.plan);
      continue;
    }
    // Print the plan before the first step, and before every order that
    // follows another plan than the one printed last.
    if (!reply.plan.equals(planned) && (planned.empty() || !reply.growth.empty()))
    {
      planned = reply.plan;
      say(planned);
    }
    if (!reply.growth.empty())
    {
      waitingFor.clear();
      // Order the whole plan before asking again. A part of it would be filled
      // in another way, and the next plan could then need more machines.
      for (const GrowMachines& target : reply.growth)
      {
        GrowMachines grown = {};
        if (!ask(MothershipTopic::growMachines, target, grown, failure)) return false;
        if (!prodigyGrowMachinesResponseValid(target, grown))
        {
          failure.assign("invalid growMachines response"_ctv);
          return false;
        }
        if (!grown.success)
        {
          failure = grown.failure;
          return false;
        }
        String progress = {};
        progress.snprintf<"{} ordered {itoa} machines"_ctv>(target.schema, uint64_t(grown.ordered));
        say(progress);
      }
      sleepMs(2000);
      continue;
    }

    const uint128_t uuid = reply.machineUUID;
    ProdigyMachinesLeave leaving = {};
    leaving.clusterUUID = clusterUUID;
    leaving.machines.emplace_back().machineUUID = uuid;
    bool empty = false;
    auto drain = [&](const ProdigyMachinesLeave& question, ProdigyMachinesLeave& answer, String& error) {
      if (!ask(MothershipTopic::drainMachines, question, answer, error)) return false;
      // Ordinary membership changes also allow down and unknown machines.
      // Retirement requires positive confirmation from this drain.
      empty = answer.success && prodigyMachinesLeaveReplyValid(question, answer) &&
              answer.machines[0].state == ProdigyMachineLeaveState::empty && !answer.machines[0].containers;
      if (!answer.success) failure = answer.failure;
      return true;
    };
    const int64_t remaining = deadline - nowMs();
    if (remaining <= 0) break;
    String timeout = {};
    if (!mothershipEmptyMachines(leaving, uint32_t((remaining + 999) / 1000), false, drain, say, nowMs, sleepMs, timeout)) break;
    if (!empty)
    {
      if (!failure.empty()) return false;
      // Its Neuron can be disconnected for a moment. A worker that is down is
      // never removed.
      wait("waiting for the worker to confirm that it is empty"_ctv);
      continue;
    }

    AddMachines current = {}, remove = {}, removed = {};
    if (!membership(AddMachines {}, current, failure)) return false;
    remove.clusterUUID = clusterUUID;
    if (current.hasTopology)
      for (const ClusterMachine& machine : current.topology.machines)
        if (machine.uuid == uuid && !machine.isBrain && machine.source == ClusterMachineSource::adopted &&
            machine.cloud.schema.equals(request.schema)) remove.removedMachines.push_back(machine);
    if (remove.removedMachines.size() != 1)
    {
      failure.assign("the retiring worker no longer matches the topology"_ctv);
      return false;
    }
    if (!query(Action::next)) return false;
    // The next round finds the same worker and renews its lease.
    if (reply.waiting)
    {
      wait(reply.plan);
      continue;
    }
    if (reply.machineUUID != uuid || reply.done || !reply.growth.empty())
    {
      failure.assign("retirement plan changed during drain, repeat the command"_ctv);
      return false;
    }
    if (nowMs() >= deadline) break;
    if (!membership(remove, removed, failure))
    {
      if (!removed.isProgress) return false;
      wait(removed.failure);
      continue;
    }
    waitingFor.clear();
    if (!removed.hasTopology || std::any_of(removed.topology.machines.begin(), removed.topology.machines.end(),
                                            [&](const ClusterMachine& machine) { return machine.uuid == uuid; }))
    {
      failure.assign("the cluster did not confirm the worker left, repeat the command"_ctv);
      return false;
    }
    String id = {}, line = {};
    id.assignItoh(uuid);
    line.snprintf<"adopted machine {} left the cluster and was kept at the provider"_ctv>(id);
    say(line);
  }
  failure.assign("retirement timed out, repeat the command to resume or use --cancel to clear the mark"_ctv);
  return false;
}
