#pragma once

// The master's part of MothershipTopic::drainMachines. A machine that leaves
// stays in service and only takes nothing new; what it runs moves off it by the
// same drain that an OS update uses. Nothing here is durable: Mothership asks
// again every few seconds, and a machine it no longer names goes back to work.

#include <prodigy/brain/brain.h>
#include <prodigy/machine.leave.h>

struct BrainMachineLeave {

  Brain& brain;

  void answer(const ProdigyMachinesLeave& request, ProdigyMachinesLeave& reply)
  {
    reply = {};
    reply.clusterUUID = request.clusterUUID;
    reply.action = request.action;
    if (request.clusterUUID != brain.brainConfig.clusterUUID) reply.failure.assign("drainMachines names another cluster"_ctv);
    else if (!brain.isActiveMaster()) reply.failure.assign("no master leads the cluster yet"_ctv);
    if (!reply.failure.empty()) return;

    const int64_t nowMs = Time::msSinceBoot();
    bool released = false;
    for (const ProdigyLeavingMachine& named : request.machines)
    {
      Machine *machine = brain.findMachineByUUID(named.machineUUID);
      if (machine == nullptr) continue;
      if (request.action == ProdigyMachineLeaveAction::keep)
      {
        released = keep(*machine) || released;
        continue;
      }
      // Marked together, so that none of them takes what another one loses.
      machine->leavingUntilMs = nowMs + ProdigyMachinesLeave::leaseMs;
      machine->leavesWithLoss = request.action == ProdigyMachineLeaveAction::abandon;
    }
    for (const ProdigyLeavingMachine& named : request.machines)
    {
      ProdigyLeavingMachine& entry = reply.machines.emplace_back();
      entry.machineUUID = named.machineUUID;
      if (request.action == ProdigyMachineLeaveAction::drain) advance(entry, reply);
      else if (brain.findMachineByUUID(named.machineUUID) == nullptr) entry.state = ProdigyMachineLeaveState::unknown;
      // The caller asks only that they are kept, or that nothing is waited for.
      else entry.state = ProdigyMachineLeaveState::empty;
    }
    reply.success = true;
    if (request.action != ProdigyMachineLeaveAction::keep) brain.armLeavingMachinesRecheck();
    if (released) brain.retryManagedDeploymentSupply();
  }

  // The same for one machine that Prodigy itself gives back
  // (prodigy/brain/machine.replace.h).
  void empty(Machine& machine, ProdigyLeavingMachine& entry)
  {
    machine.leavingUntilMs = Time::msSinceBoot() + ProdigyMachinesLeave::leaseMs;
    entry = {};
    entry.machineUUID = machine.uuid;
    advance(entry, {});
    brain.armLeavingMachinesRecheck();
  }

  // Ends every lease that ran out. True while any is left.
  bool recheck(void)
  {
    const int64_t nowMs = Time::msSinceBoot();
    bool released = false, left = false;
    for (Machine *machine : brain.machines)
    {
      if (machine == nullptr) continue;
      // Mothership stops asking once it has sent the removal, which can wait
      // for the machines that join in the same request. A new master was never
      // asked.
      if (machine->leavingUntilMs <= nowMs && brain.machineBeingRemoved(machine->uuid)) machine->leavingUntilMs = nowMs + ProdigyMachinesLeave::leaseMs;
      if (machine->leavingUntilMs == 0) continue;
      if (machine->leavingUntilMs > nowMs) left = true;
      else released = keep(*machine) || released;
    }
    // What found no room meanwhile has it again.
    if (released && brain.isActiveMaster()) brain.retryManagedDeploymentSupply();
    return left;
  }

  // Why these machines may not leave together, or empty: each shard group that
  // loses a member keeps a healthy majority elsewhere. A store without one could
  // lose writes that it acknowledged.
  String removalRefusal(const Vector<Machine *>& leaving) const
  {
    String refusal = {};
    bytell_hash_set<const Machine *> gone;
    for (const Machine *machine : leaving)
      if (machine != nullptr && !machine->leavesWithLoss) gone.insert(machine);
    if (gone.empty()) return refusal;
    for (const Machine *machine : leaving)
      if (machine != nullptr) gone.insert(machine);

    for (const auto& [uuid, member] : brain.containers)
    {
      (void)uuid;
      if (member == nullptr || !gone.contains(member->machine) || member->machine->leavesWithLoss ||
          !ApplicationDeployment::statefulMemberLive(member)) continue;
      auto owner = brain.deployments.find(member->deploymentID);
      if (owner == brain.deployments.end() || owner->second == nullptr || !owner->second->plan.isStateful) continue;
      const uint16_t applicationID = owner->second->plan.config.applicationID;
      uint32_t whole = 0;
      bytell_hash_set<const ContainerView *> seen;
      for (const auto& [deploymentID, deployment] : brain.deployments)
      {
        (void)deploymentID;
        if (deployment == nullptr || !deployment->plan.isStateful || deployment->plan.config.applicationID != applicationID) continue;
        deployment->containersByShardGroup.forEntries(member->shardGroup, [&](const ContainerView *other) {
          if (other == nullptr || other == member || gone.contains(other->machine) || !seen.insert(other).second) return;
          if (other->state == ContainerState::healthy && other->runtimeReady && !other->processLost && !other->recoveryHeld &&
              !brain.statefulReseedRequired(other)) ++whole;
        });
      }
      if (whole * 2 > statefulShardGroupReplicaCount) continue;
      refusal.snprintf<"{} shard group {itoa} would keep {itoa} of {itoa} healthy copies, no majority, so it could lose data. Remove fewer machines at once, or wait until its copies elsewhere are healthy. If these machines are lost for good, repeat the command with --accept-data-loss"_ctv>(
          brain.operatorApplicationName(applicationID), uint64_t(member->shardGroup), uint64_t(whole), uint64_t(statefulShardGroupReplicaCount));
      return refusal;
    }
    return refusal;
  }

  // The store that cannot leave this machine, or empty. A change of its cores
  // gave it a serving record, and with one a member moves only in a store that
  // all members write, without GPUs. A new version starts without a record.
  String storeThatStays(const Machine *machine) const
  {
    String reason = {};
    for (const auto& [uuid, member] : brain.containers)
    {
      (void)uuid;
      if (member == nullptr || member->machine != machine || !ApplicationDeployment::statefulMemberLive(member)) continue;
      const auto owner = brain.deployments.find(member->deploymentID);
      if (owner == brain.deployments.end() || owner->second == nullptr || owner->second->statefulRefusalMovesMember() ||
          !owner->second->plan.isStateful || !brain.statefulMembersLeaveByRelocation(owner->second->plan)) continue;
      reason.snprintf<"{} has a single writer or GPUs, so no member can leave a machine since its last change of CPU cores. Deploy a new version of it to end that"_ctv>(
          brain.operatorApplicationName(owner->second->plan.config.applicationID));
      break;
    }
    return reason;
  }

private:

  static bool keep(Machine& machine)
  {
    machine.leavesWithLoss = false;
    return std::exchange(machine.leavingUntilMs, 0) != 0;
  }

  static void say(ProdigyLeavingMachine& entry, const String& reason)
  {
    entry.reason.assign(reason.substr(0, std::min<uint64_t>(reason.size(), ProdigyLeavingMachine::reasonLimit), Copy::yes));
  }

  uint32_t processesLeft(const Machine *machine) const
  {
    uint32_t left = 0;
    for (const auto& [uuid, member] : brain.containers)
    {
      (void)uuid;
      if (Brain::containerReferencesMachine(member, machine) && !member->processLost &&
          member->state != ContainerState::destroyed && member->state != ContainerState::none) ++left;
    }
    return left;
  }

  static bool lost(const Machine *machine)
  {
    switch (machine->state)
    {
      case MachineState::missing:
      case MachineState::unresponsive:
      case MachineState::hardwareFailure:
      case MachineState::unreachable:
      case MachineState::decommissioning: return true;
      default: return false;
    }
  }

  // An attempt runs once and never moves.
  bool runsTask(const Machine *machine) const
  {
    for (const auto& [uuid, member] : brain.containers)
    {
      (void)uuid;
      if (!Brain::containerReferencesMachine(member, machine) || member->processLost || member->state == ContainerState::destroyed) continue;
      auto owner = brain.deployments.find(member->deploymentID);
      if (owner != brain.deployments.end() && owner->second != nullptr && owner->second->plan.config.type == ApplicationType::task) return true;
    }
    return false;
  }

  // Several machines can leave at once, but a shard group gives up one member
  // at a time. The one that was named first goes first.
  const ProdigyLeavingMachine *sharesGroupWithEarlier(const ProdigyLeavingMachine& entry, const Machine *machine, const ProdigyMachinesLeave& reply) const
  {
    auto groupsOn = [&](const Machine *host) {
      bytell_hash_set<uint64_t> groups;
      for (const auto& [uuid, member] : brain.containers)
      {
        (void)uuid;
        if (Brain::containerReferencesMachine(member, host) && member->isStateful && ApplicationDeployment::statefulMemberLive(member))
          groups.insert(uint64_t(member->applicationID) << 32 | member->shardGroup);
      }
      return groups;
    };
    const auto own = groupsOn(machine);
    for (const ProdigyLeavingMachine& earlier : reply.machines)
    {
      if (earlier.machineUUID == entry.machineUUID) break;
      if (earlier.containers == 0) continue;
      const Machine *host = brain.findMachineByUUID(earlier.machineUUID);
      if (host == nullptr) continue;
      for (uint64_t group : groupsOn(host))
        if (own.contains(group)) return &earlier;
    }
    return nullptr;
  }

  void advance(ProdigyLeavingMachine& entry, const ProdigyMachinesLeave& reply)
  {
    Machine *machine = brain.findMachineByUUID(entry.machineUUID);
    if (machine == nullptr)
    {
      entry.state = ProdigyMachineLeaveState::unknown;
      return;
    }
    if (machine->state == MachineState::updatingOS || machine->osUpdateCommandIssued)
    {
      entry.containers = processesLeft(machine);
      return say(entry, "it is updating its operating system"_ctv);
    }
    if (!prodigyMachineServes(machine))
    {
      entry.containers = processesLeft(machine);
      if (lost(machine) || entry.containers == 0)
      {
        entry.containers = 0;
        entry.state = ProdigyMachineLeaveState::down;
        return;
      }
      // A new master connects to every machine again, and a Neuron can restart.
      return say(entry, "it still runs containers, but the cluster has no working connection to it now"_ctv);
    }
    if (const ProdigyLeavingMachine *earlier = sharesGroupWithEarlier(entry, machine, reply); earlier != nullptr)
    {
      entry.containers = processesLeft(machine);
      if (earlier->state == ProdigyMachineLeaveState::noRoom) entry.state = earlier->state;
      String uuid = {}, reason = {};
      uuid.assignItoh(earlier->machineUUID);
      reason.snprintf<"a shard group that it shares with machine {} moves off that one first"_ctv>(uuid);
      return say(entry, reason);
    }
    String refusal = {};
    if (machine->indexedContainerCount() > 0)
    {
      // Asked again each time: another member of a group may have failed, and
      // a second machine waits until the first one's copies are healthy.
      refusal = brain.statefulDrainRefusal(machine, true);
      if (refusal.empty()) brain.drainMachine(machine);
    }
    entry.containers = std::max(processesLeft(machine), machine->indexedContainerCount());
    if (entry.containers > 0)
    {
      if (!refusal.empty()) say(entry, refusal);
      else if (runsTask(machine)) say(entry, "a task that runs on it has to end first"_ctv);
      else if (brain.machineDrainAwaitsCapacity(machine))
      {
        entry.state = ProdigyMachineLeaveState::noRoom;
        say(entry, "no other machine has room for what it runs"_ctv);
      }
      else say(entry, storeThatStays(machine));
      return;
    }
    // The master may be empty too: the removal gives its role away first.
    entry.state = ProdigyMachineLeaveState::empty;
  }
};

inline void Brain::answerMachinesLeave(const ProdigyMachinesLeave& request, ProdigyMachinesLeave& reply)
{
  BrainMachineLeave {*this}.answer(request, reply);
}

inline bool Brain::recheckLeavingMachines(void)
{
  return BrainMachineLeave {*this}.recheck();
}

inline String Brain::machineRemovalRefusal(const Vector<Machine *>& leaving)
{
  return BrainMachineLeave {*this}.removalRefusal(leaving);
}
