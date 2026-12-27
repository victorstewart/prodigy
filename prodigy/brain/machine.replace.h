#pragma once

// Drives wear out by writing. When a drive has used 90 percent of the writes
// that its maker rates it for, the master replaces the whole machine, without
// asking and one machine at a time:
//
//   order     rent a machine of the same type and role. The cluster is one
//             machine over its budget from here on.
//   check     keep the new machine free until its own drives were judged.
//   move      empty the worn machine and give it back to the provider. The
//             new one takes over and keeps room for what is still to come.
//   giveBack  the new machine is no use: return it, and order another later.
//
// The replacement is recorded first (prodigy/machine.replacement.h), so a new
// master goes on where the last one stopped. Every step looks at the cluster
// again and may be repeated. Whatever does not go on by itself is an issue.
// A Brain and the one that replaces it count as one, for the budget and for
// the number of Brains the cluster should have (Brain::lastingBrainCount).

#include <prodigy/brain/brain.h>
#include <prodigy/brain/machine.leave.h>
#include <prodigy/machine.replacement.h>

struct BrainMachineReplacement {

  using Record = ProdigyMachineReplacement;
  using Step = Record::Step;
  using Row = ProdigyMachineReplacementRow;

  static constexpr int64_t minuteMs = 60 * 1000, hourMs = 60 * minuteMs, dayMs = 24 * hourMs;
  static constexpr int64_t everyMs = 5 * 1000;
  // An install is tried again every few minutes, and a machine that does not
  // answer is restarted. One that needs longer than this is given up.
  static constexpr int64_t arrivalLimitMs = 6 * hourMs;
  // Time in which nobody could reach it does not count against it.
  static constexpr int64_t missedLimitMs = hourMs;
  // The Neuron reads the drives as soon as it runs, up to a minute for each.
  static constexpr int64_t wearLimitMs = 10 * minuteMs;
  static constexpr int64_t orderAgainMs = hourMs;
  // Much longer than any step that goes well.
  static constexpr int64_t stuckMs = 12 * hourMs;
  static constexpr uint32_t minimumBrains = 3;

  Brain& brain;

  void drive(void)
  {
    ProdigyMachineReplacementWatch& watch = brain.machineReplacementWatch;
    if (!brain.isActiveMaster() || !brain.ignited)
    {
      watch = {};
      return;
    }
    const int64_t nowMs = Time::msSinceBoot();
    if (watch.epoch != brain.masterAuthorityEpoch || watch.nextMs == 0)
    {
      watch = {};
      watch.epoch = brain.masterAuthorityEpoch;
      watch.generation = state().generation;
    }
    else if (nowMs < watch.nextMs) return;
    watch.nextMs = nowMs + everyMs;
    advance();
  }

  Row read(Record& record) const { return prodigyReadMachineReplacement(state(), record); }

  // The new machine takes nothing until its drives were judged.
  bool holds(const Machine *machine) const
  {
    Record record = {};
    return machine != nullptr && machine->cloudID.size() > 0 && read(record) == Row::known && record.step != Step::move &&
           machine->cloudID.equals(record.newCloudID);
  }

  // A machine of the replacement that comes into service. While the new one is
  // not used yet, nothing is placed on it. Then it keeps room for what the worn
  // one still runs.
  void claim(Machine& machine) const
  {
    Record record = {};
    if (holds(&machine)) hold(machine);
    else if (machine.cloudID.size() > 0 && read(record) == Row::known && machine.cloudID.equals(record.newCloudID))
      machine.keepsRoomForUUID = record.wornUUID;
  }

  // Called where the caller commits what the provider delivered.
  void noteBought(const ProdigyPendingAddMachinesOperation& operation)
  {
    Record record = {};
    if (read(record) != Row::known || record.orderID != operation.operationID) return;
    if (const ClusterMachine *bought = boughtBy(operation, record); bought != nullptr) recordBought(record, *bought);
  }

  // What the operator reads about a machine whose drives are worn or failing.
  std::string outlook(const Machine& machine) const
  {
    const std::string yours(prodigyReplaceMachineText);
    Record record = {};
    if (read(record) == Row::known && machine.cloudID.size() > 0)
    {
      if (machine.cloudID.equals(record.newCloudID) && (record.step == Step::check || record.step == Step::giveBack))
        return ". Prodigy gives this new machine back and rents another";
      if (machine.cloudID.equals(record.wornCloudID))
        switch (record.step)
        {
          case Step::order:
            if (record.orderID != 0) return ". Prodigy is replacing the machine: it ordered a new one";
            break; // it can be anything that stops the next order
          case Step::check: return ". Prodigy is replacing the machine: it checks the new one";
          case Step::move: return ". Prodigy is replacing the machine: it moves everything to the new one";
          case Step::giveBack: return ". Prodigy is replacing the machine: the new one was no use, so it rents another";
        }
    }
    ClusterTopology topology = {};
    const ClusterMachine *member = nullptr;
    if (brain.loadAuthoritativeClusterTopology(topology))
      for (const ClusterMachine& candidate : topology.machines)
        if (candidate.uuid != 0 && candidate.uuid == machine.uuid) member = &candidate;
    // The operator knows that a machine of their own is theirs to replace.
    if (member == nullptr || member->source != ClusterMachineSource::created) return yours;
    if (const String why = refusal(*member, topology); why.size() > 0) return yours + ". Prodigy can't: " + text(why);
    if (usedPercent(machine) >= MachineDiskWear::replacePercent) return ". Prodigy replaces the machine as soon as it can";
    MachineDiskWear wear = {};
    for (const MachineDiskHardwareProfile& disk : machine.hardware.disks)
      if (prodigyDiskWear(disk, wear) && (wear.spareLow || wear.failing())) return yours;
    return ". Prodigy replaces the machine at " + std::to_string(MachineDiskWear::replacePercent) + " percent";
  }

  // Whether the operator should look at the replacement.
  bool issue(String& subject, String& detail) const
  {
    const ProdigyMachineReplacementWatch& watch = brain.machineReplacementWatch;
    Record record = {};
    const bool known = read(record) == Row::known;
    String name = known ? record.wornName : watch.name;
    if (name.empty()) name.assign("a machine"_ctv);
    subject.snprintf<"{} replacement"_ctv>(name);
    if (watch.epoch == brain.masterAuthorityEpoch && watch.waits.size() > 0 &&
        (watch.needsOperator ||
         nowMs() - (known ? std::max({record.stepSinceMs, record.notBeforeMs, watch.progressMs}) : watch.waitsSinceMs) >= stuckMs))
    {
      detail.snprintf<"Replacement waits: {}"_ctv>(watch.waits);
      return true;
    }
    // One order or machine after the other was no use, each of them quickly.
    if (known && record.step == Step::order && record.newCloudID.empty() && record.setback.size() > 0 && nowMs() - record.startedAtMs >= stuckMs)
    {
      detail.snprintf<"Replacement waits: no new machine yet, Prodigy keeps trying. The last try failed: {}"_ctv>(record.setback);
      return true;
    }
    return false;
  }

private:

  ProdigyMasterAuthorityRuntimeState& state(void) const { return brain.masterAuthorityRuntimeState; }

  static int64_t nowMs(void) { return Time::now<TimeResolution::ms>(); }

  static std::string text(const String& string)
  {
    return std::string(reinterpret_cast<const char *>(string.data()), string.size());
  }

  static String shortened(const String& string)
  {
    return String(text(string).substr(0, Record::textLimit));
  }

  static String nameOf(const ClusterMachine& member)
  {
    String name = {};
    if (!member.addresses.privateAddresses.empty()) name.assign(member.addresses.privateAddresses.front().address);
    else if (!member.addresses.publicAddresses.empty()) name.assign(member.addresses.publicAddresses.front().address);
    else name.assign(member.cloud.cloudID);
    return name;
  }

  static uint32_t usedPercent(const Machine& machine)
  {
    uint32_t most = 0;
    MachineDiskWear wear = {};
    for (const MachineDiskHardwareProfile& disk : machine.hardware.disks)
      if (prodigyDiskWear(disk, wear) && wear.measured()) most = std::max(most, wear.usedPercent);
    return most;
  }

  // Every drive that has a write limit told how much of it is used.
  static bool wearComplete(const Machine& machine)
  {
    MachineDiskWear wear = {};
    return prodigyDiskWearRead(machine.hardware) &&
           std::ranges::all_of(machine.hardware.disks, [&](const MachineDiskHardwareProfile& disk) {
             return !prodigyDiskWear(disk, wear) || !wear.applies || wear.measured();
           });
  }

  static const ClusterMachine *find(const ClusterTopology& topology, const String& cloudID)
  {
    if (cloudID.empty()) return nullptr;
    for (const ClusterMachine& machine : topology.machines)
      if (machine.cloud.cloudID.equals(cloudID)) return &machine;
    return nullptr;
  }

  bool retiring(const String& cloudID) const
  {
    return cloudID.size() > 0 &&
           std::any_of(brain.retiredMachineIdentities.begin(), brain.retiredMachineIdentities.end(), [&](const auto& entry) {
             return !entry.second.authoritySettled && entry.second.machine.cloud.cloudID.equals(cloudID);
           });
  }

  // A removal is recorded before the machine leaves the topology, and settles
  // only after the provider has deleted it.
  bool gone(const ClusterTopology& topology, const String& cloudID) const
  {
    return find(topology, cloudID) == nullptr && !retiring(cloudID);
  }

  // The planned topology also names machines that left the cluster since.
  static const ClusterMachine *boughtBy(const ProdigyPendingAddMachinesOperation& operation, const Record& record)
  {
    for (const ClusterMachine& machine : operation.machinesToBootstrap)
      if (machine.source == ClusterMachineSource::created && machine.backing == ClusterMachineBacking::cloud && machine.cloud.cloudID.size() > 0 &&
          machine.cloud.schema.equals(record.schema) && machine.isBrain == record.isBrain) return &machine;
    return nullptr;
  }

  // Nothing moves an address that the operator gave to this machine.
  bool ownsPublicAddress(uint128_t uuid) const
  {
    const auto& subnets = brain.brainConfig.distributableExternalSubnets;
    const auto& assignments = state().pendingElasticAddressAssignments;
    return std::any_of(subnets.begin(), subnets.end(), [&](const DistributableExternalSubnet& subnet) { return subnet.machineUUID == uuid; }) ||
           std::any_of(assignments.begin(), assignments.end(),
                       [&](const ProdigyPendingElasticAddressAssignment& assignment) { return assignment.machineUUID == uuid; });
  }

  // Why Prodigy cannot replace this machine by itself, or empty.
  String refusal(const ClusterMachine& member, const ClusterTopology& topology) const
  {
    String why = {};
    const auto *schema = prodigyFindManagedMachineSchema(state().machineSchemas, member.cloud.schema);
    if (member.source != ClusterMachineSource::created || member.cloud.cloudID.empty() || member.uuid == 0)
      why.assign("it did not rent the machine"_ctv);
    else if (schema == nullptr || !Brain::managedMachineSchemaMatchesClusterMachine(member, *schema))
      why.assign("the cluster has no machine type for it"_ctv);
    else if (brain.iaas == nullptr || !brain.iaas->supportsAutoProvision() || !brain.iaas->supportsDurableProvisioningRetryIdentity() ||
             !brain.iaas->supports(schema->kind))
      why.assign("it cannot rent machines from this provider"_ctv);
    else if (member.isBrain && clusterTopologyBrainCount(topology) < minimumBrains)
      why.assign("the cluster has too few Brains to spare this one"_ctv);
    else if (ownsPublicAddress(member.uuid)) why.assign("a public address belongs to this machine"_ctv);
    return why;
  }

  // Why nothing may start now, or empty. A machine leaves only a cluster that
  // is otherwise whole. `leaving` itself need not be in service.
  String unrest(const ClusterTopology& topology, const ClusterMachine *leaving = nullptr) const
  {
    String why = {};
    if (brain.provisioningFrozen()) why.assign("a removal of this cluster stopped all orders, see unfreezeProvisioning"_ctv);
    else if (brain.bundleUpdateOwnsMachineSet()) why.assign("a Prodigy update is running"_ctv);
    else if (recovering()) why.assign("the cluster still recovers from a change of its master"_ctv);
    else if (brain.countActiveOSDrains() > 0) why.assign("a machine updates its operating system"_ctv);
    else if (!brain.activeAddMachinesOperations.empty() || !state().pendingAddMachinesOperations.empty())
      why.assign("another change of the cluster's machines has not finished, see listMachinePurchases"_ctv);
    else if (brain.machineRetirementPersistencePending ||
             std::any_of(brain.retiredMachineIdentities.begin(), brain.retiredMachineIdentities.end(), [](const auto& entry) {
               // The operator may leave an adopted machine tagged at the
               // provider for as long as they like.
               return !entry.second.authoritySettled &&
                      (entry.second.destroyRequired || entry.second.machine.isBrain || !entry.second.evacuationComplete);
             }))
      why.assign("another machine is still being removed"_ctv);
    if (why.size() > 0) return why;

    uint32_t brains = 0;
    for (const ClusterMachine& member : topology.machines)
    {
      brains += member.isBrain;
      if (&member == leaving) continue;
      const Machine *machine = brain.findMachineByUUID(member.uuid);
      if (!prodigyMachineServes(machine) || machine->inventoryAcceptedEpoch != brain.masterAuthorityEpoch)
        why.snprintf<"machine {} is not in service"_ctv>(nameOf(member));
      // It is retired once the rest of the cluster can spare it.
      else if (machine->hardwareFailureReport.size() > 0) why.snprintf<"machine {} reported failed hardware"_ctv>(nameOf(member));
      else if (machine->leavingUntilMs != 0) why.snprintf<"machine {} is about to leave the cluster"_ctv>(nameOf(member));
      else if (member.isBrain && !brain.clusterMachineMatchesThisBrain(member) && !brain.masterHandoffPeerReady(brain.brainPeerForTopologyMember(member)))
        why.snprintf<"the Brain on machine {} is not connected"_ctv>(nameOf(member));
      if (why.size() > 0) return why;
    }
    if (brains != brain.nBrains) why.assign("the cluster's Brains still change"_ctv);
    return why;
  }

  bool recovering(void) const
  {
    return !brain.recoveryAuthoritySnapshotDurable() || !brain.statefulServingRecoveryReady() || brain.recoveringPersistedNeuronInventory;
  }

  void waits(const String& reason, bool needsOperator = false) const
  {
    ProdigyMachineReplacementWatch& watch = brain.machineReplacementWatch;
    watch.waits = shortened(reason);
    watch.needsOperator = needsOperator;
    if (watch.waitsSinceMs == 0) watch.waitsSinceMs = nowMs();
  }

  void rests(void) const
  {
    ProdigyMachineReplacementWatch& watch = brain.machineReplacementWatch;
    watch.waits.clear();
    watch.needsOperator = false;
    watch.waitsSinceMs = 0;
  }

  void commit(const char *what, const Record& record) const
  {
    basics_log("machine replacement %s worn=%s new=%s order=%llu step=%u setbacks=%u reason=%s\n", what, text(record.wornCloudID).c_str(),
               text(record.newCloudID).c_str(), (unsigned long long)record.orderID, unsigned(record.step), record.setbacks,
               text(record.setback).c_str());
    rests();
    brain.machineReplacementWatch.servesSinceMs = brain.machineReplacementWatch.missedSinceMs = 0;
    brain.machineReplacementWatch.fewestContainers = UINT32_MAX;
    brain.machineReplacementWatch.progressMs = 0;
    brain.machineReplacementWatch.generation = state().generation + 1;
    brain.commitMasterAuthorityStateChangeAsync({});
  }

  void save(const char *what, const Record& record) const
  {
    if (prodigyWriteMachineReplacement(state(), record, nowMs())) commit(what, record);
  }

  void finish(const char *what, const Record& record) const
  {
    state().taskExecutions.erase(prodigyMachineReplacementExecutionID);
    commit(what, record);
  }

  void recordBought(Record& record, const ClusterMachine& bought) const
  {
    record.newCloudID = shortened(bought.cloud.cloudID);
    record.stepSinceMs = nowMs();
    (void)prodigyWriteMachineReplacement(state(), record, nowMs());
  }

  void goTo(Step step, Record& record, const String& why) const
  {
    record.step = step;
    record.orderID = 0;
    record.stepSinceMs = nowMs();
    if (why.size() > 0) record.setback = shortened(why);
  }

  // The worn machine stays, and another new one is ordered later. Nobody pays
  // for one bad machine after the other: the pause grows from a day to eight.
  void orderAgain(Record& record, const String& why, bool setback) const
  {
    goTo(Step::order, record, why);
    record.newCloudID.clear();
    record.setbacks += setback;
    record.notBeforeMs = nowMs() + (setback ? dayMs << std::min(record.setbacks - 1, 3u) : orderAgainMs);
    save("orders again later", record);
  }

  void advance(void)
  {
    Record record = {};
    ClusterTopology topology = {};
    const Row row = read(record);
    if (row == Row::unreadable) return waits("a later version of Prodigy began it, and this one cannot go on"_ctv);
    if (!brain.loadAuthoritativeClusterTopology(topology)) return waits("the list of the cluster's machines is not available"_ctv);
    if (row == Row::none) return start(topology);
    switch (record.step)
    {
      case Step::order: return record.orderID != 0 ? followOrder(record, topology) : order(record, topology);
      case Step::check: return check(record, topology);
      case Step::move: return move(record, topology);
      case Step::giveBack: return giveBack(record, topology);
    }
  }

  void start(const ClusterTopology& topology)
  {
    const ClusterMachine *worn = nullptr;
    uint32_t most = 0;
    // One that has to wait for the operator holds up no other.
    String held = {};
    bool lasting = false;
    for (const ClusterMachine& member : topology.machines)
    {
      const Machine *machine = brain.findMachineByUUID(member.uuid);
      const uint32_t used = machine != nullptr ? usedPercent(*machine) : 0;
      if (used < MachineDiskWear::replacePercent || refusal(member, topology).size() > 0) continue;
      bool lasts = false;
      const String holds = cannotLeave(machine, lasts);
      if (worn != nullptr && (holds.empty() != held.empty() ? held.empty() : used < most || (used == most && worn->uuid < member.uuid))) continue;
      worn = &member;
      most = used;
      held = holds;
      lasting = lasts;
    }
    if (worn == nullptr) return rests();
    const String name = shortened(Brain::operatorMachineName(*brain.findMachineByUUID(worn->uuid)));
    brain.machineReplacementWatch.name = name;
    if (const String why = unrest(topology); why.size() > 0) return waits(why);
    if (held.size() > 0) return waits(held, lasting);

    Record record = {};
    record.wornUUID = worn->uuid;
    record.wornCloudID = worn->cloud.cloudID;
    record.wornName = name;
    record.schema = worn->cloud.schema;
    record.isBrain = worn->isBrain;
    record.startedAtMs = record.stepSinceMs = nowMs();
    save("begins", record);
  }

  void order(Record& record, const ClusterTopology& topology)
  {
    const ClusterMachine *worn = find(topology, record.wornCloudID);
    // The cluster buys what it still needs without a replacement.
    if (worn == nullptr || retiring(record.wornCloudID)) return finish("ends, the worn machine left the cluster", record);
    if (nowMs() < record.notBeforeMs) return rests();
    const Machine *machine = brain.findMachineByUUID(worn->uuid);
    if (machine != nullptr && wearComplete(*machine) && usedPercent(*machine) < MachineDiskWear::replacePercent)
      return finish("ends, the drives are no longer worn", record);
    if (const String why = refusal(*worn, topology); why.size() > 0) return waits(why);
    if (const String why = unrest(topology); why.size() > 0) return waits(why);
    // While an order is open, a change of the master can leave its outcome
    // unknown. This one would have to come later anyway.
    if (brain.clusterMachineMatchesThisBrain(*worn)) return handOver(record, topology, *worn);
    bool lasting = false;
    if (const String held = cannotLeave(machine, lasting); held.size() > 0) return waits(held, lasting);

    AddMachines request = {};
    Brain::ManagedAddMachinesWork work = {};
    const auto *schema = prodigyFindManagedMachineSchema(state().machineSchemas, record.schema);
    if (schema == nullptr || !brain.buildManagedMachineSchemaRequest(topology, request, work) || !work.createdMachines.empty())
      return waits("the cluster is short of a Brain, or over its budget"_ctv);
    const auto admission = brain.purchaseBinding();
    if (!admission.cloud || !admission.generation) return waits("the provider is not ready"_ctv);
    work.createdMachines.push_back(Brain::managedMachineInstruction(*schema, 1, record.isBrain));
    ClusterTopology planned = topology;
    Vector<ClusterMachine> bootstrap = {};
    const uint64_t orderID = brain.journalAddMachinesOperation(request, planned, bootstrap, &work.createdMachines, false);
    if (orderID == 0) return waits("the cluster cannot record an order"_ctv);
    // One commit records the order and what it is for.
    brain.pendingProvisioningAcknowledgements[orderID] = {state().generation + 1, brain.masterAuthorityEpoch, admission};
    goTo(Step::order, record, {});
    record.orderID = orderID;
    record.newCloudID.clear();
    save("orders a machine", record);
  }

  void followOrder(Record& record, const ClusterTopology& topology)
  {
    const auto *operation = brain.findPendingAddMachinesOperation(record.orderID);
    if (operation == nullptr)
    {
      if (find(topology, record.newCloudID) != nullptr)
      {
        goTo(Step::check, record, {});
        return save("checks the new machine", record);
      }
      if (retiring(record.newCloudID))
      {
        goTo(Step::giveBack, record, "it left the cluster at once"_ctv);
        return save("returns the new machine", record);
      }
      return orderAgain(record, "the order was withdrawn"_ctv, false);
    }

    if (const auto *intent = brain.findPendingAddMachinesProvisioningIntent(record.orderID); intent != nullptr)
    {
      if (brain.activeAddMachinesOperations.contains(record.orderID)) return waits("the provider has not delivered the new machine"_ctv);
      if (!intent->purchaseAttempts.empty() || !intent->confirmedCloudIDs.empty())
      {
        if (operation->lastFailure.empty()) return waits("the provider has not delivered the new machine"_ctv);
        String why = {};
        why.snprintf<"it is not known whether order {itoa} bought a machine. See listMachinePurchases, then run resolveMachinePurchase. Until then the cluster rents nothing else"_ctv>(record.orderID);
        return waits(why, true);
      }
      const auto admission = brain.pendingProvisioningAcknowledgements.find(record.orderID);
      const bool admitted = admission != brain.pendingProvisioningAcknowledgements.end() && admission->second.admissionEpoch == brain.masterAuthorityEpoch;
      if (admitted && operation->lastFailure.empty()) return waits("the order for a new machine was not sent yet"_ctv);
      // The provider refused it, or an earlier master never sent it: whoever
      // sends an order records that before, and every master that knows this
      // record does so.
      String why = operation->lastFailure;
      if (why.empty()) why.assign("the master changed before the order was sent"_ctv);
      if (admitted) brain.pendingProvisioningAcknowledgements.erase(admission);
      (void)brain.stagePendingAddMachinesOperationRemoval(record.orderID);
      return orderAgain(record, why, false);
    }

    if (record.newCloudID.empty())
    {
      if (const ClusterMachine *bought = boughtBy(*operation, record); bought != nullptr)
      {
        recordBought(record, *bought);
        return commit("got a machine", record);
      }
      if (std::any_of(operation->plannedTopology.machines.begin(), operation->plannedTopology.machines.end(), [&](const ClusterMachine& machine) {
            return machine.source == ClusterMachineSource::created && machine.cloud.cloudID.size() > 0 &&
                   find(topology, machine.cloud.cloudID) == nullptr && !brain.addMachinesPlanMemberRetired(machine, topology);
          }))
      {
        String why = {};
        why.snprintf<"order {itoa} names a machine that never joined the cluster. See listMachinePurchases, then run resolveMachinePurchase"_ctv>(record.orderID);
        return waits(why, true);
      }
      (void)brain.stagePendingAddMachinesOperationRemoval(record.orderID);
      return orderAgain(record, "the order brought no machine"_ctv, false);
    }
    if (find(topology, record.newCloudID) != nullptr) return waits("the new machine has not finished joining"_ctv);
    if (missedLongEnough(record)) return abandonOrder(record, *operation);
    String why = {};
    if (operation->lastFailure.empty()) why.assign("Prodigy is being installed on the new machine"_ctv);
    else why.snprintf<"Prodigy could not be installed on the new machine yet: {}"_ctv>(operation->lastFailure);
    waits(why);
  }

  // Prodigy could not be installed on the new machine. One commit ends the
  // order, revokes the machine's credentials and records its deletion.
  void abandonOrder(Record& record, const ProdigyPendingAddMachinesOperation& operation)
  {
    const uint64_t orderID = record.orderID;
    if (brain.activeAddMachinesOperations.contains(orderID))
    {
      brain.addMachinesAbandonRequested.insert(orderID);
      brain.completeAddMachinesCohortReadiness(orderID, false);
      return waits("the last attempt to install Prodigy on the new machine has not ended"_ctv);
    }
    if (recovering() || !brain.machineRetirementJournalAdmits()) return waits("the cluster cannot record the removal of the new machine yet"_ctv);
    const ClusterMachine *planned = find(operation.plannedTopology, record.newCloudID);
    if (planned == nullptr) return waits("the order does not name the new machine"_ctv, true);
    const ClusterMachine bought = *planned;

    auto restoreOperation = brain.pendingAddMachinesOperationRestorer(orderID);
    auto undo = [&brain = brain, restoreOperation = std::move(restoreOperation), row = state().taskExecutions.at(prodigyMachineReplacementExecutionID),
                 retired = brain.retiredMachineIdentities, nextRetired = brain.nextRetiredMachineIdentityID,
                 credentials = state().transportCredentialEnrollments, operations = state().transportCredentialEnrollmentOperations]() mutable {
      auto& state = brain.masterAuthorityRuntimeState;
      restoreOperation();
      state.taskExecutions.insert_or_assign(prodigyMachineReplacementExecutionID, std::move(row));
      state.transportCredentialEnrollments = std::move(credentials);
      state.transportCredentialEnrollmentOperations = std::move(operations);
      brain.retiredMachineIdentities = std::move(retired);
      brain.nextRetiredMachineIdentityID = nextRetired;
    };

    String why = {}, failure = operation.lastFailure;
    if (failure.empty()) failure.assign("it did not come up"_ctv);
    why.snprintf<"Prodigy could not be installed on it: {}"_ctv>(failure);
    uint64_t retirementID = 0;
    Vector<String> left = {};
    Vector<ClusterMachine> abandoned = {};
    left.push_back(record.newCloudID);
    const std::unique_ptr<Machine> machine = Brain::retiringMachineFromRecord(bought);
    goTo(Step::giveBack, record, why);
    if (!brain.stageMachineDecommission(machine.get(), retirementID) || !brain.applyAddMachinesAbandon(operation, left, failure, &abandoned) ||
        !prodigyWriteMachineReplacement(state(), record, nowMs()))
    {
      undo();
      String refused = {};
      refused.snprintf<"the new machine cannot be returned: {}"_ctv>(failure);
      return waits(refused);
    }
    basics_log("machine replacement gives a machine up worn=%s new=%s reason=%s\n", text(record.wornCloudID).c_str(), text(record.newCloudID).c_str(),
               text(record.setback).c_str());
    rests();
    brain.machineReplacementWatch.generation = state().generation + 1;
    const std::weak_ptr<uint8_t> lifetime = brain.persistenceLifetime;
    const uint64_t epoch = brain.masterAuthorityEpoch;
    brain.commitMachineRetirementJournalAsync(
        [&brain = brain, lifetime, epoch, abandoned = std::move(abandoned)](bool durable) {
          if (lifetime.expired()) return;
          if (durable)
            for (const ClusterMachine& machine : abandoned) brain.stopClusterMachineBootstrap(machine);
          if (brain.masterAuthorityEpoch != epoch) return;
          if (durable) brain.reapRetiringMachines();
          brain.armMachineRetirementRecheck();
        },
        std::move(undo));
  }

  // Whether the new machine is overdue for a master that could have reached it:
  // not for one that was just elected, nor for a lone Brain that may be cut off.
  bool missedLongEnough(const Record& record) const
  {
    int64_t& since = brain.machineReplacementWatch.missedSinceMs;
    const int64_t bootMs = Time::msSinceBoot();
    if (since == 0 || brain.loneBrainMayBeCutOff()) since = bootMs;
    return nowMs() - record.stepSinceMs >= arrivalLimitMs && bootMs - since >= missedLimitMs;
  }

  void check(Record& record, const ClusterTopology& topology)
  {
    if (gone(topology, record.wornCloudID)) return keepNew(record, topology);
    const ClusterMachine *member = find(topology, record.newCloudID);
    if (retiring(record.newCloudID)) return waits("the new machine failed and is being removed"_ctv);
    if (member == nullptr) return orderAgain(record, "the new machine failed"_ctv, true);
    Machine *machine = brain.findMachineByUUID(member->uuid);
    if (machine != nullptr) hold(*machine);
    ProdigyMachineReplacementWatch& watch = brain.machineReplacementWatch;
    if (!prodigyMachineServes(machine))
    {
      watch.servesSinceMs = 0;
      if (!missedLongEnough(record)) return waits("the new machine is not in service yet"_ctv);
      goTo(Step::giveBack, record, "it did not come into service"_ctv);
      return save("returns the new machine", record);
    }
    watch.missedSinceMs = 0;
    if (watch.servesSinceMs == 0) watch.servesSinceMs = Time::msSinceBoot();
    if (machine->hardwareFailureReport.size() > 0) return waits("the new machine reported failed hardware"_ctv);

    MachineDiskWear wear = {};
    for (const MachineDiskHardwareProfile& disk : machine->hardware.disks)
    {
      if (!prodigyDiskWear(disk, wear) || !wear.measured()) continue;
      if (wear.usedPercent < MachineDiskWear::wornPercent && !wear.spareLow && !wear.failing()) continue;
      String why = {};
      why.snprintf<"its drive {} has {}"_ctv>(disk.name, prodigyDescribeDiskWear(wear));
      goTo(Step::giveBack, record, why);
      return save("returns the new machine", record);
    }
    // An install goes on without a disk that it could not add. What former
    // members left on the worn machine does not move.
    if (const Machine *worn = brain.findMachineByUUID(record.wornUUID); worn != nullptr && machine->hasCurrentStorageInventory())
    {
      int64_t movesMB = worn->storageReserved.dataMB;
      for (uint32_t storageMB : worn->statefulCopyStorageMB) movesMB -= prodigyContainerStorageBackingMB(storageMB);
      if (machine->storageCapacity.dataMB < movesMB)
      {
        goTo(Step::giveBack, record, "it has too little storage for what the worn machine holds"_ctv);
        return save("returns the new machine", record);
      }
    }
    // Drives that do not tell would not tell on the next machine either.
    if (!wearComplete(*machine) && Time::msSinceBoot() - watch.servesSinceMs < wearLimitMs) return waits("the drives of the new machine have not been read yet"_ctv);
    goTo(Step::move, record, {});
    save("moves to the new machine", record);
  }

  void giveBack(Record& record, const ClusterTopology& topology)
  {
    if (gone(topology, record.newCloudID)) return orderAgain(record, {}, true);
    if (gone(topology, record.wornCloudID) && !retiring(record.newCloudID)) return keepNew(record, topology);
    sendBack(record, topology, record.newCloudID);
  }

  void move(Record& record, const ClusterTopology& topology)
  {
    if (gone(topology, record.wornCloudID)) return keepNew(record, topology);
    if (!retiring(record.wornCloudID))
    {
      if (retiring(record.newCloudID)) return waits("the new machine failed and is being removed"_ctv);
      const ClusterMachine *member = find(topology, record.newCloudID);
      if (member == nullptr) return orderAgain(record, "the new machine failed"_ctv, true);
      if (const Machine *machine = brain.findMachineByUUID(member->uuid); machine != nullptr && machine->hardwareFailureReport.size() > 0)
        return waits("the new machine reported failed hardware"_ctv);
    }
    sendBack(record, topology, record.wornCloudID);
  }

  // The worn machine is gone, and the new one is a machine like any other.
  void keepNew(Record& record, const ClusterTopology& topology)
  {
    open(topology, record.newCloudID, 0);
    finish("ends, the worn machine is gone", record);
  }

  uint32_t brainsNeeded(void) const
  {
    return std::max(minimumBrains, uint32_t(brain.brainConfig.requiredBrainCount));
  }

  void hold(Machine& machine) const
  {
    machine.leavingUntilMs = Time::msSinceBoot() + ProdigyMachinesLeave::leaseMs;
    brain.armLeavingMachinesRecheck();
  }

  // The new machine takes containers from here on, but keeps room for all that
  // still runs on the machine `keepsRoomFor`.
  void open(const ClusterTopology& topology, const String& cloudID, uint128_t keepsRoomFor) const
  {
    const ClusterMachine *member = find(topology, cloudID);
    Machine *machine = member != nullptr ? brain.findMachineByUUID(member->uuid) : nullptr;
    if (machine == nullptr) return;
    const bool held = std::exchange(machine->leavingUntilMs, 0) != 0, kept = std::exchange(machine->keepsRoomForUUID, keepsRoomFor) != keepsRoomFor;
    // The next heartbeat offers its room to whoever waits for some.
    if (held || kept) brain.machineCapacityFreed = true;
  }

  // One look at a machine that leaves for good. It keeps serving until all
  // that it runs has moved, and goes only while the cluster is whole without it.
  void sendBack(const Record& record, const ClusterTopology& topology, const String& cloudID)
  {
    const bool worn = cloudID.equals(record.wornCloudID);
    const String which(std::string_view(worn ? "the worn machine" : "the new machine"));
    String why = {};
    if (retiring(cloudID))
    {
      why.snprintf<"the provider has not deleted {} yet"_ctv>(which);
      return waits(why);
    }
    const ClusterMachine& member = *find(topology, cloudID);
    Machine *machine = brain.findMachineByUUID(member.uuid);
    if (machine == nullptr)
    {
      why.snprintf<"{} is not connected"_ctv>(which);
      return waits(why);
    }
    hold(*machine);
    if (worn) open(topology, record.newCloudID, member.uuid);
    if (ownsPublicAddress(member.uuid))
    {
      why.snprintf<"a public address belongs to {} now. Register it for another machine"_ctv>(which);
      return waits(why, true);
    }

    const String disturbed = unrest(topology, &member);
    if (brain.clusterMachineMatchesThisBrain(member)) return disturbed.size() > 0 ? waits(disturbed) : handOver(record, topology, member);
    // Moving on needs less than leaving: each move asks for what it needs.
    if (recovering() || brain.bundleUpdateOwnsMachineSet()) return waits(disturbed);
    brain.noteHostedShardGroups(machine);
    ProdigyLeavingMachine left = {};
    BrainMachineLeave {brain}.empty(*machine, left);
    if (brain.machineHasRemainingProcesses(machine) || machine->indexedContainerCount() > 0 || !machine->claims.empty() ||
        (left.state != ProdigyMachineLeaveState::empty && left.state != ProdigyMachineLeaveState::down))
    {
      ProdigyMachineReplacementWatch& watch = brain.machineReplacementWatch;
      if (left.containers < watch.fewestContainers) watch.fewestContainers = left.containers, watch.progressMs = nowMs();
      if (left.reason.empty()) why.snprintf<"{} still runs {itoa} containers"_ctv>(which, left.containers);
      else why.snprintf<"{} still runs {itoa} containers: {}"_ctv>(which, left.containers, left.reason);
      return waits(why, left.reason.size() > 0 && left.reason.equals(BrainMachineLeave {brain}.storeThatStays(machine)));
    }
    if (disturbed.size() > 0) return waits(disturbed);
    if (member.isBrain && clusterTopologyBrainCount(topology) <= brainsNeeded()) return waits("the cluster would be short of a Brain"_ctv);
    if (const String missing = missingWithout(topology, member, machine); missing.size() > 0) return waits(missing);
    Vector<Machine *> leaving = {};
    leaving.push_back(machine);
    if (const String refused = brain.machineRemovalRefusal(leaving); refused.size() > 0) return waits(refused);
    bool lasting = false;
    if (const String data = keptData(machine, which, lasting); data.size() > 0) return waits(data, lasting);
    basics_log("machine replacement returns machine=%s worn=%d\n", text(cloudID).c_str(), int(worn));
    rests();
    brain.handleMachineStateChange(machine, MachineState::decommissioning);
    brain.decommissionMachine(machine);
  }

  // Why the worn machine could not leave, asked before one is rented for it.
  String cannotLeave(const Machine *machine, bool& lasting) const
  {
    String why = keptData(machine, "the worn machine"_ctv, lasting);
    if (why.size() > 0) return why;
    why = BrainMachineLeave {brain}.storeThatStays(machine);
    lasting = why.size() > 0;
    return why;
  }

  // Data that a former member left on this machine and that Prodigy does not
  // delete by itself, because it may be nowhere else (Brain::statefulCopyHold).
  // Most reasons end soon, such as a group that is not whole yet. The others
  // end only when the operator deletes the data: `lasting`, after an hour in
  // which a new master can still learn of a record.
  String keptData(const Machine *machine, const String& which, bool& lasting) const
  {
    String why = {};
    lasting = false;
    const auto *listing = brain.currentStatefulCopyListing(machine);
    if (listing == nullptr && prodigyMachineServes(machine) && Brain::acceptsStatefulCopies(machine))
    {
      why.snprintf<"{} has not told yet what data former containers left there"_ctv>(which);
      return why;
    }
    const auto kept = [&](const ProdigyStatefulCopyName& copy, int64_t endedAtMs) {
      const String hold = brain.statefulCopyHold(machine->uuid, copy, &lasting);
      if (hold.empty()) return false;
      lasting = lasting && nowMs() - endedAtMs >= hourMs;
      const String next(std::string_view(lasting ? ", delete it with deleteStatefulCopy (extractStatefulCopy saves it first)" : ""));
      why.snprintf<"{} still has data of {} shard group {itoa}{}: {}"_ctv>(
          which, brain.operatorApplicationName(uint16_t(copy.deploymentID >> 48)), uint64_t(copy.shardGroup), next, hold);
      return true;
    };
    if (listing != nullptr)
      for (const ProdigyStatefulCopy& copy : listing->list.copies)
        if (!copy.deleting && kept({copy.containerUUID, copy.deploymentID, copy.shardGroup}, copy.sinceMs)) return why;
    for (const ProdigyStatefulCopyRecord& record : brain.statefulCopyRecords)
      if (record.machineUUID == machine->uuid && !brain.containers.contains(record.containerUUID) &&
          kept({record.containerUUID, record.deploymentID, record.shardGroup}, record.endedAtMs)) return why;
    return why;
  }

  // What only this machine still holds, or empty. The provider deletes its
  // drives with it. A new master does not know which shard groups it had, so
  // each group of the cluster must have all its copies elsewhere.
  String missingWithout(const ClusterTopology& topology, const ClusterMachine& leaving, const Machine *machine) const
  {
    String missing = {};
    for (const auto& [applicationID, head] : brain.deploymentsByApp)
    {
      uint32_t groups = 0;
      for (ApplicationDeployment *version = head; version != nullptr; version = version->previous)
      {
        if (!version->plan.isStateful) continue;
        groups = std::max({groups, uint32_t(version->nShardGroups), brain.desiredStatefulShardGroupCount(version->plan.config.deploymentID())});
        if (version->shardGroupsCounted() || !version->shardGroupMayHoldData(0) ||
            (version->state == DeploymentState::waitingToDeploy && version->containers.empty())) continue;
        missing.snprintf<"the shard groups of {} are not known yet"_ctv>(brain.operatorApplicationName(applicationID));
        return missing;
      }
      for (uint32_t group = 0; group < groups; ++group)
      {
        bool needed = false;
        bytell_hash_set<const Machine *> holders;
        for (ApplicationDeployment *version = head; version != nullptr; version = version->previous)
        {
          if (!version->plan.isStateful) continue;
          needed = needed || version->shardGroupMayHoldData(group);
          version->containersByShardGroup.forEntries(group, [&](const ContainerView *member) {
            if (member != nullptr && member->machine != nullptr && member->machine != machine && member->state == ContainerState::healthy &&
                member->runtimeReady && !member->processLost && !member->recoveryHeld && !brain.statefulReseedRequired(member)) holders.insert(member->machine);
          });
        }
        if (!needed || holders.size() >= statefulShardGroupReplicaCount) continue;
        missing.snprintf<"{} shard group {itoa} has only {itoa} of {itoa} healthy copies elsewhere"_ctv>(
            brain.operatorApplicationName(applicationID), group, uint64_t(holders.size()), uint64_t(statefulShardGroupReplicaCount));
        return missing;
      }
    }
    if (!leaving.isBrain) return missing;
    for (const auto& [deploymentID, deployment] : brain.deployments)
    {
      if (deployment == nullptr) continue;
      for (const ClusterMachine& member : topology.machines)
      {
        if (!member.isBrain || &member == &leaving) continue;
        if (brain.clusterMachineMatchesThisBrain(member) ? !brain.imagesLacked.contains(deploymentID)
                                                         : deployment->brainBlobEchoPeerKeys.contains(member.uuid)) continue;
        missing.snprintf<"the Brain on machine {} has no copy of {} yet"_ctv>(nameOf(member), brain.operatorApplicationName(deployment->plan.config.applicationID));
        return missing;
      }
    }
    return missing;
  }

  // The next master goes on from the record.
  void handOver(const Record& record, const ClusterTopology& topology, const ClusterMachine& leaving) const
  {
    if (!brain.successorHoldsAuthorityGeneration(brain.machineReplacementWatch.generation, true))
      return waits("the other Brains have not stored the replacement yet"_ctv);
    // Not to the other of the two machines, if there is a choice.
    BrainView *target = nullptr;
    String refused = {};
    Vector<ClusterMachine> both = {}, one = {};
    one.push_back(leaving);
    both.push_back(leaving);
    if (const ClusterMachine *other = find(topology, leaving.cloud.cloudID.equals(record.wornCloudID) ? record.newCloudID : record.wornCloudID); other != nullptr)
    {
      both.push_back(*other);
      target = brain.selectMasterBeforeRemoval(both, refused);
    }
    if (target == nullptr) target = brain.selectMasterBeforeRemoval(one, refused);
    if (target == nullptr) return waits("no other Brain can take over the cluster yet"_ctv);
    rests();
    (void)brain.handMasterRoleTo(target, "worn-machine");
  }
};

inline void Brain::driveMachineReplacement(void)
{
  BrainMachineReplacement {*this}.drive();
}

inline bool Brain::machineHeldForReplacement(const Machine *machine)
{
  return BrainMachineReplacement {*this}.holds(machine);
}

inline void Brain::claimMachineForReplacement(Machine *machine)
{
  if (machine != nullptr) BrainMachineReplacement {*this}.claim(*machine);
}

inline void Brain::noteReplacementBought(const ProdigyPendingAddMachinesOperation& operation)
{
  BrainMachineReplacement {*this}.noteBought(operation);
}

inline std::string Brain::wornMachineOutlook(const Machine& machine)
{
  return BrainMachineReplacement {*this}.outlook(machine);
}

inline bool Brain::machineReplacementIssue(String& subject, String& detail)
{
  return BrainMachineReplacement {*this}.issue(subject, detail);
}
