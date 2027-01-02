#pragma once

// The data that a stateful member leaves on its machine when it ends for good:
// deleted once its shard group is whole again, and kept in every other case.
// Included by prodigy_brain_replication_credentials_unit.cpp.

// Members 0 to 2 form shard group 0 on machines 0 to 2. `lost` was one of
// them, on machine 3.
struct StatefulCopyFixture {
  static constexpr uint16_t app = 0x7201;
  static constexpr uint32_t storageMB = 512;
  ScopedFreshRing ring;
  TestBrain brain;
  NoopBrainIaaS iaas;
  BrainBase *previousBrain = thisBrain;
  Rack rack;
  Machine machines[4];
  ContainerView members[3], lost;
  ApplicationDeployment deployment, successor;
  Mothership control;

  StatefulCopyFixture()
  {
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.masterAuthorityEpoch = 5;
    brain.brainConfig.datacenterFragment = 1;
    thisBrain = &brain;
    rack.uuid = 0x7200;
    for (uint32_t index = 0; index < 4; ++index)
    {
      Machine& machine = machines[index];
      machine.uuid = 0x7210 + index;
      machine.private4 = 0x0a480001 + index;
      machine.state = MachineState::healthy;
      machine.rack = &rack;
      machine.fragment = index + 1;
      machine.runtimeReady = true;
      machine.storageMB_available = 100'000;
      machine.neuron.machine = &machine;
      machine.neuron.connected = machine.neuron.isFixedFile = true;
      machine.neuron.fslot = 100 + index;
      brain.machines.insert(&machine);
      brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
      brain.neurons.insert(&machine.neuron);
      reconnect(machine);
    }
    seedStatefulDeployRequestPlan(deployment.plan, app);
    deployment.plan.config.storageMB = storageMB;
    deployment.plan.stateful.neverShard = false;
    deployment.nShardGroups = 1;
    deployment.state = DeploymentState::running;
    seedStatefulDeployRequestPlan(successor.plan, app);
    successor.plan.config.storageMB = storageMB;
    successor.plan.config.versionID = deployment.plan.config.versionID + 1;
    successor.nShardGroups = 1;
    successor.state = DeploymentState::running;
    serve(deployment);
    for (uint32_t index = 0; index < 3; ++index) seat(members[index], 0x7220 + index, machines[index]);
    seat(lost, 0x7230, machines[3]);
  }

  ~StatefulCopyFixture()
  {
    for (ApplicationDeployment *each : {&deployment, &successor})
    {
      each->containers.clear();
      each->containersByShardGroup.clear();
      each->previous = each->next = nullptr;
    }
    brain.containers.clear();
    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    brain.neurons.clear();
    brain.machinesByUUID.clear();
    brain.machines.clear();
    brain.brains.clear();
    thisBrain = previousBrain;
  }

  void reconnect(Machine& machine, uint64_t version = ProdigyBinaryVersion)
  {
    ++machine.neuron.ioGeneration;
    machine.neuron.reportedBinaryVersion = version;
    machine.neuron.reportedBinaryVersionIOGeneration = machine.neuron.ioGeneration;
    auto& inventory = brain.containerRetirementInventoryByMachine[machine.uuid];
    inventory.authorityEpoch = brain.masterAuthorityEpoch;
    inventory.ioGeneration = machine.neuron.ioGeneration;
    machine.neuron.wBuffer.clear();
  }

  void serve(ApplicationDeployment& version)
  {
    brain.deployments.insert_or_assign(version.plan.config.deploymentID(), &version);
    brain.deploymentsByApp.insert_or_assign(app, &version);
  }

  void seat(ContainerView& member, uint128_t uuid, Machine& machine)
  {
    member.uuid = uuid;
    member.deploymentID = deployment.plan.config.deploymentID();
    member.applicationID = app;
    member.machine = &machine;
    member.isStateful = true;
    member.lifetime = ApplicationLifetime::base;
    member.state = ContainerState::healthy;
    member.reportedHealthy = true;
    member.runtimeReady = true;
    member.fragment = uint8_t(uuid);
    member.explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, app, 0);
    member.setMeshAddress(container_network_subnet6, 1, machine.fragment, member.fragment);
    deployment.containers.insert(&member);
    deployment.containersByShardGroup.insert(0, &member);
    brain.containers.insert_or_assign(uuid, &member);
  }

  void leave(ContainerView& member)
  {
    deployment.containers.erase(&member);
    deployment.containersByShardGroup.eraseEntry(0, &member);
  }

  // As containerDestroyed: the view is off the indexes before the record.
  void end(ContainerView& member)
  {
    leave(member);
    brain.containers.erase(member.uuid);
    member.state = ContainerState::destroyed;
    brain.recordStatefulMemberRetirement(&member);
  }

  // Every version of the members is the one that serves.
  void rollOut(void)
  {
    for (ContainerView& member : members)
    {
      leave(member);
      member.deploymentID = successor.plan.config.deploymentID();
      successor.containers.insert(&member);
      successor.containersByShardGroup.insert(0, &member);
    }
    serve(successor);
  }

  static ProdigyStatefulCopy copyOf(const ContainerView& member)
  {
    ProdigyStatefulCopy copy = {};
    copy.containerUUID = member.uuid;
    copy.deploymentID = member.deploymentID;
    copy.shardGroup = member.shardGroup;
    copy.storageMB = storageMB;
    copy.sinceMs = 1;
    copy.paths.emplace_back("/containers/storages/copy"_ctv);
    return copy;
  }

  void report(Machine& machine, const Vector<ProdigyStatefulCopy>& copies, const Vector<uint128_t>& inUse = {}, bool complete = true)
  {
    ProdigyStatefulCopyList list = {};
    list.machineUUID = machine.uuid;
    list.complete = complete;
    list.copies = copies;
    list.inUse = inUse;
    String serialized, frame;
    BitseryEngine::serialize(serialized, list);
    Message *message = buildNeuronMessage(frame, NeuronTopic::statefulCopies, serialized);
    if (ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()))
      brain.neuronHandler(&machine.neuron, message);
  }

  // The copies that the master names for deletion, and how often it asks.
  std::vector<ProdigyStatefulCopyName> asked(Machine& machine, uint32_t *requests = nullptr)
  {
    std::vector<ProdigyStatefulCopyName> names;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::statefulCopies) return;
      if (requests) *requests += 1;
      uint8_t *args = message->args;
      String serialized;
      Message::extractToStringView(args, serialized);
      ProdigyStatefulCopyRequest request = {};
      if (!BitseryEngine::deserializeSafe(serialized, request) || request.machineUUID != machine.uuid) return;
      for (const auto& name : request.remove) names.push_back(name);
    });
    machine.neuron.wBuffer.clear();
    return names;
  }

  // One heartbeat asks, the machine answers, and the next one decides.
  std::vector<ProdigyStatefulCopyName> decide(void)
  {
    brain.statefulCopiesByMachine.clear();
    brain.statefulCopyRemovalsAskedMs.clear();
    brain.driveStatefulCopies();
    (void)asked(machines[3]);
    report(machines[3], {copyOf(lost)});
    brain.driveStatefulCopies();
    return asked(machines[3]);
  }

  String hold(void)
  {
    return brain.statefulCopyHold(machines[3].uuid, {lost.uuid, lost.deploymentID, lost.shardGroup});
  }
};

// Frames that stop a container on this machine: its UUID, and whether its
// storage stays.
static std::vector<std::pair<uint128_t, bool>> stopsSentTo(Machine& machine)
{
  std::vector<std::pair<uint128_t, bool>> stops;
  forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
    if (NeuronTopic(message->topic) != NeuronTopic::killContainer) return;
    uint8_t *args = message->args;
    uint128_t uuid = 0;
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    stops.push_back({uuid, args != message->terminal()});
  });
  machine.neuron.wBuffer.clear();
  return stops;
}

// The rule itself: every member of the group has the data, so the copy goes.
static void testStatefulCopyIsDeletedOnceItsGroupIsWhole(TestSuite& suite)
{
  StatefulCopyFixture fx;
  auto& brain = fx.brain;
  const auto& records = brain.masterAuthorityRuntimeState.statefulCopies;
  // The new member that takes the place of the lost one still recovers.
  fx.members[2].state = ContainerState::scheduled;
  fx.members[2].reportedHealthy = false;
  fx.end(fx.lost);
  suite.expect(records.size() == 1 && records[0].containerUUID == fx.lost.uuid && records[0].machineUUID == fx.machines[3].uuid &&
                   records[0].deploymentID == fx.lost.deploymentID && records[0].servingDeploymentID == fx.lost.deploymentID &&
                   records[0].nShardGroups == 1 && records[0].served && records[0].storageMB == fx.storageMB &&
                   records[0].doubt == ProdigyStatefulCopyDoubt::none,
               "stateful_copy_is_recorded_when_its_member_ends");
  suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 54, "stateful_copy_record_needs_a_reader");
  suite.expect(fx.decide().empty() && fx.hold().size() > 0, "stateful_copy_is_kept_while_a_member_recovers");

  // It becomes healthy. No machine says anything, and the next heartbeat decides.
  fx.members[2].state = ContainerState::healthy;
  brain.driveStatefulCopies();
  const auto named = fx.asked(fx.machines[3]);
  suite.expect(named.size() == 1 && named[0].containerUUID == fx.lost.uuid && named[0].deploymentID == fx.lost.deploymentID && named[0].shardGroup == 0,
               "stateful_copy_is_deleted_once_its_group_is_whole");
  uint32_t requests = 0;
  for (uint32_t turn = 0; turn < 20; ++turn) brain.driveStatefulCopies();
  suite.expect(fx.asked(fx.machines[3], &requests).empty() && requests == 0, "stateful_copy_deletion_is_not_asked_in_a_loop");

  // Its record goes when the machine no longer has it, and not before.
  fx.report(fx.machines[3], {}, {fx.lost.uuid});
  suite.expect(records.size() == 1, "stateful_copy_in_use_keeps_its_record");
  // The machine still ends the container. It is asked again soon, but not for
  // as long as something else may hold the data.
  auto& listing = brain.statefulCopiesByMachine[fx.machines[3].uuid];
  listing.askedAtMs -= brain.statefulCopyStalePollMs;
  brain.driveStatefulCopies();
  (void)fx.asked(fx.machines[3], &requests);
  suite.expect(requests == 1, "stateful_copy_of_a_member_that_still_ends_is_asked_for_soon");
  // The same when it could not tell yet. What it said before still counts.
  fx.report(fx.machines[3], {}, {}, false);
  listing.askedAtMs -= brain.statefulCopyStalePollMs;
  brain.driveStatefulCopies();
  (void)fx.asked(fx.machines[3], &requests);
  suite.expect(requests == 2 && listing.complete && listing.list.inUse.size() == 1, "stateful_copy_of_a_machine_that_cannot_tell_yet_is_asked_for_soon");
  brain.statefulCopyRecords[0].endedAtMs -= brain.statefulCopyPollMs;
  fx.report(fx.machines[3], {}, {fx.lost.uuid});
  listing.askedAtMs -= brain.statefulCopyStalePollMs;
  brain.driveStatefulCopies();
  (void)fx.asked(fx.machines[3], &requests);
  suite.expect(requests == 2, "stateful_copy_in_use_for_long_is_asked_for_seldom");
  fx.report(fx.machines[3], {}, {}, false);
  suite.expect(records.size() == 1, "stateful_copy_keeps_its_record_until_the_machine_knows_its_containers");
  ProdigyStatefulCopy another = fx.copyOf(fx.lost);
  another.containerUUID = 0x7299;
  fx.report(fx.machines[3], {another}, {}, false);
  suite.expect(records.size() == 1, "stateful_copy_keeps_its_record_while_the_list_may_miss_a_copy");
  fx.report(fx.machines[3], {});
  suite.expect(records.empty() && brain.requiredMasterAuthorityStateReaderVersion() < 54, "stateful_copy_record_ends_with_the_copy");
}

// Each condition alone keeps the copy.
static void testStatefulCopyIsKeptInEveryOtherCase(TestSuite& suite)
{
  using Change = std::function<void(StatefulCopyFixture&)>;
  const std::pair<const char *, Change> changes[] = {
      {"a_member_is_missing", [](auto& fx) { fx.leave(fx.members[0]); }},
      {"a_member_is_not_healthy", [](auto& fx) { fx.members[0].state = ContainerState::crashedRestarting; }},
      {"a_member_is_not_ready", [](auto& fx) { fx.members[0].runtimeReady = false; }},
      {"a_member_process_is_lost", [](auto& fx) { fx.members[0].processLost = true; }},
      {"a_member_recovers_again", [](auto& fx) { fx.members[0].recoveryHeld = true; }},
      {"a_member_may_have_started_empty", [](auto& fx) { fx.members[0].initialEmptyStoreAuthorized = true; }},
      {"a_machine_of_the_group_is_silent", [](auto& fx) { ++fx.machines[0].neuron.ioGeneration; }},
      {"the_deployment_is_deploying", [](auto& fx) { fx.deployment.state = DeploymentState::deploying; }},
      {"a_newer_version_waits", [](auto& fx) { fx.deployment.next = &fx.successor; }},
      {"an_older_version_remains", [](auto& fx) { fx.deployment.previous = &fx.successor; }},
      {"a_newer_version_leads", [](auto& fx) { fx.serve(fx.successor); }},
      {"a_group_is_being_added", [](auto& fx) { (void)fx.brain.openShardGrowth({fx.deployment.plan.config.deploymentID(), 0, false}); }},
      {"a_scale_waits", [](auto& fx) { fx.brain.deferredStatefulScaleIntentRuntimeState.emplace_back().deploymentID = fx.deployment.plan.config.deploymentID(); }},
      {"a_member_waits_for_a_machine", [](auto& fx) { fx.deployment.pendingReplacementGroups.push_back(0); }},
      {"the_application_is_being_scaled", [](auto& fx) { fx.deployment.waitingForManagedSupply = true; }},
      {"a_topology_change_is_pending", [](auto& fx) { fx.deployment.statefulWorkerTopologyUpgradePending = true; }},
      {"the_group_is_gone", [](auto& fx) { fx.brain.statefulCopyRecords[0].shardGroup = 1; fx.brain.statefulCopyRecords[0].nShardGroups = 2; fx.lost.shardGroup = 1; }},
      {"the_master_recovers", [](auto& fx) { fx.brain.recoveringPersistedNeuronInventory = true; }},
      {"the_brain_does_not_lead", [](auto& fx) { fx.brain.weAreMaster = false; }},
      {"the_application_was_removed", [](auto& fx) { fx.brain.deploymentsByApp.clear(); fx.brain.deployments.clear(); }},
      {"no_brain_has_a_record", [](auto& fx) { fx.brain.statefulCopyRecords.clear(); }},
      {"the_record_names_another_machine", [](auto& fx) { fx.brain.statefulCopyRecords[0].machineUUID = fx.machines[0].uuid; }},
      {"the_record_names_another_group", [](auto& fx) { fx.lost.shardGroup = 3; }},
      {"a_majority_was_lost", [](auto& fx) { fx.brain.statefulCopyRecords[0].doubt = ProdigyStatefulCopyDoubt::majorityLost; }},
      {"the_group_started_empty", [](auto& fx) { fx.brain.statefulCopyRecords[0].doubt = ProdigyStatefulCopyDoubt::startedEmpty; }},
      {"a_container_uses_it", [](auto& fx) { fx.brain.containers.insert_or_assign(fx.lost.uuid, &fx.lost); }},
      {"its_container_may_still_run", [](auto& fx) { fx.lost.machine = &fx.machines[3]; (void)fx.brain.supersedeStatefulMembers({&fx.lost}); }},
      {"the_record_is_not_durable", [](auto& fx) { fx.brain.masterAuthorityRuntimeStateDurable = false; }},
      {"the_other_brains_lack_the_record", [](auto& fx) { fx.brain.nBrains = 3; }},
      {"its_neuron_is_older", [](auto& fx) { fx.reconnect(fx.machines[3], ProdigyStatefulCopiesMinimumVersion - 1); }},
  };
  for (const auto& [name, change] : changes)
  {
    StatefulCopyFixture fx;
    fx.end(fx.lost);
    const bool whole = fx.decide().size() == 1;
    change(fx);
    suite.expect(whole && fx.decide().empty(), name);
  }

  // An operator is told that the master still recovers.
  StatefulCopyFixture recovering;
  recovering.end(recovering.lost);
  const bool certain = recovering.hold().empty();
  recovering.brain.recoveringPersistedNeuronInventory = true;
  suite.expect(certain && !recovering.hold().empty(), "stateful_copy_shows_that_the_master_recovers");

  // Two of three members are lost together: what only they had is gone from
  // the group, also when it is whole again.
  StatefulCopyFixture fx;
  fx.members[2].state = ContainerState::scheduled;
  fx.members[2].reportedHealthy = false;
  fx.leave(fx.members[1]);
  fx.brain.containers.erase(fx.members[1].uuid);
  fx.end(fx.lost);
  fx.seat(fx.members[1], fx.members[1].uuid, fx.machines[1]);
  fx.members[2].state = ContainerState::healthy;
  suite.expect(fx.decide().empty() && fx.brain.statefulCopyRecords[0].doubt == ProdigyStatefulCopyDoubt::majorityLost,
               "stateful_copy_is_kept_after_a_majority_was_lost_together");

  // A copy that was certain stops being so when the group starts empty.
  StatefulCopyFixture restarted;
  restarted.end(restarted.lost);
  restarted.brain.noteStatefulStoreStartsEmpty(restarted.app, BrainBase::everyShardGroup);
  suite.expect(restarted.decide().empty() && restarted.brain.masterAuthorityRuntimeState.statefulCopies[0].doubt == ProdigyStatefulCopyDoubt::startedEmpty,
               "stateful_copy_is_kept_after_its_group_started_empty");
}

// A newer version has the data of an older one only through its rollouts.
static void testStatefulCopyOfAnEarlierVersion(TestSuite& suite)
{
  for (const bool linked : {true, false})
  {
    StatefulCopyFixture fx;
    fx.end(fx.lost);
    const uint64_t first = fx.deployment.plan.config.deploymentID(), last = fx.successor.plan.config.deploymentID();
    // Version 2 ran in between, and only the record of its rollout tells.
    if (linked) fx.brain.noteStatefulVersionReplaced(first, first + 0x100);
    fx.brain.noteStatefulVersionReplaced(first + 0x100, last);
    fx.rollOut();
    const auto named = fx.decide();
    suite.expect(linked ? named.size() == 1 && named[0].deploymentID == first : named.empty(),
                 linked ? "stateful_copy_follows_the_rollouts_of_its_application" : "stateful_copy_is_kept_when_a_rollout_is_not_recorded");
  }
  StatefulCopyFixture fx;
  fx.end(fx.lost);
  fx.brain.noteStatefulVersionReplaced(fx.lost.deploymentID, (uint64_t(fx.app + 1) << 48) | 5);
  suite.expect(fx.brain.statefulCopyRecords[0].servingDeploymentID == fx.lost.deploymentID, "stateful_copy_never_follows_another_application");
}

// The next master decides from the replicated record alone.
static void testStatefulCopyRecordReachesTheNextMaster(TestSuite& suite)
{
  StatefulCopyFixture fx;
  fx.end(fx.lost);
  ProdigyPersistentMasterAuthorityPackage package = {};
  fx.brain.capturePersistentMasterAuthorityPackage(package);
  TestBrain next = {};
  next.iaas = &fx.iaas;
  suite.expect(next.applyPersistentMasterAuthorityPackage(package) && next.statefulCopyRecords == fx.brain.statefulCopyRecords &&
                   next.statefulCopyRecords.size() == 1,
               "stateful_copy_record_reaches_the_next_master");
  // It lists nothing that the former one was told.
  ++fx.brain.masterAuthorityEpoch;
  for (Machine& machine : fx.machines) fx.reconnect(machine);
  fx.brain.driveStatefulCopies();
  suite.expect(fx.asked(fx.machines[3]).empty(), "stateful_copy_waits_for_its_machine_to_report_to_a_new_master");
  thisBrain = &fx.brain;
}

// A Brain that can't read the records gets the state without them, and keeps
// every copy when it leads.
static void testStatefulCopyRecordWithAnEarlierBrain(TestSuite& suite)
{
  StatefulCopyFixture fx;
  auto& brain = fx.brain;
  const auto& records = brain.masterAuthorityRuntimeState.statefulCopies;
  BrainView peer = {};
  peer.uuid = 0x7250;
  peer.boottimens = 7250;
  peer.version = ProdigyBinaryVersion;
  peer.connected = peer.isFixedFile = peer.registrationFresh = true;
  peer.fslot = 13;
  brain.brains.insert(&peer);
  brain.nBrains = 2;
  const uint64_t supported = brain.prodigyBrainSupportedCapabilities(&peer);
  const auto acknowledge = [&](uint64_t capabilities) {
    String frame = {};
    brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::acknowledgeCapabilities, capabilities));
    peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
  };
  acknowledge(supported & ~ProdigyStatefulCopiesCapability);
  fx.end(fx.lost);
  suite.expect((supported & ProdigyStatefulCopiesCapability) != 0 && records.empty() && brain.statefulCopyRecords.size() == 1 &&
                   brain.peerCanReceiveMasterAuthorityState(&peer) && brain.requiredMasterAuthorityStateReaderVersion() < 54,
               "stateful_copy_is_not_recorded_for_an_earlier_brain");
  suite.expect(fx.decide().empty(), "stateful_copy_is_kept_while_a_brain_cannot_read_its_record");
  acknowledge(supported);
  suite.expect(records.size() == 1 && brain.peerCanReceiveMasterAuthorityState(&peer), "stateful_copy_is_recorded_once_every_brain_reads_it");
  peer.statefulCopiesCapabilityAcknowledged = false;
  suite.expect(!brain.peerCanReceiveMasterAuthorityState(&peer), "stateful_copy_record_is_never_sent_to_an_earlier_brain");
  acknowledge(supported & ~ProdigyStatefulCopiesCapability);
  suite.expect(records.empty() && brain.peerCanReceiveMasterAuthorityState(&peer), "stateful_copy_record_is_withdrawn_for_an_earlier_brain");
}

// What stops a member keeps its data, unless nobody can need it.
static void testFailedStatefulMemberKeepsItsStorage(TestSuite& suite)
{
  using Stops = std::vector<std::pair<uint128_t, bool>>;
  {
    StatefulCopyFixture fx;
    fx.brain.stopFailedMember(&fx.lost);
    suite.expect(stopsSentTo(fx.machines[3]) == Stops {{fx.lost.uuid, true}}, "failed_member_is_stopped_and_keeps_its_storage");
    fx.lost.reportedHealthy.reset();
    fx.brain.stopFailedMember(&fx.lost);
    suite.expect(stopsSentTo(fx.machines[3]) == Stops {{fx.lost.uuid, true}}, "failed_member_with_an_unknown_past_keeps_its_storage");
    fx.lost.reportedHealthy = false;
    fx.brain.stopFailedMember(&fx.lost);
    fx.end(fx.lost);
    suite.expect(stopsSentTo(fx.machines[3]) == Stops {{fx.lost.uuid, false}} && fx.brain.statefulCopyRecords.empty(),
                 "member_that_never_served_leaves_no_storage");
  }
  // An older Neuron would delete the storage, so it is not told yet.
  StatefulCopyFixture fx;
  fx.reconnect(fx.machines[3], ProdigyStatefulCopiesMinimumVersion - 1);
  fx.brain.stopFailedMember(&fx.lost);
  fx.end(fx.lost);
  fx.brain.resendOutstandingKills(&fx.machines[3]);
  suite.expect(stopsSentTo(fx.machines[3]).empty() && fx.brain.memberSuperseded(fx.lost.uuid) && fx.brain.statefulCopyRecords.size() == 1,
               "stop_waits_for_a_neuron_that_keeps_the_storage");
  suite.expect(!fx.brain.containers.contains(fx.lost.uuid) && !fx.deployment.containers.contains(&fx.lost) &&
                   fx.brain.containerRuntimeStateRetired(fx.brain.masterAuthorityRuntimeState, fx.lost.uuid),
               "member_with_a_waiting_stop_never_serves_again");
  fx.reconnect(fx.machines[3]);
  fx.brain.resendOutstandingKills(&fx.machines[3]);
  suite.expect(stopsSentTo(fx.machines[3]) == Stops {{fx.lost.uuid, true}}, "waiting_stop_is_sent_to_the_newer_neuron");

  // A confirmed plain stop deletes the storage, so nothing is recorded.
  StatefulCopyFixture stopped;
  String frame = {};
  stopped.lost.state = ContainerState::destroying;
  stopped.brain.neuronHandler(&stopped.machines[3].neuron, buildNeuronMessage(frame, NeuronTopic::killContainer, uint128_t(stopped.lost.uuid)));
  suite.expect(stopped.lost.storageDeleted, "confirmed_stop_deletes_the_storage");
  stopped.end(stopped.lost);
  suite.expect(stopped.brain.statefulCopyRecords.empty(), "stopped_member_leaves_no_copy");
}

// A copy takes space until it is gone, whoever knows of it.
static void testStatefulCopiesTakeStorage(TestSuite& suite)
{
  StatefulCopyFixture fx;
  Machine& machine = fx.machines[3];
  const int32_t before = machine.storageMB_available;
  fx.end(fx.lost);
  suite.expect(machine.storageMB_available == before - int32_t(fx.storageMB), "stateful_copy_takes_storage_as_soon_as_its_member_ends");
  ProdigyStatefulCopy unknown = fx.copyOf(fx.lost);
  unknown.containerUUID = 0x7299;
  unknown.storageMB = 2'048;
  fx.brain.driveStatefulCopies();
  fx.report(machine, {fx.copyOf(fx.lost), unknown});
  suite.expect(machine.storageMB_available == before - int32_t(fx.storageMB) - 2'048, "unknown_stateful_copy_takes_storage");
  fx.brain.driveStatefulCopies();
  suite.expect(machine.storageMB_available == before - int32_t(fx.storageMB) - 2'048, "stateful_copies_are_charged_once");
  MachineConfig config = {};
  machine.totalLogicalCores = 8;
  machine.totalMemoryMB = 16'384;
  machine.totalStorageMB = 200'000;
  (void)fx.brain.applyConfiguredMachineCapacity(&machine, config, false);
  const int32_t rebuilt = machine.storageMB_available;
  suite.expect(rebuilt == int32_t(machine.ownedStorageMB - fx.storageMB - 2'048), "stateful_copies_stay_charged_when_the_capacity_is_rebuilt");
  fx.report(machine, {unknown});
  suite.expect(machine.storageMB_available == rebuilt + int32_t(fx.storageMB), "deleted_stateful_copy_returns_its_storage");
  // The same data under a container again is the container's to charge.
  fx.brain.containers.insert_or_assign(unknown.containerUUID, &fx.lost);
  fx.brain.driveStatefulCopies();
  suite.expect(machine.storageMB_available == rebuilt + int32_t(fx.storageMB) + 2'048, "stateful_copy_in_use_is_not_charged_twice");
  fx.brain.containers.erase(unknown.containerUUID);
}

// What an operator sees and may do.
static void testStatefulCopyCommands(TestSuite& suite)
{
  StatefulCopyFixture fx;
  auto& brain = fx.brain;
  Machine& machine = fx.machines[3];
  brain.brainConfig.clusterUUID = 0x7300;
  (void)brain.reservedApplicationNamesByID.insert_or_assign(fx.app, String("Orders"_ctv));
  const auto ask = [&](StatefulCopies request) {
    request.clusterUUID = 0x7300;
    String bytes, frame;
    BitseryEngine::serialize(bytes, request);
    Message *message = buildMothershipMessage(frame, MothershipTopic::statefulCopies, bytes);
    StatefulCopies response = {};
    if (!ProdigyIngressValidation::extractStatefulCopiesRequest(message->args, message->terminal(), response)) return response;
    brain.answerStatefulCopies(response);
    if (!prodigyStatefulCopiesResponseValid(request, response)) response.failure = "invalid"_ctv;
    return response;
  };
  const auto remove = [&](bool acceptLastCopy) {
    StatefulCopies request = {};
    request.action = StatefulCopies::remove;
    request.machineUUID = machine.uuid;
    request.containerUUID = fx.lost.uuid;
    request.acceptLastCopy = acceptLastCopy;
    return ask(request);
  };
  const auto says = [](const String& text, std::string_view part) {
    return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(part) != std::string_view::npos;
  };

  suite.expect(says(remove(true).failure, "has not reported"), "stateful_copy_removal_waits_for_the_machine");
  fx.members[0].state = ContainerState::scheduled;
  fx.end(fx.lost);
  StatefulCopies listed = ask({});
  suite.expect(listed.success && listed.copies.size() == 1 && !listed.copies[0].onMachine && says(listed.copies[0].reason, "not listed it yet"),
               "stateful_copy_is_listed_from_its_record");
  ProdigyStatefulCopy unknown = fx.copyOf(fx.lost);
  unknown.containerUUID = 0x7299;
  unknown.deploymentID = 0;
  brain.driveStatefulCopies();
  fx.report(machine, {fx.copyOf(fx.lost), unknown});
  listed = ask({});
  suite.expect(listed.copies.size() == 2 && listed.copies[0].containerUUID == fx.lost.uuid && listed.copies[0].onMachine &&
                   listed.copies[0].applicationName == "Orders"_ctv && listed.copies[0].storageMB == fx.storageMB && listed.copies[0].sinceMs == 1 &&
                   says(listed.copies[0].reason, "shard group 0 has 2 healthy members with its data, and needs 3") &&
                   listed.copies[1].containerUUID == unknown.containerUUID && says(listed.copies[1].reason, "no Brain has a record"),
               "stateful_copies_are_listed_with_their_reasons");
  (void)fx.asked(machine);

  const StatefulCopies refused = remove(false);
  suite.expect(!refused.success && says(refused.failure, "may be the last copy") && says(refused.failure, "acceptLastCopy") && fx.asked(machine).empty(),
               "stateful_copy_of_a_group_that_is_not_whole_needs_the_flag");
  suite.expect(remove(true).success && fx.asked(machine).size() == 1, "stateful_copy_is_deleted_with_the_flag");
  StatefulCopies one = {};
  one.machineUUID = machine.uuid;
  one.containerUUID = fx.lost.uuid;
  suite.expect(!ask(one).current, "stateful_copy_list_is_not_current_before_the_machine_answers");
  ProdigyStatefulCopy deleting = fx.copyOf(fx.lost);
  deleting.deleting = true;
  fx.report(machine, {deleting, unknown});
  listed = ask(one);
  suite.expect(listed.current && listed.copies.size() == 1 && listed.copies[0].deleting, "stateful_copy_is_listed_while_it_is_deleted");

  brain.containers.insert_or_assign(fx.lost.uuid, &fx.lost);
  suite.expect(says(remove(true).failure, "a container uses this data"), "stateful_copy_in_use_is_never_deleted");
  brain.containers.erase(fx.lost.uuid);
  fx.report(machine, {unknown}, {fx.lost.uuid});
  suite.expect(says(remove(true).failure, "no copy of that container that is free"), "stateful_copy_that_the_machine_uses_is_never_deleted");
  fx.report(machine, {fx.copyOf(fx.lost)});
  (void)brain.supersedeStatefulMembers({&fx.lost});
  suite.expect(says(remove(true).failure, "has not confirmed"), "stateful_copy_whose_container_may_run_is_never_deleted");
  fx.reconnect(machine, ProdigyStatefulCopiesMinimumVersion - 1);
  suite.expect(says(remove(true).failure, "too old"), "stateful_copy_is_never_deleted_through_an_older_neuron");
  listed = ask({});
  suite.expect(listed.copies.size() == 1 && says(listed.copies[0].reason, "the stop waits until Prodigy is updated"), "stateful_copy_shows_its_waiting_stop");
  machine.neuron.connected = false;
  suite.expect(says(remove(true).failure, "is away"), "stateful_copy_removal_needs_its_machine");
  StatefulCopies other = {};
  other.action = StatefulCopies::remove;
  other.machineUUID = 0x7fff;
  other.containerUUID = 1;
  suite.expect(says(ask(other).failure, "no machine of this cluster"), "stateful_copy_removal_names_a_machine");
  brain.weAreMaster = false;
  suite.expect(says(remove(true).failure, "not the master"), "stateful_copy_removal_needs_the_master");
}

// A machine whose storage failed leaves with its drives. What may be the last
// copy on them holds it until an operator gives that up.
static void testFailedStorageWaitsForTheLastCopy(TestSuite& suite)
{
  enum class Copy { doubted, superseded, ofARemovedApplication, unlisted, unrecordedAndHidden, ofAGroupThatIsShortNow, ofALostMember, beingDeleted, neverHealthy, unreadable, spare };
  for (const Copy copy : {Copy::doubted, Copy::superseded, Copy::ofARemovedApplication, Copy::unlisted, Copy::unrecordedAndHidden,
                          Copy::ofAGroupThatIsShortNow, Copy::ofALostMember, Copy::beingDeleted, Copy::neverHealthy, Copy::unreadable, Copy::spare})
  {
    StatefulCopyFixture fx;
    auto& brain = fx.brain;
    Machine& machine = fx.machines[3];
    const bool doubted = copy == Copy::doubted || copy == Copy::superseded || copy == Copy::unlisted;
    brain.brainConfig.clusterUUID = 0x7300;
    brain.holdRuntimePersistence = true;
    (void)brain.reservedApplicationNamesByID.insert_or_assign(fx.app, String("Orders"_ctv));
    const auto says = [&](std::string_view part) {
      const String& text = machine.hardwareFailureReport;
      return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(part) != std::string_view::npos;
    };
    const auto stays = [&] {
      String frame;
      brain.neuronHandler(&machine.neuron, buildNeuronMessage(frame, NeuronTopic::hardwareFailure, "container storage failed: /mnt/data: Input/output error"_ctv));
      return machine.state == MachineState::healthy;
    };
    const auto ask = [&](uint8_t action, bool acceptLastCopy) {
      StatefulCopies request = {};
      request.clusterUUID = 0x7300;
      request.action = action;
      request.machineUUID = machine.uuid;
      request.containerUUID = fx.lost.uuid;
      request.acceptLastCopy = acceptLastCopy;
      brain.answerStatefulCopies(request);
      return request;
    };

    ContainerView other;
    if (copy == Copy::unrecordedAndHidden)
    {
      fx.seat(other, 0x7231, machine);
      fx.end(other);
    }
    // Two members of its group were gone when it ended. They came back.
    fx.members[0].processLost = fx.members[1].processLost = doubted;
    if (copy == Copy::neverHealthy) fx.lost.reportedHealthy = false;
    if (copy == Copy::ofALostMember) fx.lost.processLost = true;
    else fx.end(fx.lost);
    fx.members[0].processLost = fx.members[1].processLost = false;
    if (copy == Copy::superseded) brain.supersededMembers.push_back(ProdigySupersededMember {fx.lost.uuid, machine.uuid});
    if (copy == Copy::ofARemovedApplication) brain.deploymentsByApp.erase(fx.app);
    if (copy == Copy::unrecordedAndHidden) std::erase_if(brain.statefulCopyRecords, [&](const auto& record) { return record.containerUUID == fx.lost.uuid; });
    // These lost members after it had ended. One may be replaced later.
    if (copy == Copy::ofAGroupThatIsShortNow || copy == Copy::ofALostMember || copy == Copy::beingDeleted || copy == Copy::neverHealthy)
      fx.members[0].processLost = fx.members[1].processLost = true;
    if (copy == Copy::unreadable || copy == Copy::spare) fx.members[0].processLost = true;
    brain.driveStatefulCopies();
    suite.expect(stays() && says(copy == Copy::ofALostMember ? "only 1 healthy members" : "its replacement waits: it has not told yet what data"),
                 "failed_storage_waits_for_the_list_of_copies");

    if (copy == Copy::unlisted || copy == Copy::unrecordedAndHidden)
    {
      if (copy == Copy::unlisted) fx.report(machine, {}, {}, false);
      else
      {
        // Connected for long. Now the storage hides one of its copies.
        fx.report(machine, {fx.copyOf(fx.lost), fx.copyOf(other)});
        brain.statefulCopiesByMachine[machine.uuid].partialSinceMs -= brain.statefulCopyListingPatienceMs;
        fx.report(machine, {fx.copyOf(other)}, {}, false);
      }
      suite.expect(stays() && says("has not told yet"), "failed_storage_gets_time_for_a_full_list");
      brain.statefulCopiesByMachine[machine.uuid].partialSinceMs -= brain.statefulCopyListingPatienceMs;
    }
    else if (copy == Copy::beingDeleted || copy == Copy::unreadable)
    {
      ProdigyStatefulCopy listed = fx.copyOf(fx.lost);
      listed.deleting = copy == Copy::beingDeleted;
      if (copy == Copy::unreadable) listed.deploymentID = listed.shardGroup = 0;
      fx.report(machine, {listed});
    }
    else if (copy == Copy::superseded) fx.report(machine, {}, {fx.lost.uuid});
    else fx.report(machine, {fx.copyOf(fx.lost)});
    if (copy == Copy::spare || copy == Copy::unreadable || copy == Copy::neverHealthy)
    {
      suite.expect(!fx.hold().empty() && !stays(), "failed_storage_does_not_wait_for_a_copy_that_its_group_can_spare");
      brain.finishRuntimePersistence(false);
      continue;
    }
    suite.expect(stays() && says("it still has data of Orders shard group 0: ") && says("deleteStatefulCopy for container ") &&
                     says(doubted ? "lost a majority of its members" : copy == Copy::ofARemovedApplication ? "its application was removed"
                              : copy == Copy::unrecordedAndHidden ? "no Brain has a record" : "only 1 healthy members of shard group 0"),
                 "failed_storage_waits_for_what_may_be_the_last_copy");
    if (copy == Copy::ofAGroupThatIsShortNow)
    {
      fx.members[0].processLost = false;
      suite.expect(!stays(), "failed_storage_goes_once_a_majority_has_the_data");
      brain.finishRuntimePersistence(false);
      continue;
    }
    if (copy == Copy::unrecordedAndHidden)
    {
      const StatefulCopies listed = ask(StatefulCopies::list, false);
      suite.expect(listed.copies.size() == 1 && listed.copies[0].onMachine && !listed.copies[0].deleting, "copy_on_partly_listed_storage_can_be_extracted");
    }
    (void)fx.asked(machine);
    suite.expect(!ask(StatefulCopies::remove, false).success && stays(), "last_copy_on_failed_storage_needs_the_flag");
    suite.expect(ask(StatefulCopies::remove, true).success, "last_copy_on_failed_storage_can_be_given_up");
    const bool mayRun = copy == Copy::superseded || copy == Copy::ofALostMember;
    suite.expect(fx.asked(machine).size() == (mayRun || copy == Copy::beingDeleted ? 0 : 1), "no_machine_deletes_the_data_of_a_container_that_may_still_run");
    const StatefulCopies listed = ask(StatefulCopies::list, false);
    suite.expect(listed.current && listed.copies.size() == 1 && listed.copies[0].onMachine && listed.copies[0].deleting,
                 "copy_that_was_given_up_is_listed_as_going");
    suite.expect(!stays(), "failed_storage_goes_once_its_last_copy_is_given_up");
    brain.finishRuntimePersistence(false);
  }
}
