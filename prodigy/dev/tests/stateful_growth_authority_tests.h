#pragma once

// The durable record of the shard groups that are being added, and of the
// members that a group started again leaves behind. Included by
// prodigy_brain_replication_credentials_unit.cpp.

// A Brain that can't read the record gets the state without it, and neither
// blocks the state nor lets a later master rely on an earlier copy.
static void testShardGrowthRecordWithAnEarlierBrain(TestSuite& suite)
{
  OSUpdateRolloutFixture fx;
  if (!suite.require(fx.ready, "shard_growth_mixed_fixture")) return;
  auto& brain = fx.brain;
  const auto& state = brain.masterAuthorityRuntimeState;
  BrainView peer = {};
  peer.uuid = 0x7630;
  peer.boottimens = 7630;
  peer.version = ProdigyBinaryVersion;
  peer.connected = peer.isFixedFile = peer.registrationFresh = true;
  peer.fslot = 13;
  brain.brains.insert(&peer);
  brain.nBrains = 2;
  const uint64_t supported = brain.prodigyBrainSupportedCapabilities(&peer);
  const auto acknowledge = [&](uint64_t capabilities) {
    String frame = {};
    brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::acknowledgeCapabilities, capabilities));
    // Acknowledged only over AEGIS, which this peer does not negotiate.
    peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
  };
  suite.expect((supported & ProdigyShardGrowthCapability) != 0, "shard_growth_capability_is_offered");
  acknowledge(supported & ~ProdigyShardGrowthCapability);
  constexpr uint64_t deploymentID = 0x0003000000000001;
  (void)brain.openShardGrowth({deploymentID, 1, false});
  ContainerView lost = {};
  lost.uuid = 0x7640;
  lost.machine = fx.machines[2];
  lost.processLost = true;
  suite.expect(brain.shardGrowth(deploymentID) != nullptr && state.shardGrowths.empty() && brain.peerCanReceiveMasterAuthorityState(&peer),
               "shard_growth_is_not_recorded_for_an_earlier_brain");
  suite.expect(!brain.supersedeStatefulMembers({&lost}) && state.supersededMembers.empty() && brain.memberSuperseded(lost.uuid),
               "superseded_member_is_not_durable_with_an_earlier_brain");
  suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 0, "shard_growth_withheld_needs_no_newer_reader");
  acknowledge(supported);
  suite.expect(state.shardGrowths.size() == 1 && state.supersededMembers.size() == 1 && brain.peerCanReceiveMasterAuthorityState(&peer) &&
                   brain.requiredMasterAuthorityStateReaderVersion() == 52,
               "shard_growth_is_recorded_once_every_brain_reads_it");
  acknowledge(supported & ~ProdigyShardGrowthCapability);
  suite.expect(state.shardGrowths.empty() && state.supersededMembers.empty() && brain.shardGrowth(deploymentID) != nullptr &&
                   brain.peerCanReceiveMasterAuthorityState(&peer),
               "shard_growth_record_is_withdrawn_for_an_earlier_brain");
  brain.brains.clear();
}

// The earlier groups may delete their copy only when no Brain that may lead
// next still has the record.
static void testShardGrowthRecordEndsOnEveryBrain(TestSuite& suite)
{
  StatefulReseedFixture fx;
  auto& brain = fx.brain;
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.clear();
  BrainView peer = {};
  peer.uuid = 0x7650;
  peer.boottimens = 7650;
  peer.version = ProdigyBinaryVersion;
  peer.connected = peer.isFixedFile = peer.registrationFresh = true;
  peer.fslot = 23;
  brain.brains.insert(&peer);
  brain.nBrains = 2;
  brain.hasAuthoritativeTopology = true;
  for (uint128_t uuid : {fx.self.uuid, peer.uuid})
  {
    auto& member = brain.authoritativeTopology.machines.emplace_back();
    member.uuid = uuid;
    member.isBrain = true;
  }
  String frame = {};
  brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::acknowledgeCapabilities, brain.prodigyBrainSupportedCapabilities(&peer)));
  peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
  (void)brain.openShardGrowth({fx.deploymentID, 1, false});
  const uint64_t closed = brain.closeShardGrowth(fx.deploymentID);
  const auto acknowledged = [&](uint64_t generation) {
    auto& tracking = brain.masterAuthorityReplicationByPeer[&peer];
    tracking.uuid = peer.uuid;
    tracking.bootNs = peer.boottimens;
    tracking.ioGeneration = peer.ioGeneration;
    tracking.transportEpoch = peer.transportEpoch;
    tracking.fileSlot = peer.fslot;
    tracking.acknowledgedGeneration = generation;
  };
  brain.masterAuthorityPersistencePending = 0;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = closed;
  acknowledged(closed - 1);
  suite.expect(brain.masterAuthorityRuntimeState.shardGrowths.empty() && !brain.authorityRevisionHeld(closed),
               "shard_growth_end_waits_for_the_other_brain");
  acknowledged(closed);
  suite.expect(brain.authorityRevisionHeld(closed), "shard_growth_end_is_held_by_every_brain");
  peer.connected = peer.registrationFresh = false;
  suite.expect(!brain.authorityRevisionHeld(closed), "shard_growth_end_waits_for_a_brain_that_is_down");
  peer.connected = peer.registrationFresh = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = closed - 1;
  suite.expect(!brain.authorityRevisionHeld(closed), "shard_growth_end_waits_for_this_brains_disk");
  brain.masterAuthorityReplicationByPeer.clear();
  brain.brains.clear();
  brain.nBrains = 1;
}

// A member whose place was taken while its machine was away comes back with
// it. It is stopped, also by a later master, and never joins the new ones.
static void testSupersededMemberReturningIsStopped(TestSuite& suite)
{
  for (const bool masterChanged : {false, true})
  {
    TestBrain former = {}, successor = {};
    TestBrain& brain = masterChanged ? successor : former;
    NoopBrainIaaS iaas = {};
    BrainBase *previousBrain = thisBrain;
    Rack rack = {};
    rack.uuid = 62'046;
    Machine machine = {};
    machine.uuid = uint128_t(0x5409);
    machine.rack = &rack;
    machine.neuron.machine = &machine;
    machine.neuron.ioGeneration = machine.neuron.reportedBinaryVersionIOGeneration = 1;
    machine.neuron.reportedBinaryVersion = ProdigyBinaryVersion;
    ApplicationDeployment deployment = {};
    seedStatefulDeployRequestPlan(deployment.plan, 62'046);
    deployment.nShardGroups = 2;
    ContainerView lost = {};
    for (TestBrain *each : {&former, &successor})
    {
      each->brainConfig.datacenterFragment = 1;
      each->iaas = &iaas;
      each->weAreMaster = true;
      each->noMasterYet = false;
      each->nBrains = 1;
    }
    thisBrain = &former;
    lost.uuid = uint128_t(0x5410);
    lost.deploymentID = deployment.plan.config.deploymentID();
    lost.applicationID = deployment.plan.config.applicationID;
    lost.machine = &machine;
    lost.lifetime = ApplicationLifetime::base;
    lost.state = ContainerState::scheduled;
    lost.processLost = true;
    lost.fragment = 12;
    lost.createdAtMs = 123'459;
    lost.isStateful = true;
    lost.shardGroup = 1;
    lost.explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, lost.applicationID, 1);
    prodigyPopulateDefaultStatefulTopology(lost.explicitStatefulTopology, 1, deployment.plan.config);

    machine.state = MachineState::missing;
    suite.expect(!former.lostStatefulMemberGone(&lost), "superseded_member_may_still_run_on_a_missing_machine");
    (void)former.supersedeStatefulMembers({&lost});
    if (masterChanged)
    {
      ProdigyPersistentMasterAuthorityPackage package = {};
      former.capturePersistentMasterAuthorityPackage(package);
      suite.require(successor.applyPersistentMasterAuthorityPackage(package), "superseded_member_record_reaches_the_next_master");
      thisBrain = &successor;
      successor.weAreMaster = true;
    }
    suite.expect(brain.memberSuperseded(lost.uuid), masterChanged ? "superseded_member_is_known_to_the_next_master" : "superseded_member_is_known");
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);
    brain.deployments.insert_or_assign(lost.deploymentID, &deployment);
    brain.deploymentsByApp.insert_or_assign(lost.applicationID, &deployment);

    // The machine is back and reports the member as running.
    machine.state = MachineState::healthy;
    ContainerView reported = lost;
    reported.processLost = false;
    reported.state = ContainerState::healthy;
    reported.runtimeReady = true;
    reported.setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment, 0x1236, reported.fragment);
    reported.addresses.emplace_back(reported.meshAddress, uint8_t(128));
    String upload = {}, serialized = {};
    const uint32_t header = Message::appendHeader(upload, NeuronTopic::stateUpload);
    local_container_subnet6 fragment = {};
    fragment.dpfx = 1;
    fragment.mpfx[1] = 0x12;
    fragment.mpfx[2] = 0x36;
    Message::appendAlignedBuffer<Alignment::one>(upload, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
    BitseryEngine::serialize(serialized, reported.generatePlan(deployment.plan, deployment.nShardGroups));
    Message::appendValue(upload, serialized);
    Message::finish(upload, header);
    brain.neuronHandler(&machine.neuron, reinterpret_cast<Message *>(upload.data()));
    suite.expect(machine.runtimeReady && !brain.containers.contains(lost.uuid) && deployment.containers.empty() &&
                     !deployment.containersByShardGroup.hasEntriesFor(1),
                 "superseded_member_never_joins_its_deployment");
    suite.expect(brain.outstandingKills(&machine).contains(lost.uuid), "superseded_member_is_to_be_stopped");
    machine.neuron.wBuffer.clear();
    brain.resendOutstandingKills(&machine);
    bool killed = false;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
      if (NeuronTopic(queued->topic) != NeuronTopic::killContainer) return;
      uint8_t *args = queued->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      killed |= uuid == lost.uuid && args != queued->terminal(); // and keeps its storage
    });
    suite.expect(killed, "superseded_member_is_stopped_on_its_machine");
    String answer = {};
    brain.neuronHandler(&machine.neuron, buildNeuronMessage(answer, NeuronTopic::killContainer, uint128_t(lost.uuid)));
    suite.expect(!brain.memberSuperseded(lost.uuid) && brain.masterAuthorityRuntimeState.supersededMembers.empty() &&
                     brain.outstandingKills(&machine).empty(),
                 "superseded_member_is_forgotten_once_it_stopped");

    brain.deployments.clear();
    brain.deploymentsByApp.clear();
    brain.neurons.clear();
    brain.machinesByUUID.clear();
    brain.machines.clear();
    thisBrain = previousBrain;
  }
}

// What proves that a lost member can't return: its machine's current report,
// or the machine's retirement. A missing machine proves nothing.
static void testLostStatefulMemberIsProvenGone(TestSuite& suite)
{
  StatefulReseedFixture fx;
  auto& brain = fx.brain;
  fx.stale->processLost = true;
  auto& inventory = brain.containerRetirementInventoryByMachine[fx.machine.uuid];
  inventory.authorityEpoch = brain.masterAuthorityEpoch;
  inventory.ioGeneration = fx.machine.neuron.ioGeneration;
  inventory.present.insert(fx.staleUUID);
  fx.machine.runtimeReady = true;
  suite.expect(!brain.lostStatefulMemberGone(fx.stale), "lost_member_that_its_machine_reports_is_not_gone");
  suite.expect(brain.everyMachineReportedItsContainers(), "every_machine_reported");
  inventory.present.erase(fx.staleUUID);
  suite.expect(brain.lostStatefulMemberGone(fx.stale), "lost_member_missing_from_the_current_report_is_gone");
  ++fx.machine.neuron.ioGeneration;
  suite.expect(!brain.lostStatefulMemberGone(fx.stale) && !brain.everyMachineReportedItsContainers(), "an_earlier_report_proves_nothing");
  --fx.machine.neuron.ioGeneration;
  fx.machine.state = MachineState::missing;
  suite.expect(!brain.lostStatefulMemberGone(fx.stale) && !brain.everyMachineReportedItsContainers(), "a_missing_machine_proves_nothing");
  fx.machine.state = MachineState::healthy;
}
