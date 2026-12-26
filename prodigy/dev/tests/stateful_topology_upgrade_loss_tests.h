#pragma once

// A store of three members on the first three of seven machines, whose worker
// topology upgrade builds a new cohort of three on the others. Every Neuron is
// connected and can confirm a stop.
struct TopologyUpgradeFixture
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  static constexpr uint32_t machineCount = 7;

  ScopedFreshRing ring = {};
  TestNeuron local = {};
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  ApplicationDeployment *deployment = new ApplicationDeployment();
  Machine machines[machineCount] = {};
  Rack racks[machineCount] = {};
  ProdigyTransportTLSStream neurons[machineCount] = {};
  std::unique_ptr<ElectedMasterOfThree> elected;
  uint128_t original[3] = {0x7a562000, 0x7a562001, 0x7a562002};
  uint128_t fresh = 0;
  uint64_t id = 0;
  bool connected = true;

  explicit TopologyUpgradeFixture(uint16_t applicationID, bool allMasters = true)
  {
    local.uuid = 0x7a560001;
    thisNeuron = &local;
    thisBrain = &brain;
    brain.iaas = &iaas;
    brain.brainConfig.datacenterFragment = 1;
    brain.weAreMaster = true;
    brain.nBrains = 1;
    brain.hasAuthoritativeTopology = true;
    ClusterMachine self = {};
    self.uuid = local.uuid;
    self.isBrain = true;
    brain.authoritativeTopology.machines.push_back(self);
    brain.masterAuthorityEpoch = 0x7a56;
    brain.masterAuthorityRuntimeState.generation = 70;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 70;
    brain.holdRuntimePersistence = true;

    deployment->plan = makeDeploymentPlan(applicationID, 1);
    auto& plan = deployment->plan;
    plan.isStateful = true;
    plan.config.type = ApplicationType::stateful;
    plan.config.nLogicalCores = 1;
    plan.config.memoryMB = 512;
    plan.config.storageMB = 1024;
    plan.stateful.writerMode = allMasters ? StatefulWriterMode::allMasters : StatefulWriterMode::localSingleWriter;
    plan.moveConstructively = true;
    prodigyDeriveStatefulServicePrefixes(plan.stateful, applicationID);
    deployment->nShardGroups = 1;
    deployment->state = DeploymentState::running;
    id = plan.config.deploymentID();
    brain.deployments.insert_or_assign(id, deployment);
    brain.deploymentsByApp.insert_or_assign(applicationID, deployment);
    brain.deploymentPlans.insert_or_assign(id, plan);

    const ApplicationConfig& base = plan.config;
    std::array<uint8_t, 32> psk = {};
    psk.fill(0x56);
    for (uint32_t i = 0; i < machineCount; ++i)
    {
      Machine& machine = machines[i];
      racks[i].uuid = 0x7a563000 + i;
      machine.rack = &racks[i];
      racks[i].machines.insert(&machine);
      brain.racks.insert_or_assign(racks[i].uuid, &racks[i]);
      machine.uuid = 0x7a561000 + i;
      machine.slug.assign("topology-upgrade"_ctv);
      machine.lifetime = MachineLifetime::owned;
      machine.hardware.cpu.architecture = base.architecture;
      machine.rackUUID = racks[i].uuid;
      machine.private4 = 0x0a7a5600 + i;
      machine.state = MachineState::healthy;
      machine.runtimeReady = true;
      machine.fragment = machine.reportedFragment = 100 + i;
      machine.reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
      machine.totalLogicalCores = machine.ownedLogicalCores = 8;
      machine.totalMemoryMB = machine.ownedMemoryMB = 16'384;
      machine.totalStorageMB = machine.ownedStorageMB = 65'536;
      const int count = i < 3;
      machine.nLogicalCores_available = 8 - count;
      machine.memoryMB_available = 16'384 - count * int32_t(base.totalMemoryMB());
      machine.storageMB_available = 65'536 - count * int32_t(base.totalStorageMB());
      seedPlacementInventory(machine, 8192, 57'344);
      if (count) machine.storageReserved.adjust(base, count);
      NeuronView& neuron = machine.neuron;
      neuron.machine = &machine;
      neuron.isFixedFile = neuron.connected = neuron.pendingSend = neuron.artifactChunksEnabled = true;
      neuron.fslot = int(100 + i);
      neuron.ioGeneration = 1;
      neuron.artifactCapabilityPending = false;
      neuron.verifiedInstalledBundleSHA256.assign("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
      neuron.verifiedInstalledBundleIOGeneration = neuron.ioGeneration;
      neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
      reserveTransportStream(neuron);
      reserveTransportStream(neurons[i]);
      connected = connected && neuron.beginTransportAEGIS(false, psk.data(), "upgrade-neuron"_ctv, local.uuid, machine.uuid) &&
          neurons[i].beginTransportAEGIS(true, psk.data(), "upgrade-neuron"_ctv, machine.uuid, local.uuid) &&
          completeTransportHandshake(neuron, neurons[i]);
      brain.machines.insert(&machine);
      brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
      brain.neurons.insert(&neuron);
      reports(machine);
      MachineConfig config = {};
      config.slug = machine.slug;
      config.nLogicalCores = 8;
      config.nMemoryMB = 16'384;
      config.nStorageMB = 65'536;
      brain.brainConfig.configBySlug.insert_or_assign(config.slug, config);
    }
    for (uint32_t i = 0; i < 3; ++i)
    {
      auto *member = new ContainerView();
      member->uuid = original[i];
      member->deploymentID = id;
      member->applicationID = applicationID;
      member->machine = &machines[i];
      member->isStateful = true;
      member->fragment = i + 1;
      member->state = ContainerState::healthy;
      member->runtimeReady = true;
      member->lifetime = ApplicationLifetime::base;
      member->runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(base));
      member->runtime_memoryMB = base.totalMemoryMB();
      member->runtime_storageMB = base.totalStorageMB();
      member->setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment, machines[i].fragment, member->fragment);
      member->addresses.emplace_back(member->meshAddress, uint8_t(128));
      const auto roles = member->explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(plan.stateful, applicationID, 0);
      auto& topology = member->explicitStatefulTopology;
      topology.topologyEpoch = topology.sourceEpoch = topology.targetEpoch = 7;
      topology.workerCount = 1;
      topology.servingMode = StatefulTopologyServingMode::serve;
      member->advertisements.emplace(roles.seeding,
          Advertisement(roles.seeding, ContainerState::healthy, ContainerState::destroying, uint16_t(32000 + i)));
      member->clientListenerPort = uint16_t(31000 + i);
      if (allMasters || i == 0) member->advertisements.emplace(roles.client,
          Advertisement(roles.client, ContainerState::healthy, ContainerState::destroying, member->clientListenerPort));
      deployment->countPerMachine[&machines[i]]++;
      deployment->countPerRack[machines[i].rack]++;
      deployment->racksByShardGroup[0].insert(machines[i].rack);
      brain.containers.insert_or_assign(member->uuid, member);
      machines[i].upsertContainerIndexEntry(id, member);
      deployment->containers.insert(member);
      deployment->containersByShardGroup.insert(0, member);
      member->reconcileMeshAgainstState(false); // It offers a seed.
    }
    deployment->recomputeStatefulBaseTargetFromShardGroups();
    deployment->nDeployedBase = deployment->nHealthyBase = 3;
  }

  ~TopologyUpgradeFixture()
  {
    elected.reset();
    Vector<ContainerView *> members;
    for (auto *member : deployment->containers) members.push_back(member);
    for (auto *member : members)
    {
      member->machine->removeContainerIndexEntry(member->deploymentID, member);
      brain.containers.erase(member->uuid);
      delete member;
    }
    deployment->containers.clear();
    brain.deploymentsByApp.erase(deployment->plan.config.applicationID);
    brain.deployments.erase(id);
    delete deployment;
    thisBrain = previousBrain;
    thisNeuron = previousNeuron;
  }

  // This Neuron has told this master what it runs.
  void reports(Machine& machine)
  {
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    auto& inventory = brain.containerRetirementInventoryByMachine[machine.uuid];
    inventory.authorityEpoch = brain.masterAuthorityEpoch;
    inventory.ioGeneration = machine.neuron.ioGeneration;
  }

  void settle(int rounds = 8)
  {
    for (int i = 0; i < rounds; ++i)
    {
      brain.resumeStatefulTopologyRetirements(); // As the heartbeat does.
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
      if (elected) elected->acknowledge();
    }
  }

  const ProdigyStatefulServingAuthority *record() const
  {
    const auto& records = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
    return records.size() == 1 ? &records.front() : nullptr;
  }

  bool names(uint128_t uuid) const
  {
    const auto *held = record();
    return held && std::any_of(held->members.begin(), held->members.end(), [&](const auto& member) { return member.containerUUID == uuid; });
  }

  bool inPhase(Phase phase) const { return record() && record()->phase == phase && deployment->statefulWorkerTopologyUpgradePhase == phase; }

  bool held(std::string_view reason) const
  {
    const String hold = deployment->generateReport().rolloutHold;
    return std::string_view(reinterpret_cast<const char *>(hold.data()), hold.size()).find(reason) != std::string_view::npos;
  }

  uint32_t frames(NeuronTopic topic) const
  {
    uint32_t count = 0;
    for (const Machine& machine : machines) count += countQueuedNeuronFrames(const_cast<Machine&>(machine).neuron, topic);
    return count;
  }

  void sent()
  {
    for (Machine& machine : machines) machine.neuron.wBuffer.clear();
  }

  Vector<ContainerView *> cohort(bool target) const
  {
    Vector<ContainerView *> members;
    for (auto *member : deployment->containers)
      if ((member->explicitStatefulTopology.topologyEpoch == deployment->statefulWorkerTopologyUpgradeTargetEpoch) == target) members.push_back(member);
    std::sort(members.begin(), members.end(), [](const auto *a, const auto *b) { return a->uuid < b->uuid; });
    return members;
  }

  // The new cohort is placed, and each launch is recorded and sent.
  bool begin()
  {
    (void)brain.refreshStatefulServingMachineCapacity(
        {&machines[0], &machines[1], &machines[2], &machines[3], &machines[4], &machines[5], &machines[6]});
    deployment->armStatefulWorkerTopologyUpgrade(1, prodigyStatefulWorkerCountForLogicalCores(4), 4, 512, 1024);
    settle();
    return connected && inPhase(Phase::greenBootstrap) && record()->members.size() == 6 && cohort(true).size() == 3 &&
        frames(NeuronTopic::spinContainer) == 3;
  }

  void ready(ContainerView *member, bool barrier = true)
  {
    if (member->state != ContainerState::healthy) deployment->containerIsHealthy(member);
    deployment->containerIsRuntimeReady(member);
    const auto& grant = deployment->statefulWorkerTopologyUpgradeTargetConfig();
    member->runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(grant));
    member->runtime_memoryMB = grant.totalMemoryMB();
    member->runtime_storageMB = grant.totalStorageMB();
    if (!barrier) return;
    member->applyStatefulTopologyCutoverMetric(ProdigyMetrics::runtimeStatefulTopologyCutoverSourceEpochKey(), deployment->statefulWorkerTopologyUpgradeSourceEpoch);
    member->applyStatefulTopologyCutoverMetric(ProdigyMetrics::runtimeStatefulTopologyCutoverTargetEpochKey(), deployment->statefulWorkerTopologyUpgradeTargetEpoch);
    member->applyStatefulTopologyCutoverMetric(ProdigyMetrics::runtimeStatefulTopologyCutoverReadyKey(), 1);
    deployment->containerStatefulTopologyCutoverBarrierUpdated(member);
  }

  bool cutOver()
  {
    for (auto *member : cohort(true)) ready(member);
    settle();
    return inPhase(Phase::blueDraining);
  }

  // The record is settled on three members at this grant.
  bool ended(uint16_t cores) const
  {
    return record() && record()->phase == Phase::none && record()->members.size() == 3 && !deployment->statefulWorkerTopologyUpgradePending &&
        deployment->containers.size() == 3 && deployment->plan.config.nLogicalCores == cores && deployment->state == DeploymentState::running;
  }

  // Nothing has advanced for this long.
  void stalledFor(int64_t ms)
  {
    const int64_t nowMs = ApplicationDeployment::wallNowMs();
    deployment->checkStatefulWorkerTopologyGreenBootstrapProgress(nowMs);
    deployment->statefulWorkerTopologyGreenLastAdvanceMs = nowMs - ms;
    for (auto *member : cohort(true)) member->recoveryLastAdvanceMs = nowMs - ms;
    deployment->checkStatefulWorkerTopologyGreenBootstrapProgress(nowMs);
  }

  void copies(ContainerView *member, uint64_t value)
  {
    ProdigyRecoveryProgress frame = {};
    frame.phase = RecoveryPhase::seeding;
    frame.value = value;
    frame.total = 1'000'000;
    deployment->noteRecoveryProgress(member, frame, 0);
  }

  // The new members that were told to stop are gone.
  void newMembersGone()
  {
    Vector<ContainerView *> stopping;
    for (const auto& [uuid, member] : brain.containers)
      if (member->deploymentID == id && member->state == ContainerState::destroying) stopping.push_back(member);
    for (auto *member : stopping) deployment->containerDestroyed(member);
    settle();
  }

  ProdigyStatefulWorkerTopologyUpgradeOperation *givenUp(void)
  {
    for (auto& entry : brain.statefulWorkerTopologyUpgradeRuntimeState)
      if (entry.deploymentID == id && entry.phase == Phase::none) return &entry;
    return nullptr;
  }

  void endRollbackWindow() { deployment->statefulWorkerTopologyUpgradePhaseChangedAtMs = 1; }

  // Every Neuron that was told to stop a member has done so.
  void stopped()
  {
    for (int pass = 0; pass < 6; ++pass)
    {
      sent();
      settle(1);
      ProdigyContainerRetirementJournal journal = {};
      (void)brain.decodeContainerRetirementJournal(brain.masterAuthorityRuntimeState, journal);
      for (const auto& intent : journal.intents)
        if (Machine *machine = brain.findMachineByUUID(intent.machineUUID);
            !intent.killAcked && machine && countQueuedNeuronFrames(machine->neuron, NeuronTopic::killContainer))
          (void)brain.noteContainerRetirementTerminal(intent.containerUUID, &machine->neuron);
      settle();
    }
  }

  // The machine leaves the fleet with what it ran.
  void lose(uint128_t memberUUID)
  {
    Machine& machine = *brain.containers.find(memberUUID)->second->machine;
    machine.neuron.connected = false;
    machine.state = MachineState::hardwareFailure;
    deployment->drainMachine(&machine, true);
    brain.machines.erase(&machine);
    brain.machinesByUUID.erase(machine.uuid);
    settle();
  }
};

static void testTopologyUpgradeWithoutABrain(TestSuite& suite, uint16_t applicationID)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  TopologyUpgradeFixture store(applicationID);
  if (!suite.require(store.begin(), "upgrade_fixture_starts_the_new_cohort")) return;
  store.elected = std::make_unique<ElectedMasterOfThree>(store.brain);
  store.elected->acknowledge();
  suite.expect(store.elected->connected && !store.brain.statefulServingPeersCapable(),
               "upgrade_fixture_has_a_brain_that_is_gone_without_a_proof");
  suite.expect(store.cutOver(), "upgrade_cuts_over_without_a_proof_from_a_brain_that_is_gone");
  store.endRollbackWindow();
  store.stopped();
  suite.expect(store.ended(4), "upgrade_ends_without_a_proof_from_a_brain_that_is_gone");
}

// The old members that are lost after the cutover are not replaced, and the
// upgrade ends without them.
static void testTopologyUpgradeLosesOldMembers(TestSuite& suite, uint16_t applicationID, bool allMasters, uint32_t lost)
{
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin() && store.cutOver(), "upgrade_fixture_has_cut_over")) return;
  store.sent();
  for (uint32_t i = 0; i < lost; ++i) store.lose(store.original[2 - i]);
  suite.expect(store.inPhase(TopologyUpgradeFixture::Phase::blueDraining) && store.deployment->containers.size() == 6 - lost &&
                   store.deployment->state == DeploymentState::running && !store.frames(NeuronTopic::spinContainer),
               "old_member_lost_after_the_cutover_is_not_replaced");
  store.endRollbackWindow();
  store.stopped();
  suite.expect(store.ended(4) && !store.frames(NeuronTopic::spinContainer), "upgrade_ends_without_its_lost_old_members");
}

// A new member that is lost after the cutover is replaced when the upgrade has
// ended. Until then a majority of the new members lets the old ones stop.
static void testTopologyUpgradeLosesANewMember(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin() && store.cutOver(), "upgrade_fixture_has_cut_over")) return;
  const auto fresh = store.cohort(true);
  const uint128_t lost = fresh[1]->uuid;
  store.sent();
  store.lose(lost);
  store.endRollbackWindow();
  ContainerView *unready = fresh[0];
  unready->runtimeReady = false;
  store.stopped();
  suite.expect(store.inPhase(Phase::blueDraining) && store.cohort(false).size() == 3 && store.names(lost) &&
                   store.held("fewer than two new members of shard group 0"), "old_members_stay_while_no_majority_of_the_new_ones_has_the_data");
  unready->runtimeReady = true;
  store.settle(1);
  suite.expect(store.brain.statefulTopologyRetirementStarted(store.id, store.record()->operationID), "old_members_stop_beside_a_majority_of_the_new_ones");
  store.stopped();
  store.reports(store.machines[0]);
  suite.expect(!store.deployment->statefulWorkerTopologyUpgradePending && store.record()->phase == Phase::none &&
                   store.deployment->plan.config.nLogicalCores == 4 && store.deployment->state == DeploymentState::running,
               "upgrade_ends_without_a_lost_new_member");
  store.brain.offerFreedMachineCapacity();
  store.settle();
  suite.expect(store.ended(4) && !store.names(lost) && store.frames(NeuronTopic::spinContainer) == 1,
               "new_member_lost_after_the_cutover_is_replaced_once_the_upgrade_has_ended");
}

static void testTopologyUpgradeFallsBack(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin() && store.cutOver(), "upgrade_fixture_has_cut_over")) return;
  const auto fresh = store.cohort(true);
  const uint128_t lost[2] = {fresh[0]->uuid, fresh[1]->uuid};
  store.fresh = fresh[2]->uuid;
  store.endRollbackWindow();
  for (uint128_t uuid : lost) fresh[uuid == lost[1]]->runtimeReady = false; // Nothing stops the old ones yet.
  store.sent();
  store.lose(lost[0]);
  suite.expect(store.inPhase(Phase::blueDraining), "upgrade_keeps_its_cutover_while_a_majority_may_return");
  store.lose(lost[1]);
  uint32_t serving = 0;
  for (auto *member : store.cohort(false))
    serving += member->explicitStatefulTopology.servingMode == StatefulTopologyServingMode::serve &&
        member->advertisements.contains(member->explicitStatefulMeshRoles.client);
  suite.expect(store.inPhase(Phase::greenBootstrap) && serving == (allMasters ? 3 : 1) && !store.names(lost[0]) && !store.names(lost[1]),
               "old_members_serve_again_when_the_new_ones_have_lost_their_majority");
  suite.expect(store.cohort(true).size() == 3 && store.record()->members.size() == 6 && store.frames(NeuronTopic::spinContainer) == 2 &&
                   store.deployment->state == DeploymentState::running, "new_cohort_is_filled_up_again");
  store.sent();
  const bool again = store.cutOver();
  store.endRollbackWindow();
  store.stopped();
  suite.expect(again && store.ended(4) && store.names(store.fresh), "upgrade_cuts_over_again_and_ends");
}

// Before the cutover a lost new member is replaced within the upgrade.
static void testTopologyUpgradeReplacesANewMember(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin(), "upgrade_fixture_starts_the_new_cohort")) return;
  const auto fresh = store.cohort(true);
  const uint128_t lost = fresh[1]->uuid;
  store.ready(fresh[0]);
  store.sent();
  Machine& machine = *fresh[1]->machine;
  machine.neuron.connected = false;
  machine.state = MachineState::missing;
  store.deployment->drainMachine(&machine, true);
  store.settle();
  suite.expect(store.names(lost) && !store.frames(NeuronTopic::spinContainer) && store.deployment->state == DeploymentState::running,
               "new_member_is_not_replaced_while_its_machine_may_still_run_it");
  store.brain.machines.erase(&machine);
  store.brain.machinesByUUID.erase(machine.uuid);
  store.settle();
  suite.expect(store.inPhase(Phase::greenBootstrap) && !store.names(lost) && store.record()->members.size() == 6 && store.cohort(true).size() == 3 &&
                   store.frames(NeuronTopic::spinContainer) == 1 && store.deployment->state == DeploymentState::running,
               "new_member_lost_before_the_cutover_is_replaced");
  store.sent();
  const bool over = store.cutOver();
  store.endRollbackWindow();
  store.stopped();
  suite.expect(over && store.ended(4), "upgrade_ends_with_the_replacement");
}

// While the new cohort can still be filled from the others, the upgrade
// replaces an old member that was lost before the cutover.
static void testTopologyUpgradeGoesOnWithoutAnOldMember(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin(), "upgrade_fixture_starts_the_new_cohort")) return;
  store.sent();
  store.lose(store.original[0]);
  uint32_t serving = 0;
  for (auto *member : store.cohort(false)) serving += member->advertisements.contains(member->explicitStatefulMeshRoles.client);
  suite.expect(store.inPhase(Phase::greenBootstrap) && store.cohort(true).size() == 3 && serving == (allMasters ? 2 : 1) &&
                   !store.frames(NeuronTopic::spinContainer) && store.deployment->state == DeploymentState::running,
               "old_members_serve_on_when_one_is_lost_before_the_cutover");
  const bool over = store.cutOver();
  store.endRollbackWindow();
  store.stopped();
  suite.expect(over && store.ended(4), "upgrade_replaces_an_old_member_lost_before_the_cutover");
}

// An upgrade that stalled gives way to the repair of the group.
static void testTopologyUpgradeIsGivenUp(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin(), "upgrade_fixture_starts_the_new_cohort")) return;
  const auto fresh = store.cohort(true);
  const uint128_t launched[3] = {fresh[0]->uuid, fresh[1]->uuid, fresh[2]->uuid};
  store.ready(fresh[0]);
  const int64_t later = ApplicationDeployment::wallNowMs() + 3'600'000;
  store.deployment->checkStatefulWorkerTopologyGreenBootstrapProgress(later);
  store.deployment->checkStatefulWorkerTopologyGreenBootstrapProgress(later + 3'600'000);
  store.sent();
  store.settle();
  suite.expect(store.inPhase(Phase::greenBootstrap) && store.cohort(true).size() == 3 && !store.frames(NeuronTopic::killContainer),
               "stalled_upgrade_stays_beside_a_whole_group");
  store.lose(store.original[2]);
  if (!suite.require(store.frames(NeuronTopic::killContainer) == 3 && store.names(launched[0]) && !store.frames(NeuronTopic::spinContainer) &&
                         store.held("the topology upgrade is given up"), "stalled_upgrade_stops_its_new_members_once_an_old_one_is_lost")) return;
  for (uint128_t uuid : launched)
  {
    ContainerView *member = store.brain.containers.find(uuid)->second;
    store.deployment->containerDestroyed(member);
  }
  store.settle();
  store.brain.offerFreedMachineCapacity();
  store.settle();
  uint32_t serving = 0;
  for (auto *member : store.deployment->containers)
    serving += member->explicitStatefulTopology.servingMode == StatefulTopologyServingMode::serve &&
        member->explicitStatefulTopology.topologyEpoch == 7 && member->explicitStatefulTopology.operationID == 0;
  suite.expect(store.ended(1) && !store.names(store.original[2]) && store.names(store.original[0]) && store.names(store.original[1]) &&
                   serving == 3 && store.frames(NeuronTopic::spinContainer) == 1, "lost_old_member_is_replaced_once_the_upgrade_is_given_up");
}

// An upgrade that stalls for good before its cutover is given up although no
// member was lost. The same resize waits before it is tried again.
static void testStalledTopologyUpgradeIsGivenUp(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  using Fit = ApplicationDeployment::TopologyFit;
  constexpr int64_t minuteMs = 60'000;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin(), "upgrade_fixture_starts_the_new_cohort")) return;
  store.deployment->plan.stateful.neverShard = true;
  const auto fresh = store.cohort(true);
  const auto old = store.cohort(false);
  store.ready(fresh[0]);
  store.copies(fresh[1], 1);
  store.copies(fresh[2], 1);
  store.settle();
  store.sent();
  const auto goesOn = [&] {
    store.settle();
    return store.inPhase(Phase::greenBootstrap) && store.cohort(true).size() == 3 && !store.frames(NeuronTopic::killContainer) && !store.givenUp();
  };
  store.stalledFor(25 * minuteMs);
  suite.expect(goesOn() && store.held("failed in greenBootstrap") && store.held("given up at ") && !store.held("operator action required"),
               "stalled_upgrade_says_when_it_is_given_up");
  store.stalledFor(40 * minuteMs);
  store.copies(fresh[1], 2);
  suite.expect(goesOn() && !store.deployment->statefulWorkerTopologyUpgradeStalled(), "slow_copy_that_advances_is_not_given_up");
  fresh[2]->recoveryProgressReported = false;
  store.stalledFor(23 * 60 * minuteMs);
  suite.expect(goesOn(), "copy_without_reported_progress_gets_a_day");
  fresh[2]->recoveryProgressReported = true;
  old[0]->runtimeReady = old[1]->runtimeReady = false;
  store.stalledFor(40 * minuteMs);
  suite.expect(goesOn(), "stalled_upgrade_keeps_its_new_members_without_a_majority_of_the_old_ones");
  old[0]->runtimeReady = old[1]->runtimeReady = true;

  store.settle();
  const auto *entry = store.givenUp();
  if (!suite.require(store.frames(NeuronTopic::killContainer) == 3 && entry && entry->sourceEpoch == 1 &&
                         store.held("the topology upgrade is given up, because nothing advanced"), "stalled_upgrade_stops_its_new_members")) return;
  // A new master sees its own stall window start again, and goes on.
  store.deployment->restartStatefulWorkerTopologyGreenBootstrapWatch(ApplicationDeployment::wallNowMs());
  store.newMembersGone();
  uint32_t serving = 0;
  for (auto *member : store.deployment->containers)
    serving += member->state == ContainerState::healthy && member->explicitStatefulTopology.servingMode == StatefulTopologyServingMode::serve &&
        member->explicitStatefulTopology.topologyEpoch == 7 && member->explicitStatefulTopology.operationID == 0;
  suite.expect(store.ended(1) && serving == 3 && store.names(store.original[0]) && store.names(store.original[1]) && store.names(store.original[2]) &&
                   !store.frames(NeuronTopic::spinContainer), "old_members_serve_on_after_a_stalled_upgrade");
  suite.expect(store.held("was given up 1 time(s)") && store.held("tried again from "), "report_says_when_the_resize_is_tried_again");
  suite.expect(1 == std::count_if(store.brain.spinApplicationProgressMessages.begin(), store.brain.spinApplicationProgressMessages.end(), [](const String& message) {
                 return std::string_view(reinterpret_cast<const char *>(message.data()), message.size()).find("is given up: nothing advanced") != std::string_view::npos;
               }), "mothership_is_told_once_why_the_upgrade_is_given_up");

  // The entry is all that a new master has.
  ProdigyMasterAuthorityRuntimeState state = {}, restored = {};
  state.statefulWorkerTopologyUpgradeOperations = store.brain.masterAuthorityRuntimeState.statefulWorkerTopologyUpgradeOperations;
  String bytes = {};
  BitseryEngine::serialize(bytes, state);
  suite.expect(BitseryEngine::deserializeSafe(bytes, restored), "given_up_upgrade_is_readable");
  store.brain.statefulWorkerTopologyUpgradeRuntimeState = restored.statefulWorkerTopologyUpgradeOperations;
  ApplicationConfig target = store.deployment->plan.config;
  target.nLogicalCores = 4;
  String reason = {};
  {
    ApplicationDeployment promoted = {};
    promoted.plan = store.deployment->plan;
    suite.expect(!promoted.restorePersistedStatefulWorkerTopologyUpgradeOperation() && promoted.statefulTopologyUpgradePause(4).size() &&
                     promoted.statefulTopologyUpgradePause(8).empty(), "new_master_keeps_the_pause_and_lets_another_size_go_ahead");
    promoted.plan.config.versionID += 1;
    suite.expect(promoted.statefulTopologyUpgradePause(4).empty(), "new_version_does_not_wait");
  }
  suite.expect(store.deployment->tryArmStatefulTopology(target, &reason) == Fit::pending && !store.deployment->statefulWorkerTopologyUpgradePending,
               "given_up_resize_does_not_start_again_at_once");
  suite.expect(prodigyStatefulWorkerTopologyUpgradesSettled(store.brain.statefulWorkerTopologyUpgradeRuntimeState),
               "given_up_upgrade_does_not_block_a_binary_update");

  // Storage grows although the cores wait.
  const uint32_t storageMB = store.deployment->plan.config.storageMB;
  ProdigyDeploymentTargetTestAccess::grow(*store.deployment,
      ProdigyMetrics::maskForScalingDimension(ScalingDimension::cpu) | ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage), 3, 0, 1024);
  store.settle();
  suite.expect(!store.deployment->statefulWorkerTopologyUpgradePending && store.deployment->plan.config.nLogicalCores == 1 &&
                   store.deployment->plan.config.storageMB == storageMB + 1024, "storage_still_grows_while_the_cores_wait");
}

// The pause doubles each time, and a success ends it.
static void testGivenUpTopologyUpgradeIsTriedAgain(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  using Phase = StatefulWorkerTopologyUpgradePhase;
  using Fit = ApplicationDeployment::TopologyFit;
  constexpr int64_t hourMs = 3'600'000;
  TopologyUpgradeFixture store(applicationID, allMasters);
  if (!suite.require(store.begin(), "upgrade_fixture_starts_the_new_cohort")) return;
  ApplicationConfig target = store.deployment->plan.config;
  target.nLogicalCores = 4;
  for (uint32_t tries = 1; tries <= 2; ++tries)
  {
    for (auto *member : store.cohort(true)) store.copies(member, 1);
    store.settle();
    store.stalledFor(hourMs);
    store.settle();
    store.newMembersGone();
    auto *entry = store.givenUp();
    if (!suite.require(store.ended(1) && entry && entry->sourceEpoch == tries, "upgrade_is_given_up_again")) return;
    entry->updatedAtMs -= tries * hourMs - 60'000;
    suite.expect(store.deployment->tryArmStatefulTopology(target) == Fit::pending, "resize_waits_out_a_pause_that_grows");
    entry->updatedAtMs -= 60'000;
    if (!suite.require(store.deployment->tryArmStatefulTopology(target) == Fit::ready, "resize_is_tried_again_after_its_pause")) return;
    store.settle();
  }
  suite.expect(store.inPhase(Phase::greenBootstrap) && store.givenUp() && store.givenUp()->sourceEpoch == 2, "next_try_keeps_the_count");
  const bool over = store.cutOver();
  store.endRollbackWindow();
  store.stopped();
  suite.expect(over && store.ended(4) && !store.givenUp(), "success_forgets_the_earlier_tries");
}

// Without its first record an upgrade has started nothing.
static void testUnrecordedTopologyUpgradeIsDropped(TestSuite& suite, uint16_t applicationID, bool allMasters)
{
  TopologyUpgradeFixture store(applicationID, allMasters);
  (void)store.brain.refreshStatefulServingMachineCapacity({&store.machines[3], &store.machines[4], &store.machines[5], &store.machines[6]});
  store.elected = std::make_unique<ElectedMasterOfThree>(store.brain);
  store.elected->acknowledge();
  store.deployment->armStatefulWorkerTopologyUpgrade(1, prodigyStatefulWorkerCountForLogicalCores(4), 4, 512, 1024);
  store.settle();
  suite.expect(store.deployment->statefulWorkerTopologyUpgradePending && !store.record(), "first_record_of_an_upgrade_asks_every_brain");
  store.lose(store.original[2]);
  store.brain.offerFreedMachineCapacity();
  store.settle();
  suite.expect(!store.deployment->statefulWorkerTopologyUpgradePending && !store.record() && store.deployment->containers.size() == 3 &&
                   store.frames(NeuronTopic::spinContainer) == 1 && store.deployment->state == DeploymentState::running,
               "unrecorded_upgrade_gives_way_to_the_repair_of_its_group");
}

static void testUnrecordedTopologyUpgradeIsGivenUp(TestSuite& suite, uint16_t applicationID)
{
  TopologyUpgradeFixture store(applicationID);
  (void)store.brain.refreshStatefulServingMachineCapacity({&store.machines[3], &store.machines[4], &store.machines[5], &store.machines[6]});
  store.elected = std::make_unique<ElectedMasterOfThree>(store.brain);
  store.elected->acknowledge();
  store.deployment->armStatefulWorkerTopologyUpgrade(1, prodigyStatefulWorkerCountForLogicalCores(4), 4, 512, 1024);
  store.settle();
  store.stalledFor(25 * 60'000);
  store.settle();
  suite.expect(store.deployment->statefulWorkerTopologyUpgradePending && !store.record() && !store.givenUp(), "unrecorded_upgrade_waits_for_its_first_record");
  store.stalledFor(31 * 60'000);
  store.settle();
  suite.expect(!store.deployment->statefulWorkerTopologyUpgradePending && store.givenUp() && store.deployment->containers.size() == 3 &&
                   store.held("was given up 1 time(s)"), "unrecorded_upgrade_is_given_up_when_it_stalls_for_good");
}

static void testTopologyUpgradeLosses(TestSuite& suite, uint16_t applicationID)
{
  testTopologyUpgradeWithoutABrain(suite, applicationID);
  testUnrecordedTopologyUpgradeIsGivenUp(suite, applicationID);
  for (bool allMasters : {true, false})
  {
    testTopologyUpgradeLosesOldMembers(suite, applicationID, allMasters, 1);
    testTopologyUpgradeLosesOldMembers(suite, applicationID, allMasters, 3);
    testTopologyUpgradeLosesANewMember(suite, applicationID, allMasters);
    testTopologyUpgradeFallsBack(suite, applicationID, allMasters);
    testTopologyUpgradeReplacesANewMember(suite, applicationID, allMasters);
    testTopologyUpgradeGoesOnWithoutAnOldMember(suite, applicationID, allMasters);
    testTopologyUpgradeIsGivenUp(suite, applicationID, allMasters);
    testUnrecordedTopologyUpgradeIsDropped(suite, applicationID, allMasters);
    testStalledTopologyUpgradeIsGivenUp(suite, applicationID, allMasters);
    testGivenUpTopologyUpgradeIsTriedAgain(suite, applicationID, allMasters);
  }
}
