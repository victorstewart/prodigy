#pragma once

// Whether the members of a growing shard group, and of one that starts again,
// may start and serve. Included by prodigy_brain_replication_credentials_unit.cpp.

// Shard group 0 serves on machines 0 to 2 and group 1 grows, under the real
// launch admission and the real single-holder controller.
struct AdmittedGrowthFixture {
  static constexpr uint32_t machineCount = 9;
  ScopedFreshRing ring = {};
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  BrainBase *previousBrain = thisBrain;
  NeuronBase *previousNeuron = thisNeuron;
  TestNeuron self = {};
  Rack racks[machineCount] = {};
  Machine machines[machineCount] = {};
  ApplicationDeployment *deployment = new ApplicationDeployment();
  uint64_t deploymentID = 0;
  bool sealed = true;

  AdmittedGrowthFixture(StatefulWriterMode writerMode, bool settledRecord)
  {
    thisBrain = &brain; thisNeuron = &self;
    self.uuid = 0x7a610001;
    brain.iaas = &iaas;
    brain.brainConfig.datacenterFragment = 1;
    brain.weAreMaster = true; brain.nBrains = 1;
    brain.hasAuthoritativeTopology = true;
    ClusterMachine member = {}; member.uuid = self.uuid; member.isBrain = true;
    brain.authoritativeTopology.machines.push_back(member);
    brain.masterAuthorityEpoch = 0x7a61;
    brain.masterAuthorityRuntimeState.generation = 70;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 70;
    brain.holdRuntimePersistence = true;

    deployment->plan = makeDeploymentPlan(0x7a61, 1);
    deployment->plan.isStateful = true;
    deployment->plan.config.type = ApplicationType::stateful;
    deployment->plan.config.nLogicalCores = 1;
    deployment->plan.config.memoryMB = 512;
    deployment->plan.config.storageMB = 1024;
    deployment->plan.stateful.writerMode = writerMode;
    prodigyDeriveStatefulServicePrefixes(deployment->plan.stateful, 0x7a61);
    deployment->nShardGroups = 1;
    deployment->recomputeStatefulBaseTargetFromShardGroups();
    deployment->nDeployedBase = deployment->nHealthyBase = 3;
    deployment->state = DeploymentState::running;
    deploymentID = deployment->plan.config.deploymentID();
    brain.deployments.insert_or_assign(deploymentID, deployment);
    brain.deploymentsByApp.insert_or_assign(deployment->plan.config.applicationID, deployment);

    for (uint32_t index = 0; index < machineCount; ++index) prepareMachine(index);
    for (uint32_t index = 0; index < 6; ++index) join(index);
    for (uint32_t index = 0; index < 3; ++index) addEarlierMember(index, settledRecord);
    if (settledRecord) seal();
  }

  ~AdmittedGrowthFixture() { thisNeuron = previousNeuron; thisBrain = previousBrain; } // its views leak

  void prepareMachine(uint32_t index)
  {
    const ApplicationConfig& config = deployment->plan.config;
    const bool full = index < 3; // no room beside the earlier member
    Machine& machine = machines[index];
    racks[index].uuid = 0x7a613000 + index;
    racks[index].machines.insert(&machine);
    brain.racks.insert_or_assign(racks[index].uuid, &racks[index]);
    machine.rack = &racks[index]; machine.rackUUID = racks[index].uuid;
    machine.uuid = 0x7a611000 + index;
    if (full) machine.slug.assign("earlier-member"_ctv);
    else machine.slug.assign("new-member"_ctv);
    machine.lifetime = MachineLifetime::owned;
    machine.hardware.cpu.architecture = config.architecture;
    machine.private4 = 0x0a7a6100 + index;
    machine.state = MachineState::healthy; machine.runtimeReady = true;
    machine.fragment = machine.reportedFragment = 100 + index;
    machine.reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
    machine.totalLogicalCores = machine.ownedLogicalCores = 8;
    machine.totalMemoryMB = machine.ownedMemoryMB = full ? config.totalMemoryMB() : 16'384;
    machine.totalStorageMB = machine.ownedStorageMB = 65'536;
    machine.nLogicalCores_available = full ? 7 : 8;
    machine.memoryMB_available = full ? 0 : 16'384;
    machine.storageMB_available = 65'536 - (full ? int32_t(config.totalStorageMB()) : 0);
    seedPlacementInventory(machine, 8192, 57'344);
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true; machine.neuron.fslot = int(100 + index);
    machine.neuron.connected = machine.neuron.pendingSend = true;
    machine.neuron.ioGeneration = 1;

    MachineConfig slug = {};
    slug.slug = machine.slug;
    slug.nLogicalCores = 8; slug.nMemoryMB = machine.totalMemoryMB; slug.nStorageMB = 65'536;
    brain.brainConfig.configBySlug.insert_or_assign(slug.slug, slug);
  }

  void join(uint32_t index)
  {
    brain.machines.insert(&machines[index]);
    brain.machinesByUUID.insert_or_assign(machines[index].uuid, &machines[index]);
    brain.neurons.insert(&machines[index].neuron);
    auto& reported = brain.containerRetirementInventoryByMachine[machines[index].uuid];
    reported.authorityEpoch = brain.masterAuthorityEpoch;
    reported.ioGeneration = machines[index].neuron.ioGeneration;
  }

  void addEarlierMember(uint32_t index, bool settledRecord)
  {
    const ApplicationConfig& config = deployment->plan.config;
    Machine& machine = machines[index];
    machine.storageReserved.adjust(config, 1);
    auto *member = new ContainerView();
    member->uuid = 0x7a612000 + index;
    member->deploymentID = deploymentID; member->applicationID = config.applicationID;
    member->machine = &machine; member->isStateful = true; member->fragment = 1;
    member->state = ContainerState::healthy; member->runtimeReady = true;
    member->lifetime = ApplicationLifetime::base;
    member->runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(config));
    member->runtime_memoryMB = config.totalMemoryMB(); member->runtime_storageMB = config.totalStorageMB();
    member->setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment, machine.fragment, member->fragment);
    member->addresses.emplace_back(member->meshAddress, uint8_t(128));
    const StatefulMeshRoles roles = StatefulMeshRoles::forShardGroup(deployment->plan.stateful, config.applicationID, 0);
    member->explicitStatefulMeshRoles = roles;
    prodigyPopulateDefaultStatefulTopology(member->explicitStatefulTopology, 0, config);
    // The record of a single writer lets one member declare the client role.
    if (index == 0 || !settledRecord || deployment->plan.stateful.writerMode == StatefulWriterMode::allMasters)
      member->advertisements.emplace(roles.client, Advertisement(roles.client, ContainerState::healthy, ContainerState::destroying, uint16_t(31000 + index)));
    member->advertisements.emplace(roles.sharding, Advertisement(roles.sharding, ContainerState::healthy, ContainerState::destroying, uint16_t(32000 + index)));
    deployment->containers.insert(member);
    deployment->containersByShardGroup.insert(0, member);
    deployment->countPerMachine[&machine] += 1;
    deployment->countPerRack[machine.rack] += 1;
    deployment->racksByShardGroup[0].insert(machine.rack);
    brain.containers.insert_or_assign(member->uuid, member);
    machine.upsertContainerIndexEntry(deploymentID, member);
  }

  void seal()
  {
    ProdigyStatefulServingAuthority record = {};
    record.deploymentID = deploymentID; record.applicationID = deployment->plan.config.applicationID;
    record.operationID = 0x7a61; record.revision = brain.masterAuthorityRuntimeState.generation;
    record.phase = StatefulWorkerTopologyUpgradePhase::none;
    record.targetConfig = deployment->plan.config;
    record.allMasters = deployment->plan.stateful.writerMode == StatefulWriterMode::allMasters;
    for (uint32_t index = 0; index < 3; ++index)
    {
      ContainerView *view = brain.containers.find(0x7a612000 + index)->second;
      record.sourceEpoch = record.targetEpoch = view->explicitStatefulTopology.topologyEpoch;
      BrainReplicatedContainerRuntimeState state = {};
      sealed &= brain.captureReplicatedContainerRuntimeState(view, state);
      state.machineUUID = machines[index].uuid;
      ProdigyStatefulServingAuthorityMember member = {};
      member.containerUUID = view->uuid; member.machineUUID = machines[index].uuid;
      member.advertiseClient = state.plan.advertisements.contains(view->explicitStatefulMeshRoles.client);
      sealed &= prodigyStatefulServingRuntimeDigest(state, member.planSHA256);
      record.members.push_back(std::move(member));
      brain.statefulServingRuntimeStates.push_back(std::move(state));
    }
    sealed &= prodigyValidateStatefulServingAuthority(record, brain.statefulServingRuntimeStates, record.revision);
    brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(std::move(record));
  }

  void settle()
  {
    for (int round = 0; round < 6; ++round)
    {
      deployment->resumeDurableContainerSpinsAfterServingAuthority();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  }

  std::vector<ContainerView *> newest()
  {
    std::vector<ContainerView *> members;
    deployment->containersByShardGroup.forEntries(1, [&](ContainerView *member) { members.push_back(member); });
    return members;
  }

  // Every member of the new group was sent to its machine.
  bool launched()
  {
    const auto members = newest();
    return members.size() == 3 && std::all_of(members.begin(), members.end(), [](ContainerView *member) {
      return member->state == ContainerState::scheduled && !member->processLost &&
          countQueuedNeuronFrames(member->machine->neuron, NeuronTopic::spinContainer) >= 1;
    });
  }

  void healthy()
  {
    for (ContainerView *member : newest())
    {
      deployment->containerIsRuntimeReady(member);
      deployment->containerIsHealthy(member);
    }
    settle();
  }

  uint64_t clientService() const { return StatefulMeshRoles::forShardGroup(deployment->plan.stateful, deployment->plan.config.applicationID, 1).client; }

  // The generation at which a healthy member of the new group durably holds
  // its client role, or 0.
  uint64_t heldGeneration()
  {
    const auto *record = prodigyFindSingleHolderRecord(brain.singleHolderRuntimeState, clientService());
    if (record == nullptr || brain.singleHolderUndurable.contains(clientService())) return 0;
    const auto members = newest();
    return std::any_of(members.begin(), members.end(), [&](ContainerView *member) {
      return member->uuid == record->holderUUID && member->state == ContainerState::healthy;
    }) ? record->generation : 0;
  }

  // The machines of the new group are retired, and others join.
  void loseTheNewGroup()
  {
    const auto members = newest();
    for (ContainerView *member : members)
    {
      Machine *machine = member->machine;
      brain.machines.erase(machine);
      brain.machinesByUUID.erase(machine->uuid);
      machine->state = MachineState::hardwareFailure;
      deployment->drainMachine(machine, true);
    }
    settle();
    for (uint32_t index = 6; index < machineCount; ++index) join(index);
  }

  // The Brain looks at the lost group again, and the Neurons confirm the
  // members that it stops.
  void retry()
  {
    for (int round = 0; round < 4; ++round)
    {
      brain.retryLostShardGrowths();
      settle();
      std::vector<uint128_t> stopping;
      for (const auto& [container, awaited] : deployment->waitingOnContainers)
        if (awaited == ContainerState::destroyed) stopping.push_back(container->uuid);
      for (uint128_t uuid : stopping) brain.completeContainerDestructionAcknowledgement(uuid);
    }
    settle();
  }
};

// A serving record names the groups that existed when it was made. It neither
// keeps the members of a later group from starting nor from serving.
static void testRestartedShardGrowthIsAdmitted(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
    for (const bool settledRecord : {false, true})
    {
      const std::string name = std::string("admitted_growth_") + (mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_") +
          (settledRecord ? "beside_a_settled_record_" : "without_a_record_");
      const auto expect = [&](bool condition, const char *what) { suite.expect(condition, (name + what).c_str()); };
      AdmittedGrowthFixture fx(mode, settledRecord);
      auto& authorities = fx.brain.masterAuthorityRuntimeState.statefulServingAuthorities;
      expect(fx.sealed && fx.brain.statefulServingDecisionExists(fx.deploymentID) == settledRecord, "fixture");
      expect(fx.deployment->admitNextStatefulShardGroup(), "grows");
      fx.settle();
      expect(fx.launched(), "launches_the_new_group");
      if (!fx.launched()) continue;
      fx.healthy();
      const auto first = fx.newest();
      const auto serves = [&](ContainerView *member) { return member->advertisements.contains(fx.clientService()); };
      expect(std::all_of(first.begin(), first.end(), serves), "lets_the_new_members_serve");
      const uint64_t generation = fx.heldGeneration();
      const bool single = mode != StatefulWriterMode::allMasters;
      expect((generation != 0) == single, "gives_a_single_writer_a_holder");
      std::vector<uint128_t> lost;
      for (ContainerView *member : first) lost.push_back(member->uuid);
      fx.loseTheNewGroup();
      expect(fx.heldGeneration() == 0, "has_no_holder_once_lost");
      fx.retry();
      const auto again = fx.newest();
      expect(fx.launched() && std::none_of(again.begin(), again.end(), [&](ContainerView *member) {
               return std::find(lost.begin(), lost.end(), member->uuid) != lost.end();
             }), "launches_the_restarted_group");
      if (!fx.launched()) continue;
      fx.healthy();
      expect(std::all_of(again.begin(), again.end(), serves), "lets_the_restarted_members_serve");
      expect(single ? fx.heldGeneration() > generation : fx.heldGeneration() == 0, "gives_the_restarted_group_a_newer_holder");
      expect(authorities.size() == (settledRecord ? 1 : 0) && (!settledRecord || authorities.front().members.size() == 3),
             "keeps_the_record_of_the_earlier_group");
    }
}
