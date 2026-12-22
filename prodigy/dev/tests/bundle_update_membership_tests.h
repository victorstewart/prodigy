// Included after prodigy_brain_replication_credentials_unit.cpp shared fixtures.
// Which machines a running bundle update owns, and what happens to the update
// when one of them, or the operator's connection, goes away.

static ClusterMachine makeBundleUpdateMember(uint128_t uuid, bool isBrain)
{
  ClusterMachine member = {};
  member.uuid = uuid;
  member.isBrain = isBrain;
  member.source = ClusterMachineSource::adopted;
  member.backing = ClusterMachineBacking::owned;
  return member;
}

static void testLostMachineReleasesBundleRecoveryBarrier(TestSuite& suite)
{
  ResumableAddMachinesBrain brain = {};
  brain.weAreMaster = true;
  Machine machines[3] = {};
  brain.updateSelfWorkerExpectedBundleSHA256 =
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  for (uint32_t index = 0; index < 3; ++index)
  {
    Machine& machine = machines[index];
    machine.uuid = uint128_t(0x52a001 + index);
    machine.runtimeReady = true;
    machine.state = MachineState::healthy;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.persistedMachineInventoryUploaded.insert(machine.uuid);
    brain.authoritativeTopology.machines.push_back(makeBundleUpdateMember(machine.uuid, true));
    ProdigyPersistentUpdateSelfMachineRecoveryWitness witness = {};
    witness.machineUUID = machine.uuid;
    witness.bundleRegistered = true;
    brain.updateSelfMachineRecoveryWitnesses.push_back(std::move(witness));
  }
  suite.expect(brain.allMachineBundleInventoriesMatch(), "bundle_barrier_opens_for_complete_inventory");

  Machine& lost = machines[1];
  lost.runtimeReady = false;
  brain.persistedMachineInventoryUploaded.erase(lost.uuid);
  bool unreachableHolds = true;
  for (MachineState state : {MachineState::healthy, MachineState::missing, MachineState::unresponsive,
                             MachineState::hardRebooting, MachineState::neuronRebooting})
  {
    lost.state = state;
    unreachableHolds = unreachableHolds && !brain.allMachineBundleInventoriesMatch();
  }
  suite.expect(unreachableHolds, "bundle_barrier_holds_for_a_machine_that_is_only_unreachable");
  lost.state = MachineState::hardwareFailure;
  suite.expect(brain.allMachineBundleInventoriesMatch(), "bundle_barrier_releases_a_failed_machine");
  lost.state = MachineState::decommissioning;
  suite.expect(brain.allMachineBundleInventoriesMatch(), "bundle_barrier_releases_a_retiring_machine");

  // A promoted or restarted master has no Machine for a retired member.
  brain.machines.erase(&lost);
  brain.machinesByUUID.erase(lost.uuid);
  suite.expect(!brain.allMachineBundleInventoriesMatch(),
               "bundle_barrier_holds_for_an_absent_machine_still_in_the_topology");
  const ClusterTopology complete = brain.authoritativeTopology;
  brain.authoritativeTopology.machines.clear();
  suite.expect(!brain.allMachineBundleInventoriesMatch(),
               "bundle_barrier_does_not_read_an_empty_topology_as_retirement");
  for (const ClusterMachine& member : complete.machines)
    if (member.uuid != lost.uuid) brain.authoritativeTopology.machines.push_back(member);
  suite.expect(brain.allMachineBundleInventoriesMatch(), "bundle_barrier_releases_a_machine_gone_from_the_topology");

  machines[2].runtimeReady = false;
  suite.expect(!brain.allMachineBundleInventoriesMatch(),
               "bundle_barrier_still_requires_every_surviving_machine");
  for (Machine& machine : machines)
  {
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
  }
}

static void testRetiredMachineLeavesBundleUpdate(TestSuite& suite)
{
  TestNeuron self = {};
  self.uuid = 0x52b001;
  NeuronBase *previousNeuron = std::exchange(thisNeuron, &self);
  auto retire = [](ResumableAddMachinesBrain& brain, uint128_t uuid, bool isBrain) {
    Brain::RetiredMachineIdentity identity = {};
    identity.id = 1;
    identity.machine = makeBundleUpdateMember(uuid, isBrain);
    brain.retiredMachineIdentities.insert_or_assign(uint64_t(1), identity);
    Vector<uint64_t> retired;
    retired.push_back(1);
    brain.dropBundleUpdateMembersRetiredBy(retired);
  };
  {
    ResumableAddMachinesBrain brain = {};
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 2;
    BrainView survivor = {}, lost = {};
    survivor.uuid = 0x52b002;
    lost.uuid = 0x52b003;
    brain.brains.insert(&survivor);
    brain.brains.insert(&lost);
    brain.updateSelfState = Brain::UpdateSelfState::waitingForFollowerReboots;
    brain.updateSelfExpectedEchos = 2;
    for (BrainView *peer : {&survivor, &lost})
      brain.updateSelfFollowerBootNsByPeerKey.insert_or_assign(peer->uuid, int64_t(7));
    brain.updateSelfTransitionIssuedPeerKeys.insert(lost.uuid);
    retire(brain, lost.uuid, true);
    suite.expect(brain.updateSelfExpectedEchos == 1 && brain.updateSelfFollowerBootNsByPeerKey.size() == 1 &&
                     brain.updateSelfFollowerBootNsByPeerKey.contains(survivor.uuid) &&
                     !brain.updateSelfTransitionIssuedPeerKeys.contains(lost.uuid),
                 "bundle_update_stops_waiting_for_a_retired_follower");

    brain.updateSelfState = Brain::UpdateSelfState::waitingForBundleEchos;
    brain.updateSelfExpectedEchos = 2;
    lost.quarantined = true;
    retire(brain, lost.uuid, true);
    suite.expect(brain.updateSelfExpectedEchos == 1 && brain.updateSelfBundleEchos == 0,
                 "bundle_update_stops_waiting_for_a_retired_peers_echo");
    brain.updateSelfExpectedEchos = 1;
    retire(brain, 0x52b0ff, true);
    suite.expect(brain.updateSelfExpectedEchos == 1, "bundle_update_keeps_waiting_for_peers_that_remain");
    brain.brains.erase(&survivor);
    brain.brains.erase(&lost);
  }
  {
    ResumableAddMachinesBrain brain = {};
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.updateSelfWorkerExpectedBundleSHA256 =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
    brain.updateSelfWorkerMachineUUIDs.insert(uint128_t(0x52b010));
    brain.updateSelfWorkerMachineUUIDs.insert(uint128_t(0x52b011));
    brain.updateSelfWorkerStagedMachineUUIDs.insert(uint128_t(0x52b010));
    suite.expect(brain.bundleUpdateOwnsMachineSet(), "bundle_update_owns_machines_while_workers_are_pending");
    retire(brain, 0x52b011, false);
    suite.expect(brain.updateSelfWorkerMachineUUIDs.size() == 2 && brain.updateSelfWorkerStagedMachineUUIDs.size() == 2 &&
                     brain.updateSelfWorkerStateUploadedMachineUUIDs.size() == 1 && brain.bundleUpdateOwnsMachineSet(),
                 "bundle_update_counts_a_retired_worker_as_finished");
    retire(brain, 0x52b010, false);
    suite.expect(!brain.bundleUpdateOwnsMachineSet(), "bundle_update_worker_phase_ends_when_every_worker_is_settled");
  }
  thisNeuron = previousNeuron;
}

static void testBundleUpdateRefusesMachineAdmission(TestSuite& suite)
{
  ResumableAddMachinesBrain brain = {};
  AutoProvisionBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.nBrains = 1;
  brain.authoritativeTopology.version = 1;
  brain.authoritativeTopology.machines.push_back(makeBundleUpdateMember(0x52c001, true));
  brain.updateSelfMachineRecoveryWitnesses.push_back({});
  AddMachines request = {}, response = {};
  request.adoptedMachines.push_back(makeAsyncRecoveryOperation(1).machinesToBootstrap.front());
  brain.addMachines(nullptr, request, {}, &response);
  suite.expect(!response.success &&
                   response.failure.equal("a Prodigy bundle update is in progress; add machines after it completes"_ctv) &&
                   brain.bootstrappedMachines.empty() && brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
                   brain.authoritativeTopology.machines.size() == 1,
               "bundle_update_refuses_machine_admission_before_it_starts");
  AddMachines read = {};
  response = {};
  brain.addMachines(nullptr, read, {}, &response);
  suite.expect(response.success, "bundle_update_still_reports_the_topology");
}

// An update without workers commits its recovery witness, which closes the
// scheduling barrier, and then starts the rollout that reopens it.
static void testBundleUpdateOutlivesItsClient(TestSuite& suite)
{
  enum class Close { beforeWitness, duringWitness, beforeAcknowledgement };
  for (Close cut : {Close::beforeWitness, Close::duringWitness, Close::beforeAcknowledgement})
  {
    ScopedAsyncMothershipRing ring;
    ScopedSocketPair sockets = {};
    if (!suite.require(sockets.create(suite, "bundle_update_client_socket"), "bundle_update_client_requires_socket")) return;
    TestNeuron self = {};
    self.uuid = 0x52d001;
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &self);
    {
      TestBrain brain = {};
      brain.weAreMaster = true;
      brain.noMasterYet = false;
      brain.nBrains = 1;
      brain.brainConfig.datacenterFragment = 7;
      Machine local = {};
      local.uuid = self.uuid;
      local.isThisMachine = local.isBrain = local.runtimeReady = true;
      local.fragment = 17;
      local.neuron.machine = &local;
      brain.machines.insert(&local);
      brain.machinesByUUID.insert_or_assign(local.uuid, &local);
      brain.persistedMachineInventoryUploaded.insert(local.uuid);
      brain.persistedMachineStateUploadPlansByMachine.insert_or_assign(local.uuid, Vector<String>{});
      brain.masterAuthorityRuntimeStateDurable = true;
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
      brain.updateSelfWorkerExpectedBundleSHA256 =
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;

      Mothership *client = new Mothership();
      client->fd = std::exchange(sockets.left, -1);
      client->isFixedFile = false;
      suite.expect(brain.activateMothershipConnection(client), "bundle_update_client_activates");
      const uint64_t incarnation = client->connectionIncarnation;
      auto pending = std::make_shared<Brain::PendingMothershipUpdateArtifact>();
      brain.pendingMothershipUpdateArtifact = pending;
      auto close = [&] {
        ::close(client->fd);
        client->fd = -1;
        brain.closeHandler(client);
      };

      if (cut == Close::beforeWitness) close();
      brain.holdRuntimePersistence = cut == Close::duringWitness;
      brain.commitBundleRecoveryThenBeginUpdate(pending, client, incarnation, brain.masterAuthorityEpoch, 0);
      if (cut == Close::beforeWitness)
        suite.expect(brain.pendingMothershipUpdateArtifact == nullptr && brain.updateSelfMachineRecoveryWitnesses.empty() &&
                         !brain.recoveringPersistedNeuronInventory && brain.transitionToNewBundleCalls == 0,
                     "bundle_update_client_closed_before_the_witness_frees_the_request");
      else if (cut == Close::duringWitness)
      {
        suite.expect(brain.pendingMothershipUpdateArtifact == pending && brain.pendingRuntimePersistence.size() == 1,
                     "bundle_update_request_stays_pending_until_the_witness_is_durable");
        close();
        brain.holdRuntimePersistence = false;
        brain.finishRuntimePersistence(true);
        suite.expect(brain.pendingMothershipUpdateArtifact == nullptr && brain.updateSelfMachineRecoveryWitnesses.size() == 1 &&
                         brain.transitionToNewBundleCalls == 1,
                     "bundle_update_with_a_durable_witness_proceeds_without_its_client");
      }
      else
      {
        suite.expect(brain.updateSelfTransitionAfterMothershipAck && brain.transitionToNewBundleCalls == 0,
                     "bundle_update_sole_brain_answers_before_it_transitions");
        close();
        suite.expect(ring.runUntil([&] { return brain.transitionToNewBundleCalls == 1; }) &&
                         !brain.updateSelfTransitionAfterMothershipAck,
                     "bundle_update_sole_brain_transitions_when_its_answer_cannot_be_delivered");
      }
      brain.machinesByUUID.erase(local.uuid);
      brain.machines.erase(&local);
    }
    thisNeuron = previousNeuron;
  }
}

static void runBundleUpdateMembershipTests(TestSuite& suite)
{
  testLostMachineReleasesBundleRecoveryBarrier(suite);
  testRetiredMachineLeavesBundleUpdate(suite);
  testBundleUpdateRefusesMachineAdmission(suite);
  testBundleUpdateOutlivesItsClient(suite);
}
