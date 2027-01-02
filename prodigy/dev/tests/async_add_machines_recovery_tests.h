// Included after prodigy_brain_replication_credentials_unit.cpp shared fixtures.
class AsyncAddMachinesRecoveryBrain final : public ResumableAddMachinesBrain {
public:
  ClusterTopology pendingTopology = {};
  PersistenceCompletion pendingTopologyCompletion = {};

  void persistAuthoritativeClusterTopologyAsync(ClusterTopology topology,
                                                PersistenceCompletion completion) override
  {
    pendingTopology = std::move(topology);
    pendingTopologyCompletion = std::move(completion);
  }

  void finishTopologyPersistence(bool durable)
  {
    if (durable) authoritativeTopology = pendingTopology;
    auto completion = std::move(pendingTopologyCompletion);
    pendingTopologyCompletion = {};
    if (completion) completion(durable);
  }
};

static ProdigyPendingAddMachinesOperation makeAsyncRecoveryOperation(uint64_t operationID)
{
  ProdigyPendingAddMachinesOperation operation = {};
  operation.operationID = operationID;
  operation.request.clusterUUID = 0xadd01;
  operation.request.architecture = MachineCpuArchitecture::x86_64;
  operation.request.bootstrapSshUser.assign("root"_ctv);
  operation.request.bootstrapSshPrivateKeyPath.assign("/tmp/test-key"_ctv);
  operation.request.controlSocketPath.assign("/run/prodigy/control.sock"_ctv);
  operation.request.remoteProdigyPath.assign("/root/prodigy"_ctv);

  ClusterMachine machine = {};
  machine.uuid = uint128_t(0xadd10) + operationID;
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::owned;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = MachineLifetime::owned;
  machine.ssh.address.assign("10.22.0.10"_ctv);
  machine.ssh.user.assign("root"_ctv);
  machine.ssh.privateKeyPath.assign("/tmp/test-key"_ctv);
  machine.ssh.hostPublicKeyOpenSSH.assign("ssh-ed25519 test-key"_ctv);
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses,
                                           "10.22.0.10"_ctv, 24, "10.22.0.1"_ctv);
  operation.plannedTopology.version = 1;
  operation.plannedTopology.machines.push_back(machine);
  operation.machinesToBootstrap.push_back(machine);
  return operation;
}

static void testAsyncAddMachinesRecoveryPersistence(TestSuite& suite)
{
  {
    ScopedRing ring;
    AsyncAddMachinesRecoveryBrain brain;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.holdRuntimePersistence = true;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(
        makeAsyncRecoveryOperation(1));

    bool completed = false;
    bool success = false;
    brain.resumePendingAddMachinesOperationAsync(1, [&](bool durable) {
      completed = true;
      success = durable;
    });
    suite.expect(brain.bootstrappedMachines.empty() && !completed &&
                     brain.activeAddMachinesOperations.contains(1),
                 "async_addmachines_recovery_waits_for_refreshed_journal_receipt");

    bool duplicateCompleted = false;
    bool duplicateSuccess = true;
    brain.resumePendingAddMachinesOperationAsync(1, [&](bool durable) {
      duplicateCompleted = true;
      duplicateSuccess = durable;
    });
    suite.expect(duplicateCompleted && !duplicateSuccess,
                 "async_addmachines_recovery_rejects_second_inflight_resume");

    brain.finishRuntimePersistence(true);
    suite.expect(brain.bootstrappedMachines.size() == 1 && !completed &&
                     bool(brain.pendingTopologyCompletion),
                 "async_addmachines_recovery_bootstraps_only_after_journal_receipt");
    suite.expect(brain.authoritativeTopology.machines.empty(),
                 "async_addmachines_recovery_hides_topology_before_topology_receipt");

    brain.finishTopologyPersistence(true);
    suite.expect(!completed && brain.activeAddMachinesOperations.contains(1) &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "async_addmachines_recovery_holds_completion_and_replay_fence_until_erase_receipt");
    brain.finishRuntimePersistence(true);
    suite.expect(completed && success && brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
                 "async_addmachines_recovery_completes_after_durable_erase");
  }

  {
    ScopedRing ring;
    AsyncAddMachinesRecoveryBrain brain;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.holdRuntimePersistence = true;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(
        makeAsyncRecoveryOperation(2));
    bool completed = false;
    bool success = true;
    brain.resumePendingAddMachinesOperationAsync(2, [&](bool durable) {
      completed = true;
      success = durable;
    });
    brain.finishRuntimePersistence(false);
    suite.expect(brain.bootstrappedMachines.empty() && !completed &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1,
                 "async_addmachines_recovery_write_failure_has_no_bootstrap_or_erase");
    brain.finishRuntimePersistence(true);
    suite.expect(completed && !success && brain.bootstrappedMachines.empty(),
                 "async_addmachines_recovery_write_failure_completes_after_failure_journal");
  }

  {
    ScopedRing ring;
    AsyncAddMachinesRecoveryBrain brain;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.holdRuntimePersistence = true;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(
        makeAsyncRecoveryOperation(3));
    bool completed = false;
    brain.resumePendingAddMachinesOperationAsync(3, [&](bool) { completed = true; });
    ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(true);
    suite.expect(brain.bootstrappedMachines.empty() && !completed &&
                     !brain.activeAddMachinesOperations.contains(3),
                 "async_addmachines_recovery_stale_epoch_is_inert_and_releases_fence");
  }

  {
    ScopedRing ring;
    AsyncAddMachinesRecoveryBrain brain;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.holdRuntimePersistence = true;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(
        makeAsyncRecoveryOperation(4));
    bool completed = false;
    bool success = true;
    brain.resumePendingAddMachinesOperationAsync(4, [&](bool durable) {
      completed = true;
      success = durable;
    });
    brain.finishRuntimePersistence(true);
    brain.finishTopologyPersistence(false);
    suite.expect(brain.authoritativeTopology.machines.empty() && !completed &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1,
                 "async_addmachines_recovery_topology_failure_does_not_publish_or_erase");
    brain.finishRuntimePersistence(true);
    suite.expect(completed && !success && brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1,
                 "async_addmachines_recovery_topology_failure_retains_replay_journal");
  }

  for (bool recovered : {false, true})
  {
    ScopedRing ring;
    AsyncAddMachinesRecoveryBrain brain;
    AutoProvisionBrainIaaS iaas = {};
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.brainConfig.clusterUUID = 0xadd50;

    iaas.inventoryBinding = {17, true};
    brain.providerConfiguredForElection = true;
    auto& state = brain.masterAuthorityRuntimeState;
    auto& schema = state.machineSchemas.emplace_back();
    schema.schema.assign("suspended-provider-vm"_ctv);
    schema.kind = MachineConfig::MachineKind::vm;
    schema.providerMachineType.assign("test-vm"_ctv);
    schema.lifetime = MachineLifetime::ondemand;
    schema.region.assign("us-east-1"_ctv);
    schema.cpu.architecture = MachineCpuArchitecture::x86_64;
    // The first dispatch adds two Brains to the seed so it can reach the
    // suspended provider. The recovered instruction still holds one worker.
    const uint32_t count = recovered ? 1 : 2;
    schema.budget = count;
    brain.upsertManagedMachineSchemaConfig(schema);

    ProdigyPendingAddMachinesOperation operation = makeAsyncRecoveryOperation(recovered ? 6 : 5);
    state.nextPendingAddMachinesOperationID = operation.operationID + 1;
    operation.request.clusterUUID = brain.brainConfig.clusterUUID;
    operation.machinesToBootstrap.clear();

    ProdigyPendingAddMachinesProvisioningIntent intent = {};
    intent.operationID = operation.operationID;
    CreateMachinesInstruction instruction = {};
    instruction.kind = MachineConfig::MachineKind::vm;
    instruction.lifetime = MachineLifetime::ondemand;
    instruction.backing = ClusterMachineBacking::cloud;
    instruction.cloud.schema = schema.schema;
    instruction.cloud.providerMachineType = schema.providerMachineType;
    instruction.region = schema.region;
    instruction.count = count;
    instruction.isBrain = !recovered;
    intent.instructions.push_back(instruction);
    state.pendingAddMachinesProvisioningIntents.push_back(intent);

    TestNeuron self = {};
    self.uuid = 0xadd51;
    auto *savedNeuron = thisNeuron;
    thisNeuron = &self;
    auto& seed = brain.authoritativeTopology.machines.emplace_back();
    seed.uuid = self.uuid;
    seed.isBrain = true;
    seed.source = ClusterMachineSource::adopted;
    brain.authoritativeTopology.version = 1;
    if (recovered) operation.plannedTopology = brain.authoritativeTopology;
    state.pendingAddMachinesOperations.push_back(operation);
    brain.commitMasterAuthorityStateChangeAsync({});
    if (recovered)
    {
      // Restart retains only the durable operation and instruction. An earlier
      // master may have sent it, so the promoted master holds it for the
      // operator instead of dispatching, releasing or reading the account.
      brain.resumePendingAddMachinesOperations();
      thisNeuron = savedNeuron;
      const auto *held = brain.findPendingAddMachinesOperation(6);
      const auto *remaining = brain.findPendingAddMachinesProvisioningIntent(6);
      uint64_t used = 0, reservedBrains = 0;
      suite.expect(!brain.pendingProvisioningAcknowledgements.contains(6) && !iaas.spinCalls && !iaas.destroyCalls &&
                       !brain.activeAddMachinesOperations.contains(6) && brain.bootstrappedMachines.empty() &&
                       brain.authoritativeTopology.machines.size() == 1,
                   "async_addmachines_restart_holds_without_replay");
      auto expected = operation;
      expected.lastFailure.assign(
          "machine purchase outcome unknown; resolve it with resolveMachinePurchase"_ctv);
      suite.expect(held && held->lastFailure.equals(expected.lastFailure) && held->resumeAttempts == 1 &&
                       held->plannedTopology == operation.plannedTopology && remaining && *remaining == intent &&
                       brain.managedMachineSchemaUsage(brain.authoritativeTopology, state.machineSchemas.front(),
                                                       used, reservedBrains) && used == 1 && !reservedBrains,
                   "async_addmachines_restart_preserves_exact_instruction_and_debit");
      continue;
    }
    // Supply the same volatile first-dispatch wake as requestManagedSupply.
    // Keep this callback fixture separate from the recovered journal case.
    brain.pendingProvisioningAcknowledgements[5] = {state.generation, brain.masterAuthorityEpoch, brain.purchaseBinding()};
    iaas.suspendSpinWithFailure = true;
    bool completed = false;
    bool success = true;
    brain.resumePendingAddMachinesOperationAsync(5, [&](bool durable) {
      completed = true;
      success = durable;
    });
    suite.expect(!completed && iaas.suspendedSpinStack != nullptr && iaas.spinCalls == 1 &&
                     iaas.spinCounts.size() == 1 && iaas.spinCounts.front() == 2 &&
                     iaas.provisioningOperationIDs.size() == 1 && iaas.provisioningOperationIDs.front() == 5 &&
                     brain.activeAddMachinesOperations.contains(5),
                 "async_addmachines_recovery_waits_for_suspended_provider_failure");

    iaas.finishSuspendedSpinFailure();
    thisNeuron = savedNeuron;
    const ProdigyPendingAddMachinesOperation *retained = brain.findPendingAddMachinesOperation(5);
    suite.expect(completed && !success && iaas.suspendedSpinStack == nullptr &&
                     retained != nullptr && retained->lastFailure.equals(
                         "injected suspended provider failure"_ctv),
                 "async_addmachines_recovery_retires_provider_stack_after_resume");
  }
}

// A failed operation fences new credentials and bundle updates. The master that
// failed it must finish or end it; the next promotion may never come.
static void testAddMachinesRetryAndAbandon(TestSuite& suite)
{
  ScopedRing ring;
  auto seed = [](auto& brain, uint64_t operationID) -> ProdigyPendingAddMachinesOperation& {
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(makeAsyncRecoveryOperation(operationID));
    return brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.back();
  };
  {
    ResumableAddMachinesBrain brain = {};
    seed(brain, 21);
    brain.failBootstrap = true;
    const bool resumed = brain.resumePendingAddMachinesOperation(21);
    const auto *failed = brain.findPendingAddMachinesOperation(21);
    suite.require(!resumed && failed && failed->resumeAttempts == 1, "addmachines_retry_fixture_fails_first_resume");
    suite.expect(brain.addMachinesRetryArmed == 1, "addmachines_retry_is_armed_by_a_failed_resume");
    brain.failBootstrap = false;
    brain.retryPendingAddMachinesOperations();
    suite.expect(brain.bootstrappedMachines.empty() && brain.addMachinesRetryArmed == 2,
                 "addmachines_retry_backs_off");
    brain.findPendingAddMachinesOperation(21)->updatedAtMs -= int64_t(Brain::addMachinesRetryDelayMs(1));
    brain.updateSelfState = Brain::UpdateSelfState::waitingForFollowerReboots;
    brain.retryPendingAddMachinesOperations();
    suite.expect(brain.bootstrappedMachines.empty() && brain.addMachinesRetryArmed == 3,
                 "addmachines_retry_waits_for_a_bundle_update");
    brain.updateSelfState = Brain::UpdateSelfState::idle;
    brain.retryPendingAddMachinesOperations();
    suite.expect(brain.bootstrappedMachines.size() == 1 && brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
                     brain.authoritativeTopology.machines.size() == 1,
                 "addmachines_retry_completes_in_the_same_epoch");
    suite.expect(Brain::addMachinesRetryDelayMs(1) == 5'000 && Brain::addMachinesRetryDelayMs(3) == 20'000 &&
                     Brain::addMachinesRetryDelayMs(UINT32_MAX) == 300'000,
                 "addmachines_retry_delay_is_bounded");
  }
  {
    // The topology committed, then the journal's erasure failed.
    ResumableAddMachinesBrain brain = {};
    auto& operation = seed(brain, 22);
    brain.authoritativeTopology = operation.plannedTopology;
    const bool resumed = brain.resumePendingAddMachinesOperation(22);
    suite.expect(resumed && brain.bootstrappedMachines.empty() && brain.stoppedMachines.empty() &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
                     brain.authoritativeTopology.machines.size() == 1,
                 "addmachines_resume_never_reinstalls_a_joined_machine");
  }
  {
    ResumableAddMachinesBrain brain = {};
    seed(brain, 23);
    auto& operation = brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.back();
    ClusterMachine created = operation.machinesToBootstrap.front();
    created.uuid = 0xadd99;
    created.source = ClusterMachineSource::created;
    created.backing = ClusterMachineBacking::cloud;
    created.cloud.cloudID.assign("i-paid"_ctv);
    created.ssh.address.assign("10.22.0.99"_ctv);
    created.addresses.privateAddresses.clear();
    prodigyAppendUniqueClusterMachineAddress(created.addresses.privateAddresses, "10.22.0.99"_ctv, 24, "10.22.0.1"_ctv);
    operation.plannedTopology.machines.push_back(created);
    operation.machinesToBootstrap.push_back(created);
    const auto before = brain.masterAuthorityRuntimeState;
    String failure = {};
    Vector<ClusterMachine> abandoned = {};
    suite.expect(!brain.applyAddMachinesAbandon(operation, {}, failure, &abandoned) &&
                     std::string(failure.c_str()).find("i-paid") != std::string::npos && abandoned.empty() &&
                     brain.masterAuthorityRuntimeState == before,
                 "addmachines_abandon_names_the_paid_machine_it_would_leave");
    Vector<String> confirmed = {};
    confirmed.push_back("i-paid"_ctv);
    brain.authoritativeTopology = operation.plannedTopology;
    suite.expect(!brain.applyAddMachinesAbandon(operation, confirmed, failure, &abandoned) &&
                     brain.masterAuthorityRuntimeState == before,
                 "addmachines_abandon_refuses_joined_machines");
    brain.authoritativeTopology = {};
    suite.expect(brain.applyAddMachinesAbandon(operation, confirmed, failure, &abandoned) && abandoned.size() == 2 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
                 "addmachines_abandon_ends_the_operation");
  }
  {
    // An attempt that waits for a silent machine must not block the operator.
    ProvisioningTicketFixture fixture(62'031);
    auto& brain = fixture.brain;
    brain.advanceMasterAuthorityEpoch();
    auto operation = makeAsyncRecoveryOperation(24);
    operation.request.clusterUUID = brain.brainConfig.clusterUUID;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(operation);
    brain.commitMasterAuthorityStateChangeAsync({});
    brain.activeAddMachinesOperations.insert(24);
    bool stopped = false;
    brain.awaitAddMachinesCohortReadiness(24, [&](bool ready) {
      stopped = !ready;
      brain.activeAddMachinesOperations.erase(24);
    });
    ResolveMachinePurchase request = {};
    request.clusterUUID = brain.brainConfig.clusterUUID;
    request.operationID = 24;
    request.action = ResolveMachinePurchase::abandon;
    String failure = {};
    bool resume = false;
    const bool early = brain.applyMachinePurchaseResolution(request, failure, resume);
    suite.expect(!early && stopped && !failure.empty() &&
                     !brain.addMachinesOperationRetryable(brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.back()),
                 "addmachines_abandon_stops_a_waiting_attempt_and_its_retries");
    suite.expect(brain.applyMachinePurchaseResolution(request, failure, resume) && !resume &&
                     !brain.findPendingAddMachinesOperation(24),
                 "addmachines_abandon_ends_the_stopped_operation");
  }
  for (bool authorityLost : {false, true})
  {
    // GCP reads its inventory asynchronously and refuses a call without a
    // coroutine. A created machine without its address yet needs that read.
    ResumableAddMachinesBrain brain = {};
    AutoProvisionBrainIaaS iaas = {};
    brain.iaas = &iaas;
    brain.brainConfig.runtimeEnvironment.kind = ProdigyEnvironmentKind::gcp;
    auto& operation = seed(brain, 25);
    ClusterMachine created = operation.machinesToBootstrap.front();
    created.source = ClusterMachineSource::created;
    created.backing = ClusterMachineBacking::cloud;
    created.cloud.schema.assign("gcp-vm"_ctv);
    created.cloud.cloudID.assign("gcp-created"_ctv);
    created.ssh.address.clear();
    created.addresses = {};
    operation.plannedTopology.machines.clear();
    operation.plannedTopology.machines.push_back(created);
    operation.machinesToBootstrap.clear();
    operation.request.adoptedMachines.push_back(created);
    std::unique_ptr<Machine> snapshot(makeMachineSnapshot("gcp-vm"_ctv, "10.22.0.40"_ctv, created.cloud.cloudID, created.uuid));
    iaas.inventorySnapshots.push_back(snapshot.get());
    iaas.suspendInventory = true;
    bool completed = false, success = false;
    brain.resumePendingAddMachinesOperationAsync(25, [&](bool durable) {
      completed = true;
      success = durable;
    });
    suite.require(iaas.suspendedInventoryStack && !completed && brain.bootstrappedMachines.empty() &&
                      brain.activeAddMachinesOperations.contains(25),
                  "addmachines_resume_waits_for_an_asynchronous_inventory");
    if (!iaas.suspendedInventoryStack) continue;
    if (authorityLost) brain.advanceMasterAuthorityEpoch();
    std::exchange(iaas.suspendedInventoryStack, nullptr)->co_consume();
    if (authorityLost)
      suite.expect(!completed && brain.bootstrappedMachines.empty() && !brain.activeAddMachinesOperations.contains(25) &&
                       brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1,
                   "addmachines_inventory_from_a_lost_authority_is_dropped");
    else
      suite.expect(completed && success && brain.bootstrappedMachines.size() == 1 &&
                       brain.bootstrappedMachines.front().ssh.address.equals("10.22.0.40"_ctv) &&
                       brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
                       brain.authoritativeTopology.machines.size() == 1,
                   "addmachines_resume_finishes_after_an_asynchronous_inventory");
  }
  {
    // A promoted master inherits both the rollout and the operation.
    ResumableAddMachinesBrain brain = {};
    seed(brain, 26);
    brain.updateSelfState = Brain::UpdateSelfState::waitingForFollowerReboots;
    brain.resumePendingAddMachinesOperations();
    const auto *waiting = brain.findPendingAddMachinesOperation(26);
    suite.expect(waiting && waiting->resumeAttempts == 0 && waiting->lastFailure.empty() &&
                     brain.bootstrappedMachines.empty() && brain.activeAddMachinesOperations.empty() &&
                     brain.addMachinesRetryArmed == 1,
                 "addmachines_promotion_waits_for_an_inherited_bundle_update");
    brain.updateSelfState = Brain::UpdateSelfState::idle;
    brain.retryPendingAddMachinesOperations();
    suite.expect(brain.bootstrappedMachines.size() == 1 &&
                     brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
                 "addmachines_promotion_resumes_after_the_bundle_update");
  }
  {
    // An inherited purchase is not even judged until the update finishes.
    ProvisioningTicketFixture fixture(62'032);
    auto& brain = fixture.brain;
    brain.advanceMasterAuthorityEpoch();
    auto operation = makeAsyncRecoveryOperation(27);
    operation.request.clusterUUID = brain.brainConfig.clusterUUID;
    operation.machinesToBootstrap.clear();
    auto& state = brain.masterAuthorityRuntimeState;
    state.pendingAddMachinesOperations.push_back(operation);
    auto& intent = state.pendingAddMachinesProvisioningIntents.emplace_back();
    intent.operationID = 27;
    intent.instructions.emplace_back().count = 1;
    brain.commitMasterAuthorityStateChangeAsync({});
    brain.updateSelfState = Brain::UpdateSelfState::waitingForFollowerReboots;
    brain.resumePendingAddMachinesOperations();
    suite.expect(brain.findPendingAddMachinesOperation(27)->lastFailure.empty() &&
                     brain.pendingProvisioningAcknowledgements.contains(27) && brain.addMachinesRetryArmed,
                 "addmachines_purchase_waits_for_an_inherited_bundle_update");
    brain.updateSelfState = Brain::UpdateSelfState::idle;
    brain.retryPendingAddMachinesOperations();
    suite.expect(!brain.findPendingAddMachinesOperation(27)->lastFailure.empty() && !fixture.provider.spinCalls &&
                     !brain.pendingProvisioningAcknowledgements.contains(27),
                 "addmachines_purchase_is_judged_after_the_bundle_update");
  }
}
