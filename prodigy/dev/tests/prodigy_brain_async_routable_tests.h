// Included by prodigy_brain_replication_credentials_unit.cpp after its shared fixtures.

static void testAsyncElasticRoutablePersistenceGates(TestSuite& suite)
{
  Neuron localBrain = {};
  localBrain.uuid = uint128_t(0x8a11);
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &localBrain;
  ScopedRing ring;
  auto registerRequest = [](TestBrain& brain, Mothership& mothership, String& buffer,
                            const String& name) {
    (void)sendElasticPrefixRegistration(brain, mothership, buffer, name);
  };
  auto unregisterRequest = [](TestBrain& brain, Mothership& mothership, const String& name) {
    RoutableSubnetUnregistration request;
    request.name.assign(name);
    String serialized;
    BitseryEngine::serialize(serialized, request);
    String buffer;
    Message *message = buildMothershipMessage(buffer, MothershipTopic::unregisterRoutableSubnet,
                                              serialized);
    brain.mothershipHandler(&mothership, message);
  };
  auto addReleasePrefix = [](TestBrain& brain, const Machine& machine, uint128_t uuid,
                             const String& name) {
    DistributableExternalSubnet prefix = makeElasticAuditPrefix(uuid, name);
    prefix.machineUUID = machine.uuid;
    brain.brainConfig.distributableExternalSubnets.push_back(std::move(prefix));
  };
  auto finishDurableCallbacks = [](TestBrain& brain) {
    for (uint32_t attempts = 0; attempts < 8 && brain.pendingRuntimePersistence.empty() == false;
         ++attempts)
    {
      brain.finishRuntimePersistence(true);
    }
  };

  // A second writer can carry the terminal step, or fail with it. Until
  // either outcome is known, the prefix still belongs to the first request.
  enum class Terminal { assignment, compensation, release };
  for (Terminal terminal : {Terminal::assignment, Terminal::compensation, Terminal::release})
  for (bool carried : {false, true})
  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    const bool release = terminal == Terminal::release;
    const bool compensate = terminal == Terminal::compensation;
    const String name = "elastic-terminal-overlap"_ctv;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 41, 0x8d01, "cloud-terminal-overlap"_ctv);
    brain.holdRuntimePersistence = true;
    iaas.useRequestedDeliveryPrefix = !compensate;
    String buffer;
    if (release)
    {
      addReleasePrefix(brain, machine, 0x8d02, name);
      unregisterRequest(brain, mothership, name);
    }
    else
    {
      registerRequest(brain, mothership, buffer, name);
      suite.expect(brain.routableSubnetOperationPending(name),
                   "elastic_prepare_reserves_name_before_the_first_write");
    }
    // The initial intent and attempt precede release. Assignment also
    // persists a plan, and compensation adds a phase change and attempt.
    const int writesBeforeResult = release ? 2 : compensate ? 5 : 3;
    for (int i = 0; i < writesBeforeResult; ++i)
      brain.finishRuntimePersistence(true);
    auto& state = brain.masterAuthorityRuntimeState;
    auto& registry = brain.brainConfig.distributableExternalSubnets;
    suite.expect(brain.pendingRuntimePersistence.size() == 1 && mothership.wBuffer.empty() &&
                     iaas.assignCalls == unsigned(!release) && iaas.releaseCalls == unsigned(release || compensate) &&
                     state.pendingElasticAddressAssignments.empty() && state.pendingElasticAddressReleases.empty(),
                 "elastic_terminal_fixture_waits_for_the_final_receipt");
    suite.expect(brain.routableSubnetOperationPending(name) && brain.pendingElasticAddressLogicalOperationCount() == 1,
                 "elastic_terminal_keeps_prefix_reserved_while_the_result_is_not_durable");
    ProdigyRuntimeEnvironmentConfig changed = brain.brainConfig.runtimeEnvironment;
    changed.providerScope.assign("other-zone"_ctv);
    suite.expect(brain.configurePendingElasticAddressReleaseFence(state) && iaas.fenceActive &&
                     brain.elasticAddressSagaFencesRuntimeEnvironment(changed),
                 "elastic_terminal_keeps_provider_fenced_until_the_result_is_durable");
    brain.commitMasterAuthorityStateChangeAsync({});
    brain.finishRuntimePersistence(false);
    suite.expect(brain.pendingRuntimePersistence.size() == 1 && mothership.wBuffer.empty() &&
                     state.pendingElasticAddressAssignments.empty() && state.pendingElasticAddressReleases.empty(),
                 "elastic_failed_terminal_receipt_waits_for_the_covering_write");
    brain.finishRuntimePersistence(carried);
    if (!carried)
    {
      suite.expect(registry.empty() && mothership.wBuffer.empty() && iaas.fenceActive &&
                       state.pendingElasticAddressReleases.size() == unsigned(release) &&
                       state.pendingElasticAddressAssignments.size() == unsigned(!release) &&
                       (release || state.pendingElasticAddressAssignments.front().compensating == compensate) &&
                       brain.pendingElasticAddressControlOperations.size() == 1 &&
                       brain.validatePendingElasticAddressOperations(state),
                   "elastic_both_writes_failed_restore_exact_pending_operation_and_reply");
      brain.holdRuntimePersistence = false;
      if (release) brain.reconcilePendingElasticAddressReleases();
      else brain.reconcilePendingElasticAddressAssignments();
    }
    RoutableSubnetRegistration registered;
    RoutableSubnetUnregistration removed;
    const bool replied = release
        ? extractRoutableSubnetUnregistrationResponse(mothership.wBuffer, removed) && removed.success && removed.removed
        : extractRoutableSubnetRegistrationResponse(mothership.wBuffer, registered) &&
              (compensate ? !registered.success && !registered.failure.empty() : registered.success && registered.created);
    const auto topic = release ? MothershipTopic::unregisterRoutableSubnet : MothershipTopic::registerRoutableSubnet;
    const unsigned attempts = carried ? 1u : 2u;
    suite.expect(replied && countMothershipTopic(mothership.wBuffer, topic) == 1 &&
                     !brain.routableSubnetOperationPending(name) && !iaas.fenceActive &&
                     registry.size() == unsigned(!release && !compensate) &&
                     iaas.assignCalls == (release ? 0u : compensate ? 1u : attempts) &&
                     iaas.releaseCalls == (release || compensate ? attempts : 0u) &&
                     (!release || carried || (iaas.releaseNonces.size() == 2 && iaas.releaseNonces[0] == iaas.releaseNonces[1])),
                 carried ? "elastic_covering_write_finishes_once_without_repeating_provider_calls"
                         : "elastic_failed_covering_write_retries_only_the_original_step_and_replies_once");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 43, 0x8e01, "cloud-duplicate-prepare"_ctv);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, "elastic-duplicate-prepare"_ctv);
    brain.finishRuntimePersistence(true);
    const auto& assignments = brain.masterAuthorityRuntimeState.pendingElasticAddressAssignments;
    if (suite.require(assignments.size() == 1, "elastic_duplicate_fixture_has_prepared_plan"))
    {
      const uint64_t id = assignments.front().operationID;
      Brain::elasticAddressOperationCompleted(&brain, id, ProdigyBrainElasticAddressCoordinator::Action::prepareAssignment,
                                             {}, {}, {});
      suite.expect(brain.pendingElasticAddressControlOperations.contains(id),
                   "elastic_late_prepare_completion_cannot_consume_the_waiting_apply");
      finishDurableCallbacks(brain);
      suite.expect(iaas.assignCalls == 1 && countMothershipTopic(mothership.wBuffer, MothershipTopic::registerRoutableSubnet) == 1,
                   "elastic_late_prepare_completion_preserves_original_reply");
    }
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 47, 0x9001, "cloud-pending-unregister"_ctv);
    const String name = "elastic-pending-unregister"_ctv;
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, name);
    for (int i = 0; i < 3; ++i) brain.finishRuntimePersistence(true);
    unregisterRequest(brain, mothership, name);
    RoutableSubnetUnregistration rejected;
    suite.expect(extractRoutableSubnetUnregistrationResponse(mothership.wBuffer, rejected) &&
                     !rejected.success && rejected.failure == "routable prefix operation pending"_ctv &&
                     brain.masterAuthorityRuntimeState.pendingElasticAddressReleases.empty(),
                 "elastic_pending_assignment_cannot_be_unregistered_before_its_receipt");
    mothership.wBuffer.clear();
    finishDurableCallbacks(brain);
    RoutableSubnetRegistration registered;
    suite.expect(extractRoutableSubnetRegistrationResponse(mothership.wBuffer, registered) &&
                     registered.success && iaas.assignCalls == 1 && iaas.releaseCalls == 0 &&
                     brain.brainConfig.distributableExternalSubnets.size() == 1,
                 "elastic_rejected_unregister_preserves_original_assignment");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 49, 0x9101, "cloud-applying"_ctv);
    iaas.deferAssignments = true;
    String buffer;
    registerRequest(brain, mothership, buffer, "elastic-target-changed"_ctv);
    machine.cloudID.assign("cloud-replaced"_ctv);
    brain.reconcilePendingElasticAddressAssignments();
    suite.expect(iaas.assignCalls == 1 && iaas.releaseCalls == 0 && mothership.wBuffer.empty(),
                 "elastic_target_change_waits_for_the_active_apply");
    RoutableSubnetRegistration failed;
    suite.expect(iaas.complete() && iaas.releaseCalls == 1 && !iaas.fenceActive &&
                     brain.pendingElasticAddressControlOperations.empty() &&
                     brain.masterAuthorityRuntimeState.pendingElasticAddressAssignments.empty() &&
                     brain.brainConfig.distributableExternalSubnets.empty() &&
                     extractRoutableSubnetRegistrationResponse(mothership.wBuffer, failed) &&
                     !failed.success && !failed.failure.empty() &&
                     countMothershipTopic(mothership.wBuffer, MothershipTopic::registerRoutableSubnet) == 1,
                 "elastic_target_change_compensates_and_answers_the_original_request_once");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 51, 0x9201, "cloud-active-release"_ctv);
    const String name = "elastic-active-release"_ctv;
    addReleasePrefix(brain, machine, 0x9202, name);
    iaas.deferReleases = true;
    unregisterRequest(brain, mothership, name);
    auto& releases = brain.masterAuthorityRuntimeState.pendingElasticAddressReleases;
    if (suite.require(releases.size() == 1 && iaas.pending, "elastic_release_fixture_waits_for_provider"))
    {
      const auto replacement = ++releases.front().transactionNonce;
      brain.commitMasterAuthorityStateChangeAsync({});
      suite.expect(iaas.complete() && releases.size() == 1 && releases.front().transactionNonce == replacement &&
                       mothership.wBuffer.empty() && iaas.fenceActive,
                   "elastic_old_provider_result_cannot_retire_a_new_release");
      iaas.deferReleases = false;
      brain.reconcilePendingElasticAddressReleases();
      suite.expect(iaas.releaseCalls == 2 && iaas.lastReleased.transactionNonce == replacement &&
                       releases.empty() && !iaas.fenceActive && mothership.wBuffer.empty(),
                   "elastic_replacement_release_finishes_with_its_own_provider_result");
    }
    brain.activeMotherships.erase(&mothership);
  }

  for (bool replace : {true, false})
  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 45, 0x8f01, "cloud-delayed-release"_ctv);
    const String name = "elastic-delayed-release"_ctv;
    addReleasePrefix(brain, machine, 0x8f02, name);
    brain.holdRuntimePersistence = true;
    unregisterRequest(brain, mothership, name);
    brain.finishRuntimePersistence(true);
    auto& releases = brain.masterAuthorityRuntimeState.pendingElasticAddressReleases;
    if (suite.require(releases.size() == 1 && brain.pendingRuntimePersistence.size() == 1,
                      "elastic_release_fixture_holds_attempt_write"))
    {
      if (replace) ++releases.front().transactionNonce;
      else addReleasePrefix(brain, machine, 0x8f02, name);
      const auto nonce = releases.front().transactionNonce;
      brain.commitMasterAuthorityStateChangeAsync({});
      brain.finishRuntimePersistence(true);
      finishDurableCallbacks(brain);
      suite.expect(iaas.releaseCalls == 0 && mothership.wBuffer.empty() && releases.size() == 1,
                   replace ? "elastic_old_release_receipt_cannot_execute_a_new_transaction"
                           : "elastic_old_release_receipt_cannot_release_a_registered_prefix");
      if (replace)
      {
        brain.holdRuntimePersistence = false;
        brain.reconcilePendingElasticAddressReleases();
        suite.expect(iaas.releaseCalls == 1 && iaas.lastReleased.transactionNonce == nonce &&
                         releases.empty() && !iaas.fenceActive && mothership.wBuffer.empty(),
                     "elastic_replacement_release_does_not_inherit_the_old_reply");
      }
    }
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 11, uint128_t(0x8101),
                                 "cloud-async-assignment-success"_ctv);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, "elastic-async-assignment-success"_ctv);
    suite.expect(iaas.assignCalls == 0 && mothership.wBuffer.empty() &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "elastic_assignment_waits_for_durable_intent_before_provider_or_reply");
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.assignCalls == 0 && mothership.wBuffer.empty() &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "elastic_assignment_plan_waits_for_its_durable_receipt");
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.assignCalls == 0 && mothership.wBuffer.empty() &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "elastic_assignment_attempt_waits_for_its_durable_receipt");
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.assignCalls == 1 && mothership.wBuffer.empty() &&
                     !brain.pendingRuntimePersistence.empty(),
                 "elastic_assignment_provider_result_waits_for_durable_completion");
    finishDurableCallbacks(brain);
    RoutableSubnetRegistration response;
    suite.expect(iaas.assignCalls == 1 &&
                     extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response) &&
                     response.success && response.created,
                 "elastic_assignment_runs_provider_and_success_reply_after_durable_intent");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 35, uint128_t(0x8c01),
                                 "cloud-async-assignment-new-attempt"_ctv);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, "elastic-async-assignment-new-attempt"_ctv);
    brain.finishRuntimePersistence(true);
    brain.finishRuntimePersistence(true);
    auto& assignments = brain.masterAuthorityRuntimeState.pendingElasticAddressAssignments;
    suite.require(assignments.size() == 1 && brain.pendingRuntimePersistence.size() == 1,
                  "elastic_assignment_fixture_waits_for_attempt_receipt");
    ++assignments[0].attempts;
    brain.commitMasterAuthorityStateChangeAsync({});
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.assignCalls == 0 && mothership.wBuffer.empty(),
                 "elastic_assignment_old_receipt_cannot_run_a_newer_attempt");
    finishDurableCallbacks(brain);
    brain.activeMotherships.erase(&mothership);
  }

  // A later, unrelated authority change staged on top of a saga step carries
  // that step in its snapshot. The step is durable once either write lands;
  // its completion must continue the saga, not drop it or report failure.
  for (const bool ownWriteLands : {true, false})
  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    String cloudID;
    String prefixName;
    if (ownWriteLands)
    {
      cloudID.assign("cloud-async-assignment-superseded"_ctv);
      prefixName.assign("elastic-async-assignment-superseded"_ctv);
    }
    else
    {
      cloudID.assign("cloud-async-assignment-carried"_ctv);
      prefixName.assign("elastic-async-assignment-carried"_ctv);
    }
    configureElasticPrefixTarget(brain, mothership, iaas, machine, ownWriteLands ? 31 : 33,
                                 uint128_t(ownWriteLands ? 0x8a01 : 0x8b01), cloudID);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, prefixName);
    suite.require(brain.pendingRuntimePersistence.size() == 1,
                  "elastic_assignment_superseded_fixture_holds_its_intent_write");
    brain.commitMasterAuthorityStateChangeAsync({});
    brain.finishRuntimePersistence(ownWriteLands);
    finishDurableCallbacks(brain);
    RoutableSubnetRegistration response;
    suite.expect(iaas.assignCalls == 1 &&
                     extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response) &&
                     response.success && response.created &&
                     brain.masterAuthorityRuntimeState.pendingElasticAddressAssignments.empty(),
                 ownWriteLands ? "elastic_assignment_step_superseded_by_a_later_generation_continues"
                               : "elastic_assignment_step_carried_by_a_later_write_continues");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 13, uint128_t(0x8201),
                                 "cloud-async-assignment-failure"_ctv);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, "elastic-async-assignment-failure"_ctv);
    brain.finishRuntimePersistence(false);
    RoutableSubnetRegistration response;
    suite.expect(iaas.assignCalls == 0 && brain.pendingElasticAddressControlOperations.empty() &&
                     brain.masterAuthorityRuntimeState.pendingElasticAddressAssignments.empty() &&
                     extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response) &&
                     response.success == false,
                 "elastic_assignment_persistence_failure_skips_provider_and_replies_failure");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 15, uint128_t(0x8301),
                                 "cloud-async-assignment-stale"_ctv);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, "elastic-async-assignment-stale"_ctv);
    brain.activeMotherships.erase(&mothership);
    machine.neuron.connected = false;
    machine.neuron.fslot = -1;
    ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.assignCalls == 0 && brain.pendingElasticAddressControlOperations.empty() &&
                     mothership.wBuffer.empty(),
                 "elastic_assignment_stale_persistence_completion_has_no_provider_effect_or_reply");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 17, uint128_t(0x8401),
                                 "cloud-async-release-success"_ctv);
    addReleasePrefix(brain, machine, uint128_t(0x8402), "elastic-async-release-success"_ctv);
    brain.holdRuntimePersistence = true;
    unregisterRequest(brain, mothership, "elastic-async-release-success"_ctv);
    suite.expect(iaas.releaseCalls == 0 && mothership.wBuffer.empty() &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "elastic_release_waits_for_durable_intent_before_provider_or_reply");
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.releaseCalls == 0 && mothership.wBuffer.empty() &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "elastic_release_attempt_waits_for_its_durable_receipt");
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.releaseCalls == 1 && mothership.wBuffer.empty() &&
                     !brain.pendingRuntimePersistence.empty(),
                 "elastic_release_provider_result_waits_for_durable_completion");
    finishDurableCallbacks(brain);
    RoutableSubnetUnregistration response;
    suite.expect(iaas.releaseCalls == 1 &&
                     extractRoutableSubnetUnregistrationResponse(mothership.wBuffer, response) &&
                     response.success && response.removed,
                 "elastic_release_runs_provider_and_success_reply_after_durable_intent");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 19, uint128_t(0x8501),
                                 "cloud-async-release-failure"_ctv);
    addReleasePrefix(brain, machine, uint128_t(0x8502), "elastic-async-release-failure"_ctv);
    brain.holdRuntimePersistence = true;
    unregisterRequest(brain, mothership, "elastic-async-release-failure"_ctv);
    brain.finishRuntimePersistence(false);
    suite.expect(iaas.releaseCalls == 0 && brain.pendingElasticAddressControlOperations.size() == 1 &&
                     brain.masterAuthorityRuntimeState.pendingElasticAddressReleases.size() == 1 &&
                     mothership.wBuffer.empty(),
                 "elastic_release_persistence_failure_retains_intent_without_provider_or_reply");
    brain.activeMotherships.erase(&mothership);
  }

  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 21, uint128_t(0x8601),
                                 "cloud-async-release-stale"_ctv);
    addReleasePrefix(brain, machine, uint128_t(0x8602), "elastic-async-release-stale"_ctv);
    brain.holdRuntimePersistence = true;
    unregisterRequest(brain, mothership, "elastic-async-release-stale"_ctv);
    ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(true);
    suite.expect(iaas.releaseCalls == 0 && mothership.wBuffer.empty(),
                 "elastic_release_stale_persistence_completion_has_no_provider_effect_or_reply");
    brain.activeMotherships.erase(&mothership);
  }

  // A step-down closes the stream a waiting control replies on. The control
  // must not outlive it: a successor can finish the durable row, and nothing
  // would then ever remove the control, which reserves the name for good.
  for (const bool successorFinishes : {true, false})
  {
    TestBrain brain;
    Mothership mothership;
    ElasticPrefixBrainIaaS iaas;
    Machine machine;
    const String name = "elastic-async-step-down"_ctv;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 43, uint128_t(0x8e01),
                                 "cloud-async-step-down"_ctv);
    brain.holdRuntimePersistence = true;
    String buffer;
    registerRequest(brain, mothership, buffer, name);
    brain.finishRuntimePersistence(true);
    auto& assignments = brain.masterAuthorityRuntimeState.pendingElasticAddressAssignments;
    suite.require(assignments.size() == 1 && brain.pendingElasticAddressControlOperations.size() == 1 &&
                      !brain.pendingElasticAddressControlOperations.begin()->second.providerOperationEnqueued,
                  "elastic_step_down_fixture_holds_a_waiting_control");
    brain.activeMotherships.erase(&mothership);
    machine.neuron.connected = false;
    machine.neuron.fslot = -1;
    brain.forfeitMasterStatus();
    finishDurableCallbacks(brain);
    suite.expect(brain.pendingElasticAddressControlOperations.empty() && assignments.size() == 1 &&
                     iaas.assignCalls == 0,
                 "elastic_step_down_drops_the_waiting_control_and_keeps_the_durable_row");

    if (successorFinishes) assignments.clear();
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.masterAuthorityRuntimeStateDurable = false; // the new term writes its state again
    machine.neuron.connected = true;
    machine.neuron.fslot = 44;
    (void)brain.activateMothershipConnection(&mothership);
    mothership.wBuffer.clear();
    if (successorFinishes)
    {
      suite.expect(brain.pendingElasticAddressLogicalOperationCount() == 0 &&
                       !brain.routableSubnetOperationPending(name, 0),
                   "elastic_step_down_leaves_no_reservation_after_a_successor_finishes");
      registerRequest(brain, mothership, buffer, name);
    }
    else
    {
      brain.reconcilePendingElasticAddressAssignments();
    }
    finishDurableCallbacks(brain);
    suite.expect(iaas.assignCalls == 1 && brain.brainConfig.distributableExternalSubnets.size() == 1 &&
                     assignments.empty() && brain.pendingElasticAddressControlOperations.empty(),
                 successorFinishes ? "elastic_step_down_name_registers_again"
                                   : "elastic_step_down_durable_row_resumes_after_reelection");
    brain.activeMotherships.erase(&mothership);
  }
  thisNeuron = previousNeuron;
}

static void testAsyncStaticRoutableRegistryPersistenceGates(TestSuite& suite)
{
  ScopedRing ring;
  auto makeRequest = [](const String& name) {
    RoutableSubnetRegistration request;
    request.subnet.name.assign(name);
    request.subnet.subnet = IPPrefix("2001:db8:901::1", true, 128);
    request.subnet.usage = ExternalSubnetUsage::wormholes;
    request.subnet.ingressScope = RoutableIngressScope::singleMachine;
    return request;
  };
  auto submit = [](TestBrain& brain, Mothership& mothership,
                   const RoutableSubnetRegistration& request, String& buffer) {
    String serialized;
    BitseryEngine::serialize(serialized, request);
    Message *message = buildMothershipMessage(buffer, MothershipTopic::registerRoutableSubnet, serialized);
    brain.mothershipHandler(&mothership, message);
  };
  {
    TestBrain brain;
    Mothership mothership;
    Machine machine;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    mothership.isFixedFile = true;
    mothership.fslot = 23;
    (void)brain.activateMothershipConnection(&mothership);
    machine.uuid = uint128_t(0x901);
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.holdRuntimePersistence = true;
    String buffer;
    submit(brain, mothership, makeRequest("async-static-success"_ctv), buffer);
    suite.expect(mothership.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "static_routable_registry_waits_for_durable_commit_before_reply");
    brain.finishRuntimePersistence(true);
    RoutableSubnetRegistration response;
    suite.expect(extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response) && response.success,
                 "static_routable_registry_replies_success_after_durable_commit");
    brain.activeMotherships.erase(&mothership);
  }
  {
    TestBrain brain;
    Mothership mothership;
    Machine machine;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    mothership.isFixedFile = true;
    mothership.fslot = 24;
    (void)brain.activateMothershipConnection(&mothership);
    machine.uuid = uint128_t(0x902);
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.holdRuntimePersistence = true;
    String buffer;
    submit(brain, mothership, makeRequest("async-static-failure"_ctv), buffer);
    brain.finishRuntimePersistence(false);
    RoutableSubnetRegistration response;
    suite.expect(brain.brainConfig.distributableExternalSubnets.empty() &&
                     extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response) && !response.success,
                 "static_routable_registry_restores_snapshot_after_persistence_failure");
    brain.activeMotherships.erase(&mothership);
  }
}

// Registering a name again replaces that registration. A replacement must not
// turn a provider prefix into an operator one (orphaning the provider
// address), take another prefix's identity, or move a prefix that resources
// are leased from.
static void testRoutablePrefixReplacementRespectsOwnership(TestSuite& suite)
{
  ScopedRing ring;
  TestBrain brain;
  Mothership mothership;
  Machine machine;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  mothership.isFixedFile = true;
  mothership.fslot = 25;
  (void)brain.activateMothershipConnection(&mothership);
  machine.uuid = uint128_t(0x903);
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  auto stored = [&](const String& name) -> DistributableExternalSubnet * {
    for (DistributableExternalSubnet& subnet : brain.brainConfig.distributableExternalSubnets)
      if (subnet.name.equals(name)) return &subnet;
    return nullptr;
  };
  auto store = [&](const String& name, RoutablePrefixKind kind, uint128_t uuid, const char *address) {
    DistributableExternalSubnet subnet = {};
    subnet.uuid = uuid;
    subnet.name.assign(name);
    subnet.kind = kind;
    subnet.subnet = IPPrefix(address, true, 128);
    subnet.usage = ExternalSubnetUsage::wormholes;
    subnet.ingressScope = RoutableIngressScope::singleMachine;
    subnet.machineUUID = machine.uuid;
    brain.brainConfig.distributableExternalSubnets.push_back(std::move(subnet));
  };
  auto submit = [&](const String& name, uint128_t uuid, const char *address, RoutableSubnetRegistration& response) {
    RoutableSubnetRegistration request;
    request.subnet.uuid = uuid;
    request.subnet.name.assign(name);
    request.subnet.subnet = IPPrefix(address, true, 128);
    request.subnet.usage = ExternalSubnetUsage::wormholes;
    request.subnet.ingressScope = RoutableIngressScope::singleMachine;
    String serialized;
    BitseryEngine::serialize(serialized, request);
    String buffer;
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(buffer, MothershipTopic::registerRoutableSubnet, serialized));
    response = {};
    return extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response);
  };

  RoutableSubnetRegistration response;
  store("provider-prefix"_ctv, RoutablePrefixKind::elastic, uint128_t(0x9031), "2001:db8:903::1");
  suite.expect(submit("provider-prefix"_ctv, 0, "2001:db8:903::2", response) && !response.success &&
                   stored("provider-prefix"_ctv) != nullptr &&
                   stored("provider-prefix"_ctv)->kind == RoutablePrefixKind::elastic &&
                   stored("provider-prefix"_ctv)->subnet.equals(IPPrefix("2001:db8:903::1", true, 128)),
               "routable_prefix_bgp_registration_does_not_replace_provider_prefix");

  store("leased-prefix"_ctv, RoutablePrefixKind::BGP, uint128_t(0x9032), "2001:db8:903::10");
  RoutableResourceLease lease = {};
  lease.registeredPrefixUUID = uint128_t(0x9032);
  lease.address = IPAddress("2001:db8:903::10", true);
  brain.routableResourceLeaseRuntimeState.push_back(lease);
  suite.expect(submit("leased-prefix"_ctv, 0, "2001:db8:903::11", response) && !response.success &&
                   stored("leased-prefix"_ctv) != nullptr &&
                   stored("leased-prefix"_ctv)->subnet.equals(IPPrefix("2001:db8:903::10", true, 128)),
               "routable_prefix_replacement_refuses_to_move_a_leased_prefix");
  suite.expect(submit("leased-prefix"_ctv, 0, "2001:db8:903::10", response) && response.success &&
                   response.created == false && stored("leased-prefix"_ctv) != nullptr &&
                   stored("leased-prefix"_ctv)->uuid == uint128_t(0x9032),
               "routable_prefix_identical_registration_of_a_leased_prefix_succeeds");

  store("operator-prefix"_ctv, RoutablePrefixKind::BGP, uint128_t(0x9033), "2001:db8:903::20");
  suite.expect(submit("operator-prefix"_ctv, uint128_t(0x9034), "2001:db8:903::21", response) && !response.success &&
                   stored("operator-prefix"_ctv)->uuid == uint128_t(0x9033),
               "routable_prefix_replacement_keeps_its_identity");
  suite.expect(submit("other-prefix"_ctv, uint128_t(0x9033), "2001:db8:903::30", response) && !response.success &&
                   stored("other-prefix"_ctv) == nullptr,
               "routable_prefix_registration_refuses_another_prefix_uuid");
  suite.expect(submit("operator-prefix"_ctv, 0, "2001:db8:903::22", response) && response.success &&
                   response.created == false &&
                   stored("operator-prefix"_ctv)->subnet.equals(IPPrefix("2001:db8:903::22", true, 128)) &&
                   stored("operator-prefix"_ctv)->uuid == uint128_t(0x9033),
               "routable_prefix_unleased_operator_prefix_is_replaced_in_place");
  brain.activeMotherships.erase(&mothership);
}

// The machine that owns a leased prefix can be lost for good. Its replacement
// must be able to take the prefix without a redeployment, and every machine
// must learn the change: the owner alone answers for the address, and all
// others forward to it.
static void testLeasedRoutablePrefixMovesToAnotherMachine(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  TestBrain brain;
  NoopBrainIaaS iaas;
  Mothership mothership;
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.brainConfig.datacenterFragment = 1;
  mothership.isFixedFile = true;
  mothership.fslot = 26;
  (void)brain.activateMothershipConnection(&mothership);

  Machine machines[3] = {}; // the old owner, the new owner, and a bystander
  for (uint32_t index = 0; index < 3; ++index)
  {
    Machine& machine = machines[index];
    machine.uuid = uint128_t(0x9041 + index);
    machine.fragment = 0x000941u + index;
    machine.state = MachineState::healthy;
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 27 + index;
    machine.neuron.connected = true;
    machine.neuron.pendingSend = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  }

  DistributableExternalSubnet prefix = {};
  prefix.uuid = uint128_t(0x9040);
  prefix.name.assign("moving-prefix"_ctv);
  prefix.kind = RoutablePrefixKind::BGP;
  prefix.subnet = IPPrefix("2001:db8:904::10", true, 128);
  prefix.usage = ExternalSubnetUsage::wormholes;
  prefix.ingressScope = RoutableIngressScope::singleMachine;
  prefix.machineUUID = machines[0].uuid;
  brain.brainConfig.distributableExternalSubnets.push_back(prefix);
  RoutableResourceLease lease = {};
  lease.registeredPrefixUUID = prefix.uuid;
  lease.address = IPAddress("2001:db8:904::10", true);
  brain.routableResourceLeaseRuntimeState.push_back(lease);

  // The workload runs on the bystander and is reached through the owner.
  ContainerView container = {};
  container.uuid = uint128_t(0x9049);
  container.machine = &machines[2];
  container.fragment = 7;
  container.state = ContainerState::healthy;
  Vector<Wormhole> wormholes = {};
  Wormhole wormhole = {};
  wormhole.externalAddress = lease.address;
  wormhole.externalPort = 443;
  wormhole.containerPort = 8443;
  wormhole.layer4 = IPPROTO_TCP;
  wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
  wormhole.routablePrefixUUID = prefix.uuid;
  wormholes.push_back(wormhole);
  brain.sendNeuronOpenSwitchboardWormholes(&container, wormholes);

  uint32_t opened[3] = {}, closed[3] = {};
  auto countWormholes = [&]() {
    for (uint32_t index = 0; index < 3; ++index)
    {
      forEachMessageInBuffer(machines[index].neuron.wBuffer, [&](Message *queued) {
        opened[index] += NeuronTopic(queued->topic) == NeuronTopic::openSwitchboardWormholes;
        closed[index] += NeuronTopic(queued->topic) == NeuronTopic::closeSwitchboardWormholesToContainer;
      });
      machines[index].neuron.wBuffer.clear();
    }
  };
  countWormholes();
  suite.expect(opened[0] == 1 && opened[1] == 1 && opened[2] == 1,
               "routable_prefix_wormhole_is_open_on_every_machine_before_a_move");

  auto submit = [&](const DistributableExternalSubnet& subnet, RoutableSubnetRegistration& response) {
    RoutableSubnetRegistration request;
    prodigyOwnDistributableExternalSubnet(subnet, request.subnet);
    request.subnet.uuid = 0;
    String serialized, buffer;
    BitseryEngine::serialize(serialized, request);
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(buffer, MothershipTopic::registerRoutableSubnet, serialized));
    response = {};
    return extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response);
  };
  auto unchanged = [&]() {
    return prodigyDistributableExternalSubnetsExactlyMatch(brain.brainConfig.distributableExternalSubnets[0], prefix);
  };

  RoutableSubnetRegistration response;
  DistributableExternalSubnet moved = {};
  prodigyOwnDistributableExternalSubnet(prefix, moved);
  moved.machineUUID = machines[1].uuid;
  moved.subnet = IPPrefix("2001:db8:904::11", true, 128);
  suite.expect(submit(moved, response) && !response.success && unchanged(),
               "routable_prefix_leased_move_refuses_a_new_address");
  moved.subnet = prefix.subnet;
  moved.usage = ExternalSubnetUsage::whiteholes;
  suite.expect(submit(moved, response) && !response.success && unchanged(),
               "routable_prefix_leased_move_refuses_a_new_usage");
  moved.usage = prefix.usage;
  moved.ingressScope = RoutableIngressScope::switchboardFleet;
  suite.expect(submit(moved, response) && !response.success && unchanged(),
               "routable_prefix_leased_move_refuses_a_new_scope");
  moved.ingressScope = prefix.ingressScope;
  moved.machineUUID = uint128_t(0x90ff);
  suite.expect(submit(moved, response) && !response.success && unchanged(),
               "routable_prefix_leased_move_refuses_an_unknown_machine");
  for (Machine& machine : machines) machine.neuron.wBuffer.clear();

  moved.machineUUID = machines[1].uuid;
  suite.expect(submit(moved, response) && response.success && !response.created &&
                   brain.brainConfig.distributableExternalSubnets.size() == 1 &&
                   prodigyDistributableExternalSubnetsExactlyMatch(
                       brain.brainConfig.distributableExternalSubnets[0], response.subnet) &&
                   brain.brainConfig.distributableExternalSubnets[0].uuid == prefix.uuid &&
                   brain.brainConfig.distributableExternalSubnets[0].machineUUID == machines[1].uuid &&
                   brain.routableResourceLeaseRuntimeState.size() == 1 &&
                   brain.routableResourceLeaseRuntimeState[0].registeredPrefixUUID == prefix.uuid,
               "routable_prefix_leased_prefix_moves_to_another_machine");

  const uint32_t newOwner = switchboardMakeOverlayMachineIdentity(1, machines[1].fragment);
  for (uint32_t index = 0; index < 3; ++index)
  {
    bool subnetsSent = false, hosted = false, dedicated = false, overlaySent = false;
    Vector<uint32_t> forwardedTo = {};
    forEachMessageInBuffer(machines[index].neuron.wBuffer, [&](Message *queued) {
      uint8_t *args = queued->args;
      String payload = {};
      if (NeuronTopic(queued->topic) == NeuronTopic::configureSwitchboardRoutableSubnets) subnetsSent = true;
      else if (NeuronTopic(queued->topic) == NeuronTopic::configureSwitchboardHostedIngressPrefixes)
      {
        Vector<IPPrefix> prefixes = {}, owned = {};
        Message::extractToStringView(args, payload);
        hosted = BitseryEngine::deserializeSafe(payload, prefixes) && prefixes.size() == 1 &&
                 prefixes[0].equals(prefix.subnet);
        if (args != queued->terminal())
        {
          Message::extractToStringView(args, payload);
          dedicated = BitseryEngine::deserializeSafe(payload, owned) && owned.size() == 1 &&
                      owned[0].equals(prefix.subnet);
        }
      }
      else if (NeuronTopic(queued->topic) == NeuronTopic::configureSwitchboardOverlayRoutes)
      {
        SwitchboardOverlayRoutingConfig config = {};
        Message::extractToStringView(args, payload);
        overlaySent = BitseryEngine::deserializeSafe(payload, config);
        for (const auto& route : config.hostedIngressRoutes)
          if (route.prefix.equals(prefix.subnet)) forwardedTo.push_back(route.machineFragment);
      }
    });
    const bool owner = index == 1;
    const std::string role = index == 0 ? "old_owner" : owner ? "new_owner" : "bystander";
    suite.expect(subnetsSent && hosted && dedicated == owner,
                 "routable_prefix_move_refreshes_hosted_prefixes_on_" + role);
    suite.expect(overlaySent && (owner ? forwardedTo.empty() : forwardedTo.size() == 1 && forwardedTo[0] == newOwner),
                 "routable_prefix_move_refreshes_overlay_ingress_on_" + role);
  }
  // Every Switchboard already holds the wormhole; the move leaves it open.
  countWormholes();
  suite.expect(closed[0] + closed[1] + closed[2] == 0 && container.wormholeRuntimePendingMachines.contains(machines[0].fragment) &&
                   container.wormholeRuntimePendingMachines.contains(machines[1].fragment),
               "routable_prefix_move_keeps_the_wormhole_on_old_and_new_owner");

  prodigyCancelWormholeRuntimeAckDeadline(&container);
  brain.activeMotherships.erase(&mothership);
}

// A whitehole's replies return through its prefix's owner to the container's
// own machine, so its prefix moves only once no live container would be left
// behind. Containers lost with a dead owner are placed on the new one.
static void testWhiteholePrefixMoveWaitsForItsContainers(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  TestBrain brain;
  NoopBrainIaaS iaas;
  Mothership mothership;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.brainConfig.datacenterFragment = 1;
  mothership.isFixedFile = true;
  mothership.fslot = 26;
  (void)brain.activateMothershipConnection(&mothership);

  Rack racks[2] = {};
  Machine machines[2] = {}; // the old owner and the new owner
  for (uint32_t index = 0; index < 2; ++index)
  {
    Machine& machine = machines[index];
    racks[index].uuid = 0x9051 + index;
    machine.uuid = uint128_t(0x9061 + index);
    machine.fragment = 0x000961u + index;
    machine.private4 = 0x0a000961u + index;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.rack = &racks[index];
    machine.lifetime = MachineLifetime::reserved;
    machine.hasInternetAccess = true;
    machine.hardware.cpu.architecture = prodigyCurrentBuildMachineArchitecture();
    machine.ownedLogicalCores = machine.totalLogicalCores = machine.nLogicalCores_available = 8;
    machine.memoryMB_available = 8'192;
    machine.storageMB_available = 8'192;
    seedPlacementInventory(machine, 4096, 4096);
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 27 + index;
    machine.neuron.connected = true;
    machine.neuron.pendingSend = true;
    racks[index].machines.insert(&machine);
    brain.racks.insert_or_assign(racks[index].uuid, &racks[index]);
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  }

  DistributableExternalSubnet prefix = {};
  prefix.uuid = uint128_t(0x9060);
  prefix.name.assign("egress-prefix"_ctv);
  prefix.kind = RoutablePrefixKind::BGP;
  prefix.subnet = IPPrefix("2001:db8:906::", true, 120);
  prefix.usage = ExternalSubnetUsage::whiteholes;
  prefix.ingressScope = RoutableIngressScope::singleMachine;
  prefix.machineUUID = machines[0].uuid;
  brain.brainConfig.distributableExternalSubnets.push_back(prefix);

  ApplicationDeployment deployment = {};
  deployment.plan = makeDeploymentPlan(9'060, 1);
  deployment.plan.canaryCount = 0;
  deployment.plan.stateless.nBase = 1;
  deployment.plan.stateless.maxPerRackRatio = deployment.plan.stateless.maxPerMachineRatio = 1.0f;
  deployment.plan.config.architecture = prodigyCurrentBuildMachineArchitecture();
  Whitehole egress = {};
  egress.transport = ExternalAddressTransport::tcp;
  egress.family = ExternalAddressFamily::ipv6;
  egress.source = ExternalAddressSource::registeredRoutablePrefix;
  deployment.plan.whiteholes.push_back(egress);
  deployment.state = DeploymentState::running;
  deployment.nTargetBase = deployment.nDeployedBase = deployment.nHealthyBase = 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.deploymentsByApp.insert_or_assign(deployment.plan.config.applicationID, &deployment);

  ContainerView *container = new ContainerView();
  const uint128_t originalUUID = uint128_t(0x9069);
  container->uuid = originalUUID;
  container->fragment = 7;
  container->deploymentID = deployment.plan.config.deploymentID();
  container->applicationID = deployment.plan.config.applicationID;
  container->machine = &machines[0];
  container->lifetime = ApplicationLifetime::base;
  container->state = ContainerState::healthy;
  container->runtimeReady = true;
  Whitehole bound = egress;
  bound.hasAddress = true;
  bound.address = IPAddress("2001:db8:906::1", true);
  bound.sourcePort = 49'152;
  bound.bindingNonce = 0x906;
  container->whiteholes.push_back(bound);
  deployment.containers.insert(container);
  deployment.countPerMachine[&machines[0]] = 1;
  deployment.countPerRack[&racks[0]] = 1;
  brain.containers.insert_or_assign(container->uuid, container);
  machines[0].upsertContainerIndexEntry(container->deploymentID, container);
  prodigyDebitMachineScalarResources(&machines[0], deployment.plan.config, 1);
  RoutableResourceLease lease = {};
  lease.kind = RoutableResourceLeaseKind::whiteholeAddressPort;
  lease.owner.applicationID = lease.owner.lineageID = container->applicationID;
  lease.owner.deploymentID = container->deploymentID;
  lease.address = bound.address;
  lease.sourcePort = bound.sourcePort;
  lease.registeredPrefixUUID = prefix.uuid;
  brain.routableResourceLeaseRuntimeState.push_back(lease);

  auto moveTo = [&](const Machine& owner) {
    RoutableSubnetRegistration request, response;
    prodigyOwnDistributableExternalSubnet(prefix, request.subnet);
    request.subnet.uuid = 0;
    request.subnet.machineUUID = owner.uuid;
    String serialized, buffer;
    BitseryEngine::serialize(serialized, request);
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(buffer, MothershipTopic::registerRoutableSubnet, serialized));
    suite.require(extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response), "whitehole_prefix_move_answers");
    return response.success;
  };
  auto ownedBy = [&](const Machine& owner) {
    return brain.brainConfig.distributableExternalSubnets.size() == 1 &&
           brain.brainConfig.distributableExternalSubnets[0].machineUUID == owner.uuid;
  };

  const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
  suite.expect(!moveTo(machines[1]) && ownedBy(machines[0]) && brain.masterAuthorityRuntimeState.generation == generation &&
                   machines[0].neuron.wBuffer.empty() && machines[1].neuron.wBuffer.empty() &&
                   container->state == ContainerState::healthy && container->whiteholes[0].address.equals(bound.address),
               "whitehole_prefix_move_waits_for_a_live_whitehole");
  suite.expect(moveTo(machines[0]) && ownedBy(machines[0]), "whitehole_prefix_repeats_its_registration");

  container->whiteholes.clear();
  container->state = ContainerState::planned;
  suite.expect(!moveTo(machines[1]) && ownedBy(machines[0]), "whitehole_prefix_move_waits_for_a_planned_member");
  container->state = ContainerState::healthy;

  brain.containers.erase(originalUUID);
  brain.recoveringPersistedNeuronInventory = true;
  suite.expect(!moveTo(machines[1]) && ownedBy(machines[0]), "whitehole_prefix_move_waits_for_recovered_containers");
  brain.recoveringPersistedNeuronInventory = false;
  brain.containers.insert_or_assign(originalUUID, container);
  container->whiteholes.push_back(bound);

  // The prefix may follow a container to the machine that already runs it.
  container->machine = &machines[1];
  suite.expect(moveTo(machines[1]) && ownedBy(machines[1]) && !moveTo(machines[0]) && ownedBy(machines[1]),
               "whitehole_prefix_moves_to_its_container");
  container->machine = &machines[0];
  suite.expect(moveTo(machines[0]) && ownedBy(machines[0]), "whitehole_prefix_moves_back_to_its_container");

  // The owner dies: nothing else may run its container until the prefix moves.
  machines[0].state = MachineState::hardwareFailure;
  machines[0].runtimeReady = false;
  brain.evacuateFailedMachineContainers(&machines[0]);
  auto placed = [&]() {
    uint32_t count = 0;
    for (ContainerView *member : deployment.containers)
      if (member->uuid != originalUUID && member->machine == &machines[1] && member->state == ContainerState::scheduled &&
          member->whiteholes.size() == 1 && member->whiteholes[0].hasAddress &&
          distributableExternalSubnetContainsAddress(prefix, member->whiteholes[0].address)) ++count;
    return count;
  };
  suite.expect(placed() == 0, "whitehole_container_cannot_run_away_from_its_prefix");
  suite.expect(moveTo(machines[1]) && ownedBy(machines[1]), "whitehole_prefix_leaves_a_dead_owner");
  suite.expect(placed() == 1, "whitehole_prefix_move_places_the_waiting_container");
  suite.expect(moveTo(machines[1]) && placed() == 1, "whitehole_prefix_registration_places_a_container_once");

  brain.activeMotherships.erase(&mothership);
  thisBrain = previousBrain;
}

// Three Brains, of which this master and one follower are reachable. `held` is
// what the follower acknowledged last, and so what a successor starts from.
struct ElasticOutcomeFixture {
  TestSuite& suite;
  TestNeuron self;
  NeuronBase *previousNeuron = thisNeuron;
  StreamingTestBrain brain;
  Mothership mothership;
  ElasticPrefixBrainIaaS iaas;
  Machine machine;
  BrainView peer;
  String request;
  ProdigyMasterAuthorityRuntimeState held;

  ElasticOutcomeFixture(TestSuite& tests, int32_t peerSlot, const String& name, bool assignmentIsValid) : suite(tests)
  {
    self.uuid = 0x9a01;
    thisNeuron = &self;
    iaas.useRequestedDeliveryPrefix = assignmentIsValid;
    configureElasticPrefixTarget(brain, mothership, iaas, machine, 53, 0x9a11, "cloud-elastic-outcome"_ctv);
    brain.nBrains = 3;
    brain.hasAuthoritativeTopology = true;
    for (uint128_t uuid : {uint128_t(0x9a01), uint128_t(0x9a02), uint128_t(0x9a03)})
    {
      ClusterMachine member = {};
      member.uuid = uuid;
      member.isBrain = true;
      brain.authoritativeTopology.machines.push_back(member);
    }
    peer.uuid = 0x9a02;
    peer.boottimens = 0x9a02;
    peer.connected = peer.registrationFresh = peer.isFixedFile = true;
    peer.fslot = peerSlot;
    peer.existingMasterUUID = self.uuid;
    peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
    brain.brains.insert(&peer);
    (void)sendElasticPrefixRegistration(brain, mothership, request, name);
  }

  ~ElasticOutcomeFixture()
  {
    brain.brains.erase(&peer);
    brain.activeMotherships.erase(&mothership);
    thisNeuron = previousNeuron;
  }

  void acknowledge()
  {
    held = brain.masterAuthorityRuntimeState;
    String serialized;
    ProdigyMasterAuthorityStateTransitionAck receipt = {};
    serializeMasterAuthorityTransition(serialized, held, brain.brainConfig);
    suite.require(prodigyComputeSHA256Hex(serialized, receipt.transitionDigest), "elastic_outcome_receipt_digest");
    receipt.generation = held.generation;
    receipt.peerUUID = peer.uuid;
    receipt.peerBootNs = peer.boottimens;
    brain.acknowledgeMasterAuthorityTransition(&peer, receipt);
  }

  bool replied(RoutableSubnetRegistration& response)
  {
    const bool found = extractRoutableSubnetRegistrationResponse(mothership.wBuffer, response);
    mothership.wBuffer.clear();
    return found;
  }

  bool successorRegistersThePrefix()
  {
    TestBrain successor;
    ElasticPrefixBrainIaaS provider;
    Machine target;
    Mothership other;
    configureElasticPrefixTarget(successor, other, provider, target, 57, machine.uuid, machine.cloudID);
    provider.requestedDeliveryPrefix = IPPrefix("10.0.0.88", false, 32);
    successor.nBrains = 1;
    suite.require(successor.applyReplicatedMasterAuthorityRuntimeState(held, true), "elastic_outcome_successor_restores_the_held_state");
    for (auto& assignment : successor.masterAuthorityRuntimeState.pendingElasticAddressAssignments) assignment.nextAttemptMs = 0;
    successor.reconcilePendingElasticAddressAssignments();
    successor.activeMotherships.erase(&other);
    return !successor.brainConfig.distributableExternalSubnets.empty();
  }
};

// An assignment ends registered or rolled back. The operator hears which one
// only when no successor can end it the other way.
static void testElasticOutcomeHoldsAfterMasterLoss(TestSuite& suite)
{
  ScopedFreshRing ring;
  ScopedSocketPair sockets;
  if (!sockets.create(suite, "elastic_outcome_socket")) return;
  const int32_t peerSlot = sockets.adoptLeftIntoFixedFileSlot();
  RoutableSubnetRegistration response;

  {
    ElasticOutcomeFixture app(suite, peerSlot, "elastic-outcome-rollback"_ctv, false);
    suite.expect(app.iaas.assignCalls == 0, "elastic_outcome_assignment_waits_for_a_majority");
    app.acknowledge();
    suite.expect(app.iaas.assignCalls == 1 && app.iaas.releaseCalls == 0 && !app.replied(response) && app.successorRegistersThePrefix(),
                 "elastic_rollback_waits_while_a_successor_would_still_assign");
    app.acknowledge();
    suite.expect(app.iaas.assignCalls == 1 && app.iaas.releaseCalls == 1 && app.replied(response) && !response.success &&
                     !response.failure.empty() && app.brain.brainConfig.distributableExternalSubnets.empty() &&
                     !app.successorRegistersThePrefix(),
                 "elastic_reported_rollback_holds_on_a_successor");
  }

  // The target changes while no provider call is running.
  {
    ElasticOutcomeFixture app(suite, peerSlot, "elastic-outcome-target"_ctv, true);
    app.machine.cloudID.assign("cloud-elastic-replaced"_ctv);
    app.acknowledge();
    suite.expect(app.iaas.assignCalls == 0 && app.iaas.releaseCalls == 0 && !app.replied(response),
                 "elastic_target_change_rollback_waits_for_a_majority");
    app.acknowledge();
    suite.expect(app.iaas.assignCalls == 0 && app.iaas.releaseCalls == 1 && app.replied(response) && !response.success,
                 "elastic_target_change_rollback_is_reported_once_a_majority_holds_it");
  }

  {
    ElasticOutcomeFixture app(suite, peerSlot, "elastic-outcome-registered"_ctv, true);
    app.acknowledge();
    suite.expect(app.iaas.assignCalls == 1 && app.brain.brainConfig.distributableExternalSubnets.size() == 1 && !app.replied(response),
                 "elastic_registration_is_not_reported_while_a_successor_could_roll_it_back");
    app.acknowledge();
    suite.expect(app.replied(response) && response.success && response.created && app.held.pendingElasticAddressAssignments.empty(),
                 "elastic_registration_is_reported_once_a_majority_holds_it");
  }

  {
    ElasticOutcomeFixture app(suite, peerSlot, "elastic-outcome-unknown"_ctv, true);
    app.acknowledge();
    app.brain.observeAuthorityCommits(Time::msSinceBoot() + TestBrain::apiCredentialCommitTimeoutMs + 1);
    suite.expect(app.replied(response) && !response.success && !response.created && textContains(response.failure, "not known yet") &&
                     textContains(response.failure, "1 of 3 Brains") && app.brain.brainConfig.distributableExternalSubnets.size() == 1,
                 "elastic_registration_without_a_majority_says_the_outcome_is_not_known");
  }
}

// The same for a prefix that needs no provider: a successor without the change
// has the old registry.
static void testPlainRoutablePrefixReplyHoldsAfterMasterLoss(TestSuite& suite)
{
  ScopedFreshRing ring;
  ScopedSocketPair sockets;
  if (!sockets.create(suite, "plain_prefix_outcome_socket")) return;
  const int32_t peerSlot = sockets.adoptLeftIntoFixedFileSlot();
  // The fixture's own elastic request fails in the provider and is over first.
  ElasticOutcomeFixture app(suite, peerSlot, "plain-outcome-setup"_ctv, false);
  app.acknowledge();
  app.acknowledge();
  RoutableSubnetRegistration registered;
  RoutableSubnetUnregistration removed;
  (void)app.replied(registered);
  suite.require(app.brain.brainConfig.distributableExternalSubnets.empty(), "plain_prefix_outcome_starts_empty");

  auto registerPrefix = [&]() {
    RoutableSubnetRegistration request;
    request.subnet.name.assign("plain-outcome"_ctv);
    request.subnet.subnet = IPPrefix("198.18.0.2", false, 32);
    request.subnet.usage = ExternalSubnetUsage::wormholes;
    request.subnet.ingressScope = RoutableIngressScope::singleMachine;
    request.subnet.machineUUID = app.machine.uuid;
    String serialized, buffer;
    BitseryEngine::serialize(serialized, request);
    app.brain.mothershipHandler(&app.mothership, buildMothershipMessage(buffer, MothershipTopic::registerRoutableSubnet, serialized));
  };
  auto unregisterPrefix = [&]() {
    RoutableSubnetUnregistration request;
    request.name.assign("plain-outcome"_ctv);
    String serialized, buffer;
    BitseryEngine::serialize(serialized, request);
    app.brain.mothershipHandler(&app.mothership, buildMothershipMessage(buffer, MothershipTopic::unregisterRoutableSubnet, serialized));
  };
  auto unregisterReplied = [&]() {
    const bool found = extractRoutableSubnetUnregistrationResponse(app.mothership.wBuffer, removed);
    app.mothership.wBuffer.clear();
    return found;
  };
  auto expire = [&]() { app.brain.observeAuthorityCommits(Time::msSinceBoot() + TestBrain::apiCredentialCommitTimeoutMs + 1); };
  auto registeredCount = [&]() { return app.brain.brainConfig.distributableExternalSubnets.size(); };

  registerPrefix();
  suite.expect(registeredCount() == 1 && !app.replied(registered), "plain_registration_waits_for_a_majority");
  app.acknowledge();
  suite.expect(app.replied(registered) && registered.success && registered.created, "plain_registration_is_reported_once_a_majority_holds_it");

  unregisterPrefix();
  suite.expect(registeredCount() == 0 && !unregisterReplied(), "plain_unregistration_waits_for_a_majority");
  expire();
  suite.expect(unregisterReplied() && !removed.success && !removed.removed && textContains(removed.failure, "not known yet") &&
                   textContains(removed.failure, "1 of 3 Brains"),
               "plain_unregistration_without_a_majority_says_the_outcome_is_not_known");
  unregisterPrefix();
  suite.expect(!unregisterReplied(), "repeated_unregistration_waits_for_the_first_one");
  app.acknowledge();
  suite.expect(unregisterReplied() && removed.success && !removed.removed, "repeated_unregistration_is_reported_once_a_majority_holds_it");

  registerPrefix();
  expire();
  suite.expect(app.replied(registered) && !registered.success && !registered.created && textContains(registered.failure, "not known yet") &&
                   registeredCount() == 1,
               "plain_registration_without_a_majority_says_the_outcome_is_not_known");
}
