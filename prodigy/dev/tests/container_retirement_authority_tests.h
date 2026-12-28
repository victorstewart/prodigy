#pragma once

// Include after the credential unit's TestBrain and TestSuite fixtures.

static ProdigyContainerRetirementIntent containerRetirementAuthorityIntent(
    uint128_t containerUUID, uint128_t machineUUID, bool acknowledged = false)
{
  ProdigyContainerRetirementIntent intent = {};
  intent.containerUUID = containerUUID;
  intent.applicationID = 73;
  intent.deploymentID = (uint64_t(intent.applicationID) << 48) | 19;
  intent.machineUUID = machineUUID;
  intent.topologyOperationID = 211;
  intent.sourceEpoch = 3;
  intent.targetEpoch = 4;
  intent.intentGeneration = 100;
  intent.killAcked = acknowledged;
  if (!acknowledged)
  {
    NeuronContainerBootstrap bootstrap = {};
    bootstrap.plan.uuid = containerUUID;
    bootstrap.plan.config.applicationID = intent.applicationID;
    bootstrap.plan.config.versionID = 19;
    bootstrap.plan.config.type = ApplicationType::stateful;
    bootstrap.plan.isStateful = true;
    bootstrap.plan.restartOnFailure = false;
    BitseryEngine::serialize(intent.bootstrap, bootstrap);
  }
  return intent;
}

static bool containerRetirementInstallJournal(
    TestBrain& brain, const ProdigyContainerRetirementJournal& journal)
{
  return prodigyStoreContainerRetirementJournalCarrier(
      brain.masterAuthorityRuntimeState.taskExecutions, journal, 1);
}

static void testContainerRetirementAuthority(TestSuite& suite)
{
  constexpr uint128_t machineUUID = uint128_t(0x730001);
  constexpr uint128_t sourceUUID = uint128_t(0x730011);
  constexpr uint128_t extraUUID = uint128_t(0x730012);

  TestBrain brain = {};
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;

  ProdigyContainerRetirementJournal current = {};
  current.intents.push_back(containerRetirementAuthorityIntent(sourceUUID, machineUUID));
  suite.expect(containerRetirementInstallJournal(brain, current),
               "container_retirement_authority_setup_journal");

  // The replicated-authority preparation path must reject a sender that
  // removes, rewinds, or rebinds a durable retirement source before persistence.
  auto rejectsIncoming = [&brain](ProdigyMasterAuthorityRuntimeState incoming) {
    Brain::PreparedMasterAuthorityRuntimeState prepared = {};
    return brain.prepareReplicatedMasterAuthorityRuntimeState(incoming, prepared) == false;
  };

  ProdigyMasterAuthorityRuntimeState removed = brain.masterAuthorityRuntimeState;
  removed.taskExecutions.erase(prodigyContainerRetirementJournalExecutionID);
  removed.generation += 1;
  suite.expect(rejectsIncoming(removed), "container_retirement_authority_rejects_journal_removal");

  ProdigyContainerRetirementJournal acked = current;
  acked.intents[0].killAcked = true;
  acked.intents[0].bootstrap.clear();
  ProdigyMasterAuthorityRuntimeState acknowledged = brain.masterAuthorityRuntimeState;
  suite.expect(prodigyStoreContainerRetirementJournalCarrier(
                   acknowledged.taskExecutions, acked, 2),
               "container_retirement_authority_ack_setup");
  acknowledged.generation += 1;
  Brain::PreparedMasterAuthorityRuntimeState prepared = {};
  const bool acceptedAck = brain.prepareReplicatedMasterAuthorityRuntimeState(acknowledged, prepared);
  suite.expect(acceptedAck, "container_retirement_authority_accepts_monotonic_ack");

  ProdigyMasterAuthorityRuntimeState futureGeneration = acknowledged;
  futureGeneration.generation += 2;
  ProdigyContainerRetirementJournal futureJournal = acked;
  auto futureIntent = containerRetirementAuthorityIntent(extraUUID, machineUUID);
  futureIntent.intentGeneration = futureGeneration.generation + 1;
  futureJournal.intents.push_back(std::move(futureIntent));
  suite.expect(prodigyWriteContainerRetirementJournalCarrier(
                   futureGeneration.taskExecutions.at(prodigyContainerRetirementJournalExecutionID), futureJournal, 3),
               "container_retirement_authority_future_intent_setup");
  suite.expect(rejectsIncoming(futureGeneration),
               "container_retirement_authority_rejects_future_intent_generation");

  // Preparation has no side effects. Make the acknowledged carrier the local
  // baseline before proving that later authority input cannot roll it back.
  brain.masterAuthorityRuntimeState = acknowledged;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = acknowledged.generation;

  ProdigyMasterAuthorityRuntimeState ackReversed = acknowledged;
  suite.expect(prodigyWriteContainerRetirementJournalCarrier(
                   ackReversed.taskExecutions.at(prodigyContainerRetirementJournalExecutionID), current, 3),
               "container_retirement_authority_ack_reverse_bytes_setup");
  ackReversed.generation += 1;
  suite.expect(rejectsIncoming(ackReversed), "container_retirement_authority_rejects_ack_reversal");

  ProdigyContainerRetirementJournal conflicted = acked;
  conflicted.intents[0].machineUUID += 1;
  ProdigyMasterAuthorityRuntimeState identityConflict = acknowledged;
  suite.expect(prodigyWriteContainerRetirementJournalCarrier(
                   identityConflict.taskExecutions.at(prodigyContainerRetirementJournalExecutionID), conflicted, 4),
               "container_retirement_authority_identity_conflict_bytes_setup");
  identityConflict.generation += 1;
  suite.expect(rejectsIncoming(identityConflict), "container_retirement_authority_rejects_identity_conflict");

  // The remaining bootstrap/package cases use the original pending source.
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeState.taskExecutions.clear();
  suite.expect(containerRetirementInstallJournal(brain, current),
               "container_retirement_bootstrap_restores_pending_fixture");

  Machine machine = {};
  machine.uuid = machineUUID;
  Vector<String> bootstraps = {};
  NeuronContainerBootstrap restartable = {};
  restartable.plan.uuid = sourceUUID;
  restartable.plan.config.applicationID = 73;
  restartable.plan.config.versionID = 19;
  restartable.plan.config.type = ApplicationType::stateful;
  restartable.plan.isStateful = true;
  restartable.plan.restartOnFailure = true;
  String restartableBytes = {};
  BitseryEngine::serialize(restartableBytes, restartable);
  bootstraps.push_back(std::move(restartableBytes));
  const bool replaced = brain.mergeContainerRetirementBootstraps(&machine, bootstraps) && bootstraps.size() == 1;
  suite.expect(replaced, "container_retirement_bootstrap_replaces_restartable_source");
  NeuronContainerBootstrap adoption = {};
  suite.expect(replaced && BitseryEngine::deserializeSafe(bootstraps[0], adoption) &&
                   adoption.plan.uuid == sourceUUID && adoption.plan.restartOnFailure == false,
               "container_retirement_bootstrap_uses_adoption_only_source");

  ProdigyContainerRetirementJournal withExtra = current;
  withExtra.intents.push_back(containerRetirementAuthorityIntent(extraUUID, machineUUID));
  suite.expect(containerRetirementInstallJournal(brain, withExtra),
               "container_retirement_bootstrap_pending_setup");
  bootstraps.clear();
  suite.expect(brain.mergeContainerRetirementBootstraps(&machine, bootstraps) && bootstraps.size() == 2,
               "container_retirement_bootstrap_appends_missing_pending_source");

  ProdigyContainerRetirementJournal terminal = withExtra;
  for (auto& intent : terminal.intents)
  {
    intent.killAcked = true;
    intent.bootstrap.clear();
  }
  suite.expect(containerRetirementInstallJournal(brain, terminal),
               "container_retirement_bootstrap_terminal_setup");
  bootstraps.clear();
  suite.expect(brain.mergeContainerRetirementBootstraps(&machine, bootstraps) && bootstraps.empty(),
               "container_retirement_bootstrap_excludes_terminal_source");

  BrainReplicatedContainerRuntimeState pending = {};
  pending.machineUUID = machineUUID;
  pending.plan.uuid = sourceUUID;
  pending.plan.config.applicationID = 73;
  pending.plan.config.versionID = 19;
  brain.pendingReplicatedContainerRuntimeStates[pending.plan.config.deploymentID()].push_back(pending);
  ProdigyPersistentMasterAuthorityPackage package = {};
  brain.capturePersistentMasterAuthorityPackage(package);
  suite.expect(package.containerRuntimeStates.empty(),
               "container_retirement_package_filters_pending_runtime_source");
}

static void testContainerRetirementAuthorityQuarantinesDelayedRuntime(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  constexpr uint16_t applicationID = 73;
  constexpr uint128_t machineUUID = uint128_t(0x730101);
  constexpr uint128_t sourceUUID = uint128_t(0x730111);
  constexpr uint128_t controlUUID = uint128_t(0x730112);

  TestBrain brain = {};
  Mesh mesh = {};
  brain.mesh = &mesh;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  brain.weAreMaster = false;
  brain.noMasterYet = false;
  brain.brainConfig.datacenterFragment = 1;
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;

  Machine machine = {};
  machine.uuid = machineUUID;
  machine.private4 = 0x0a730101;
  machine.fragment = 1;
  machine.state = MachineState::healthy;
  machine.runtimeReady = true;
  machine.neuron.machine = &machine;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  ApplicationDeployment deployment = {};
  seedStatefulDeployRequestPlan(deployment.plan, applicationID);
  deployment.plan.config.versionID = 19;
  deployment.nShardGroups = 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.deploymentsByApp.insert_or_assign(applicationID, &deployment);

  auto runtimeState = [&](uint128_t containerUUID, uint16_t port) {
    BrainReplicatedContainerRuntimeState state = {};
    state.machineUUID = machine.uuid;
    state.machinePrivate4 = machine.private4;
    state.plan.uuid = containerUUID;
    state.plan.config = deployment.plan.config;
    state.plan.isStateful = true;
    state.plan.state = ContainerState::healthy;
    state.plan.runtimeReady = true;
    state.plan.fragment = uint8_t(containerUUID & 0xff);
    state.plan.createdAtMs = 731;
    const uint64_t service = (uint64_t(applicationID) << 48) | uint64_t(port);
    state.plan.advertisements.insert_or_assign(
        service, Advertisement(service, ContainerState::healthy, ContainerState::destroying, port));
    Subscription subscription = {};
    subscription.service = service + 0x1000000;
    subscription.nature = SubscriptionNature::all;
    subscription.startAt = ContainerState::healthy;
    subscription.stopAt = ContainerState::destroying;
    state.plan.subscriptions.insert_or_assign(subscription.service, subscription);
    return state;
  };

  const BrainReplicatedContainerRuntimeState oldHealthySource = runtimeState(sourceUUID, 19'181);
  const BrainReplicatedContainerRuntimeState unrelatedHealthyControl = runtimeState(controlUUID, 19'182);
  brain.applyReplicatedContainerRuntimeState(oldHealthySource);
  brain.applyReplicatedContainerRuntimeState(unrelatedHealthyControl);
  auto sourceIt = brain.containers.find(sourceUUID);
  auto controlIt = brain.containers.find(controlUUID);
  ContainerView *source = sourceIt != brain.containers.end() ? sourceIt->second : nullptr;
  ContainerView *control = controlIt != brain.containers.end() ? controlIt->second : nullptr;
  suite.expect(source != nullptr && control != nullptr &&
                   deployment.containers.contains(source) && deployment.containers.contains(control) &&
                   !source->advertisements.empty() && !control->advertisements.empty() &&
                   !source->subscriptions.empty() && source->advertisingOnPorts.contains(19'181),
               "container_retirement_runtime_ordinary_live_upserts_apply_before_authority_fence");

  ProdigyContainerRetirementJournal pendingJournal = {};
  pendingJournal.intents.push_back(containerRetirementAuthorityIntent(sourceUUID, machineUUID));
  ProdigyMasterAuthorityRuntimeState pendingAuthority = brain.masterAuthorityRuntimeState;
  pendingAuthority.generation = 101;
  suite.require(prodigyStoreContainerRetirementJournalCarrier(
                    pendingAuthority.taskExecutions, pendingJournal, 101),
                "container_retirement_runtime_pending_authority_setup");
  suite.require(brain.applyReplicatedMasterAuthorityRuntimeState(pendingAuthority, false),
                "container_retirement_runtime_pending_authority_applies");

  sourceIt = brain.containers.find(sourceUUID);
  source = sourceIt != brain.containers.end() ? sourceIt->second : nullptr;
  auto machineIndex = machine.containersByDeploymentID.find(deployment.plan.config.deploymentID());
  bool sourceIndexed = false;
  bool controlIndexed = false;
  if (machineIndex != machine.containersByDeploymentID.end())
  {
    for (ContainerView *indexed : machineIndex->second)
    {
      sourceIndexed = sourceIndexed || indexed == source;
      controlIndexed = controlIndexed || indexed == control;
    }
  }
  suite.expect(source != nullptr && source->state == ContainerState::destroying &&
                   source->runtimeReady == false && source->advertisements.empty() &&
                   source->subscriptions.empty() && source->advertisingOnPorts.empty() &&
                   deployment.containers.contains(source) == false &&
                   deployment.waitingOnContainers.contains(source) && sourceIndexed == false &&
                   controlIndexed && deployment.containers.contains(control) &&
                   !control->advertisements.empty() && control->advertisingOnPorts.contains(19'182),
               "container_retirement_runtime_pending_authority_quarantines_only_source_and_preserves_lifetime");

  ProdigyContainerRetirementJournal terminalJournal = pendingJournal;
  terminalJournal.intents[0].killAcked = true;
  terminalJournal.intents[0].bootstrap.clear();
  ProdigyMasterAuthorityRuntimeState terminalAuthority = brain.masterAuthorityRuntimeState;
  terminalAuthority.generation = 102;
  suite.require(prodigyStoreContainerRetirementJournalCarrier(
                    terminalAuthority.taskExecutions, terminalJournal, 102),
                "container_retirement_runtime_terminal_authority_setup");
  suite.require(brain.applyReplicatedMasterAuthorityRuntimeState(terminalAuthority, false),
                "container_retirement_runtime_terminal_authority_applies");

  brain.applyReplicatedContainerRuntimeState(oldHealthySource);
  sourceIt = brain.containers.find(sourceUUID);
  source = sourceIt != brain.containers.end() ? sourceIt->second : nullptr;
  suite.expect(source != nullptr && source->state == ContainerState::destroying &&
                   deployment.containers.contains(source) == false &&
                   source->advertisements.empty() && control != nullptr &&
                   deployment.containers.contains(control),
               "container_retirement_runtime_delayed_healthy_source_cannot_resurrect_after_terminal_authority");

  ProdigyPersistentMasterAuthorityPackage package = {};
  brain.capturePersistentMasterAuthorityPackage(package);
  bool capturedSource = false;
  for (const BrainReplicatedContainerRuntimeState& state : package.containerRuntimeStates)
  {
    capturedSource = capturedSource || state.plan.uuid == sourceUUID;
  }
  TestBrain restored = {};
  thisBrain = &restored;
  suite.expect(capturedSource == false && restored.applyPersistentMasterAuthorityPackage(package),
               "container_retirement_runtime_terminal_package_excludes_source_before_cold_restore");
  Machine restoredMachine = {};
  restoredMachine.uuid = machine.uuid;
  restoredMachine.private4 = machine.private4;
  restoredMachine.fragment = machine.fragment;
  restoredMachine.state = MachineState::healthy;
  restoredMachine.runtimeReady = true;
  restoredMachine.neuron.machine = &restoredMachine;
  ApplicationDeployment restoredDeployment = {};
  restoredDeployment.plan = deployment.plan;
  restoredDeployment.nShardGroups = 1;
  restored.machines.insert(&restoredMachine);
  restored.machinesByUUID.insert_or_assign(restoredMachine.uuid, &restoredMachine);
  restored.deployments.insert_or_assign(restoredDeployment.plan.config.deploymentID(), &restoredDeployment);
  restored.deploymentsByApp.insert_or_assign(applicationID, &restoredDeployment);
  restored.applyReplicatedContainerRuntimeState(oldHealthySource);
  suite.expect(restored.containers.contains(sourceUUID) == false,
               "container_retirement_runtime_cold_restored_terminal_journal_rejects_delayed_source");

  restored.deploymentsByApp.erase(applicationID);
  restored.deployments.erase(restoredDeployment.plan.config.deploymentID());
  restored.machinesByUUID.erase(restoredMachine.uuid);
  restored.machines.erase(&restoredMachine);
  thisBrain = &brain;
  if (source != nullptr)
  {
    deployment.waitingOnContainers.erase(source);
    brain.containers.erase(sourceUUID);
    delete source;
  }
  if (control != nullptr)
  {
    mesh.stopAllSubscriptions(control);
    mesh.stopAllAdvertisments(control);
    deployment.containers.erase(control);
    machine.removeContainerIndexEntry(control->deploymentID, control);
    brain.containers.erase(controlUUID);
    delete control;
  }
  brain.deploymentsByApp.erase(applicationID);
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.machinesByUUID.erase(machine.uuid);
  brain.machines.erase(&machine);
  brain.mesh = nullptr;
  thisBrain = previousBrain;
}

static void testContainerRetirementDurability(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  ScopedSocketPair sockets = {};
  if (!suite.require(sockets.create(suite, "retirement_terminal_socket"), "retirement_terminal_socket_ready")) return;
  TestNeuron local = {};
  local.uuid = 0x730001;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &local;
  StreamingTestBrain brain = {};
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine member = {};
  member.uuid = local.uuid;
  member.isBrain = true;
  brain.authoritativeTopology.machines.push_back(member);
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;
  Machine machine = {};
  machine.uuid = local.uuid;
  machine.neuron.machine = &machine;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = sockets.adoptLeftIntoFixedFileSlot();
  machine.neuron.connected = true;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  brain.neurons.insert(&machine.neuron);
  ProdigyContainerRetirementJournal journal = {};
  journal.intents.push_back(containerRetirementAuthorityIntent(0x730011, machine.uuid));
  suite.expect(containerRetirementInstallJournal(brain, journal), "retirement_terminal_pending_intent");
  suite.expect(brain.containerRetirementAuthorityAcknowledged(), "retirement_terminal_single_commissioned_owner");
  NeuronView impostor = {};
  impostor.machine = &machine;
  suite.expect(!brain.noteContainerRetirementTerminal(0x730011, &impostor), "retirement_terminal_rejects_noncurrent_stream");
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  ApplicationDeployment deployment = {};
  seedStatefulDeployRequestPlan(deployment.plan, 73);
  deployment.plan.config.versionID = 19;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  ContainerView *waiting = new ContainerView();
  waiting->uuid = 0x730011;
  waiting->deploymentID = deployment.plan.config.deploymentID();
  waiting->applicationID = 73;
  waiting->machine = &machine;
  waiting->state = ContainerState::destroying;
  waiting->destructionWaiterDeploymentID = waiting->deploymentID;
  deployment.waitingOnContainers.insert_or_assign(waiting, ContainerState::destroyed);
  suite.expect(brain.noteContainerRetirementTerminal(0x730011, &machine.neuron) &&
                   brain.pendingRuntimePersistence.size() == 1 && !brain.masterAuthorityRuntimeStateDurable,
               "retirement_terminal_waits_for_authority_receipt");
  suite.expect(!brain.reconcileContainerRetirements(), "retirement_terminal_held_receipt_cannot_complete");
  suite.expect(deployment.waitingOnContainers.size() == 1, "retirement_terminal_retains_waiter_before_receipt");
  brain.finishRuntimePersistence(false);
  suite.expect(!brain.reconcileContainerRetirements(), "retirement_terminal_failed_receipt_cannot_complete");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  suite.expect(brain.pendingRuntimePersistence.size() == 1, "retirement_terminal_existing_owner_retries_persistence");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.reconcileContainerRetirements() &&
                   brain.statefulTopologyRetirementSettled(journal.intents[0].deploymentID, 211),
               "retirement_terminal_durable_receipt_allows_completion");
  suite.expect(deployment.waitingOnContainers.empty(), "retirement_terminal_completes_waiter_without_global_index");
  if (!deployment.waitingOnContainers.empty()) { deployment.waitingOnContainers.clear(); delete waiting; }
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.neurons.erase(&machine.neuron);
  brain.machinesByUUID.erase(machine.uuid);
  brain.machines.erase(&machine);
  thisNeuron = previousNeuron;
  thisBrain = previousBrain;
}

// A retirement's source machine never answers its kill. Only a machine that
// is gone for good settles the retirement without that answer: its durable
// retirement is journaled, or it already left the authoritative topology. One
// that is only missing may still run the source, so it is waited for.
static void testContainerRetirementOutlivesItsMachine(TestSuite& suite)
{
  enum class Source : uint8_t { missingMember, disconnected, unidentifiedMember, retiring, retiringAfterFailover, left };
  for (Source source : {Source::missingMember, Source::disconnected, Source::unidentifiedMember,
                        Source::retiring, Source::retiringAfterFailover, Source::left})
  {
    ScopedFreshRing ring = {};
    TestNeuron local = {};
    local.uuid = 0x730201;
    NeuronBase *previousNeuron = thisNeuron;
    BrainBase *previousBrain = thisBrain;
    thisNeuron = &local;
    StreamingTestBrain brain = {};
    thisBrain = &brain;
    brain.weAreMaster = true;
    brain.nBrains = 1;
    brain.hasAuthoritativeTopology = true;
    ClusterMachine member = {};
    member.uuid = local.uuid;
    member.isBrain = true;
    brain.authoritativeTopology.machines.push_back(member);
    brain.masterAuthorityRuntimeState.generation = 100;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 100;
    Machine machine = {};
    machine.uuid = 0x730202;
    machine.neuron.machine = &machine;
    if (source != Source::left)
    {
      ClusterMachine worker = {};
      worker.uuid = source == Source::unidentifiedMember ? uint128_t(0) : machine.uuid;
      brain.authoritativeTopology.machines.push_back(worker);
    }
    const bool present = source == Source::disconnected || source == Source::retiring;
    if (present)
    {
      brain.machines.insert(&machine);
      brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    }
    ProdigyContainerRetirementJournal journal = {};
    journal.intents.push_back(containerRetirementAuthorityIntent(0x730211, machine.uuid));
    suite.expect(containerRetirementInstallJournal(brain, journal), "retirement_gone_machine_pending_intent");
    const bool gone = source >= Source::retiring;
    if (gone && source != Source::left)
    {
      Vector<Machine *> aliases;
      aliases.push_back(&machine);
      uint64_t identityID = 0;
      brain.holdRuntimePersistence = true;
      suite.expect(brain.journalMachineRetirement(aliases, false, identityID), "retirement_gone_machine_journals_its_retirement");
      suite.expect(!brain.reconcileContainerRetirements() && brain.pendingRuntimePersistence.size() == 1,
                   "retirement_gone_machine_waits_for_a_durable_machine_retirement");
      brain.finishRuntimePersistence(true);
    }
    brain.holdRuntimePersistence = true;
    const uint64_t deploymentID = journal.intents[0].deploymentID;
    const bool first = brain.reconcileContainerRetirements();
    if (gone)
    {
      suite.expect(!first && brain.pendingRuntimePersistence.size() == 1 && !brain.reconcileContainerRetirements() &&
                       !brain.statefulTopologyRetirementSettled(deploymentID, 211),
                   "retirement_gone_machine_receipt_waits_until_it_is_durable");
      brain.finishRuntimePersistence(true);
      suite.expect(brain.reconcileContainerRetirements() && brain.statefulTopologyRetirementSettled(deploymentID, 211),
                   "retirement_settles_once_its_machine_is_gone_for_good");
    }
    else
    {
      suite.expect(!first && brain.pendingRuntimePersistence.empty() &&
                       !brain.statefulTopologyRetirementSettled(deploymentID, 211),
                   "retirement_waits_for_a_machine_that_may_return");
    }
    brain.retiredMachineIdentities.clear();
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
    thisNeuron = previousNeuron;
    thisBrain = previousBrain;
  }
}

static void testContainerRetirementPreKill(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  TestNeuron local = {};
  local.uuid = 0x730101;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  thisNeuron = &local;
  StreamingTestBrain brain = {};
  thisBrain = &brain;
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine member = {};
  member.uuid = local.uuid;
  member.isBrain = true;
  brain.authoritativeTopology.machines.push_back(member);
  brain.masterAuthorityRuntimeState.generation = 100;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 100;
  Machine machine = {};
  machine.uuid = local.uuid;
  ApplicationDeployment deployment = {};
  seedStatefulDeployRequestPlan(deployment.plan, 73);
  deployment.plan.config.versionID = 19;
  deployment.nShardGroups = 1;
  deployment.statefulWorkerTopologyUpgradePending = true;
  deployment.statefulWorkerTopologyUpgradePhase = StatefulWorkerTopologyUpgradePhase::blueDraining;
  deployment.statefulWorkerTopologyUpgradeOperationID = 211;
  deployment.statefulWorkerTopologyUpgradeSourceEpoch = 3;
  deployment.statefulWorkerTopologyUpgradeTargetEpoch = 4;
  deployment.statefulWorkerTopologyUpgradeSourceWorkerCount = 1;
  deployment.statefulWorkerTopologyUpgradeTargetWorkerCount = 2;
  deployment.statefulWorkerTopologyLockedShardGroups.insert(0);
  ContainerView source = {};
  configureStatefulTopologySourceContainer(source, deployment,
      StatefulMeshRoles::forShardGroup(deployment.plan.stateful, 73, 0), 0, uint128_t(0x730111));
  source.machine = &machine;
  source.fragment = 1;
  deployment.containers.insert(&source);
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.containers.insert_or_assign(source.uuid, &source);
  brain.holdRuntimePersistence = true;
  suite.expect(!brain.prepareStatefulTopologyRetirement(&deployment) &&
                   brain.pendingRuntimePersistence.size() == 1 && source.state == ContainerState::healthy &&
                   machine.neuron.wBuffer.empty(),
               "retirement_pre_kill_persists_intent_without_mutating_source");
  brain.finishRuntimePersistence(false);
  suite.expect(!brain.prepareStatefulTopologyRetirement(&deployment) && machine.neuron.wBuffer.empty(),
               "retirement_pre_kill_failed_persistence_blocks_destruction");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  brain.finishRuntimePersistence(true);
  suite.expect(brain.prepareStatefulTopologyRetirement(&deployment),
               "retirement_pre_kill_durable_authority_admits_exact_sources");
  ProdigyContainerRetirementJournal journal = {};
  const bool decoded = brain.decodeContainerRetirementJournal(brain.masterAuthorityRuntimeState, journal);
  suite.expect(decoded && journal.intents.size() == 1 && journal.intents[0].containerUUID == source.uuid &&
                   journal.intents[0].machineUUID == machine.uuid && !journal.intents[0].killAcked,
               "retirement_pre_kill_captures_exact_source_and_machine");
  deployment.statefulWorkerTopologyUpgradePhaseChangedAtMs = 1000;
  suite.expect(brain.statefulTopologyRetirementStarted(deployment.plan.config.deploymentID(), 211) &&
                   !deployment.statefulWorkerTopologyUpgradeRollbackEligibleAt(1001),
               "retirement_pre_kill_intent_permanently_fences_clock_rollback");
  deployment.containers.erase(&source);
  brain.containers.erase(source.uuid);
  brain.deployments.erase(deployment.plan.config.deploymentID());
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}

// A stateless replacement keeps its predecessor's TCP portal until the
// successor's exact listener is routed. Minimal single-portal stateless plan.
static DeploymentPlan replacementTCPRetirementPlan(uint16_t applicationID, uint16_t versionID = 1)
{
  DeploymentPlan plan = {};
  seedDeployRequestPlan(plan, applicationID);
  plan.config.type = ApplicationType::stateless;
  plan.config.versionID = versionID;
  plan.isStateful = false;
  plan.useHostNetworkNamespace = false;
  plan.moveConstructively = false;
  plan.requiresDatacenterUniqueTag = false;
  plan.canaryCount = 0;
  plan.stateless.nBase = 1;
  plan.advertisements.clear();
  plan.subscriptions.clear();
  plan.whiteholes.clear();
  plan.wormholes.clear();
  Wormhole endpoint = {};
  endpoint.name.assign("replacement"_ctv);
  endpoint.source = ExternalAddressSource::registeredRoutablePrefix;
  endpoint.routablePrefixUUID = uint128_t(0x7a110001);
  endpoint.layer4 = IPPROTO_TCP;
  endpoint.externalPort = 443;
  endpoint.containerPort = 8443;
  plan.wormholes.push_back(std::move(endpoint));
  return plan;
}

static void testReplacementTCPRetirementDesiredContract(TestSuite& suite)
{
  DeploymentPlan plan = replacementTCPRetirementPlan(6);
  plan.wormholes[0].externalAddress = IPAddress("2001:db8::71", true);
  plan.wormholes[0].deliveryAddress = plan.wormholes[0].externalAddress;
  SwitchboardWormholeDesiredState desired = {};
  desired.wormholes = plan.wormholes;
  desired.retirement = SwitchboardWormholeRetirement::drain;
  desired.replacementSourceUUID = uint128_t(0x7101);
  desired.replacementSuccessorDeploymentID = (uint64_t(62'710) << 48) | 6;
  desired.replacementWaiterDeploymentID = (uint64_t(62'711) << 48) | 7;
  String encoded = {};
  SwitchboardWormholeDesiredState decoded = {};
  suite.expect(prodigyWormholeDesiredStateValid(desired) &&
                   prodigyEncodeWormholeDesiredState(desired, encoded) &&
                   prodigyDecodeWormholeDesiredState(encoded, decoded) &&
                   decoded.retirement == SwitchboardWormholeRetirement::drain &&
                   decoded.replacementSourceUUID == desired.replacementSourceUUID &&
                   decoded.replacementSuccessorDeploymentID == desired.replacementSuccessorDeploymentID &&
                   decoded.replacementWaiterDeploymentID == desired.replacementWaiterDeploymentID,
               "replacement_drain_marker_roundtrip_binds_exact_source_successor_and_waiter");
  decoded.replacementSuccessorDeploymentID = 0;
  suite.expect(!prodigyWormholeDesiredStateValid(decoded),
               "replacement_drain_marker_rejects_missing_successor_before_router_ack");
  decoded = desired;
  decoded.wormholes.clear();
  suite.expect(!prodigyWormholeDesiredStateValid(decoded),
               "replacement_drain_marker_rejects_empty_coverage_before_source_stop");
}

// Every application drains the same way: the decision reads only the
// container's shape. 62'714 is an arbitrary application.
static constexpr uint16_t replacementTCPDrainApplicationID = 62'714;

static void testReplacementTCPDrainAppliesToEveryApplication(TestSuite& suite)
{
  ApplicationDeployment owner = {}, successor = {};
  owner.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
  successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
  owner.state = DeploymentState::decommissioning;
  owner.next = &successor;
  successor.previous = &owner;
  ContainerView source = {};
  source.applicationID = replacementTCPDrainApplicationID;
  source.wormholes = owner.plan.wormholes;
  suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "tcp_drain_applies_to_an_arbitrary_stateless_replacement");
  for (uint16_t applicationID : {uint16_t(6), uint16_t(7), uint16_t(41'001)})
  {
    source.applicationID = applicationID;
    owner.plan.config.applicationID = applicationID;
    suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source),
                 "tcp_drain_decision_is_independent_of_application_id");
  }
  // One retirement marker for every protocol: a UDP-only source drains too.
  source.wormholes[0].layer4 = IPPROTO_UDP;
  suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "drain_applies_to_a_udp_only_stateless_replacement");
  source.wormholes[0].layer4 = IPPROTO_ICMPV6;
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "drain_skips_a_container_without_a_tcp_or_udp_wormhole");
  source.wormholes.clear();
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "tcp_drain_skips_a_container_without_wormholes");
  source.wormholes = owner.plan.wormholes;
  suite.expect(ApplicationDeployment::plannedStopSuccessorDeploymentID(owner) == successor.plan.config.deploymentID(),
               "rolling_update_drains_behind_the_next_version");
  owner.next = nullptr;
  owner.state = DeploymentState::running;
  suite.expect(ApplicationDeployment::statelessPlannedStopDrains(owner, source) &&
                   ApplicationDeployment::plannedStopSuccessorDeploymentID(owner) == owner.plan.config.deploymentID(),
               "planned_stop_without_a_new_version_drains_behind_its_own_deployment");
  owner.state = DeploymentState::decommissioning;
  owner.next = &successor;
  owner.plan.config.type = ApplicationType::stateful;
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(owner, source),
               "tcp_drain_never_applies_to_stateful_members");
  owner.next = successor.previous = nullptr;
}

static void testReplacementTCPRetirementSuccessor(TestSuite& suite)
{
  ScopedAsyncMothershipRing ring = {};
  StreamingTestBrain brain = {};
  ApplicationDeployment owner = {}, successor = {};
  owner.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
  successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
  owner.state = DeploymentState::decommissioning;
  owner.next = &successor;
  successor.previous = &owner;
  Machine machine = {};
  machine.neuron.machine = &machine;
  machine.neuron.connected = true;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 2;
  ContainerView source = {}, member = {};
  source.machine = member.machine = &machine;
  source.applicationID = member.applicationID = replacementTCPDrainApplicationID;
  source.deploymentID = owner.plan.config.deploymentID();
  member.deploymentID = successor.plan.config.deploymentID();
  source.replacementTCPDrain = source.destructionWaiterDeploymentID = member.deploymentID;
  owner.plan.wormholes[0].externalAddress = IPAddress("198.18.0.2", false);
  source.wormholes = member.wormholes = owner.plan.wormholes;
  owner.containers.insert(&source);
  successor.containers.insert(&member);
  brain.deployments.emplace(source.deploymentID, &owner);
  brain.deployments.emplace(member.deploymentID, &successor);
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_holds_source_before_successor_ready");
  member.state = ContainerState::healthy;
  member.runtimeReady = true;
  // Its routes are applied: a published revision with nothing pending.
  member.wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
  suite.expect(brain.replacementTCPHasSuccessor(&source), "tcp_retirement_accepts_healthy_matching_listener");
  member.wormholeRuntimePendingMachines.insert(1);
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_waits_for_successor_routing_ack");
  member.wormholeRuntimePendingMachines.clear();
  ++member.wormholes[0].externalPort;
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_rejects_successor_missing_exact_portal");
  --member.wormholes[0].externalPort;
  machine.neuron.connected = false;
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_holds_source_when_successor_disconnected");
  machine.neuron.connected = true;
  source.wormholes.clear();
  suite.expect(!brain.replacementTCPHasSuccessor(&source), "tcp_retirement_holds_source_after_listener_loss");
  brain.deployments.clear();
  owner.containers.clear();
  successor.containers.clear();
  owner.next = successor.previous = nullptr;
  machine.neuron.fslot = -1;
}

static bool replacementTCPStopQueuedForTest(Machine& machine, uint128_t sourceUUID)
{
  bool found = false;
  forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
    if (NeuronTopic(queued->topic) != NeuronTopic::stopDrainedReplacement) return;
    uint8_t *args = queued->args;
    uint128_t uuid = 0;
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    found = found || uuid == sourceUUID;
  });
  return found;
}

// A router that never confirms a drain's withdrawal must not hold the rollout
// forever, and no live router may still admit new flows to the source when it
// is stopped.
static bool drainReportHas(const String& report, std::string_view needle)
{
  return std::string_view(reinterpret_cast<const char *>(report.data()), report.size()).find(needle) != std::string_view::npos;
}

static bool drainReportHasText(const String& report, const String& needle)
{
  return drainReportHas(report, std::string_view(reinterpret_cast<const char *>(needle.data()), needle.size()));
}

// A draining source, its covering successor, and one other router.
struct ReplacementDrainFixture
{
  TransportCredentialCohortTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  TestNeuron self = {};
  NeuronBase *previousNeuron = nullptr;
  BrainBase *previousBrain = nullptr;
  ScopedFreshRing ring = {};
  Machine owner = {}, router = {};
  ApplicationDeployment retiring = {}, successor = {};
  // A completed destruction deletes the source's view, as in production.
  ContainerView *sourceView = new ContainerView();
  ContainerView& source = *sourceView;
  ContainerView member = {};
  uint128_t sourceUUID = uint128_t(0x5B21);

  explicit ReplacementDrainFixture(uint8_t layer4)
  {
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.ignited = true;
    brain.nBrains = 1;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.brainConfig.datacenterFragment = 1;
    brain.captureNeuronControlRenewals = true;
    self.uuid = uint128_t(0x5B10);
    previousNeuron = thisNeuron;
    thisNeuron = &self;
    ClusterMachine selfMember = {};
    selfMember.uuid = self.uuid;
    selfMember.isBrain = true;
    brain.authoritativeTopology.machines.push_back(selfMember);
    previousBrain = thisBrain;
    thisBrain = &brain;
    owner.uuid = uint128_t(0x5B11);
    owner.fragment = 0x5B1u;
    router.uuid = uint128_t(0x5B12);
    router.fragment = 0x5B2u;
    uint16_t slot = 44;
    for (Machine *machine : {&owner, &router})
    {
      machine->state = MachineState::healthy;
      machine->runtimeReady = true;
      machine->neuron.machine = machine;
      machine->neuron.connected = true;
      machine->neuron.isFixedFile = true;
      machine->neuron.fslot = slot++;
      machine->neuron.pendingSend = true;
      brain.machines.insert(machine);
      brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
    }
    owner.neuron.ioGeneration = 31;
    router.neuron.ioGeneration = 41;
    retiring.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
    successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
    retiring.plan.wormholes[0].externalAddress = IPAddress("198.18.0.3", false);
    retiring.plan.wormholes[0].layer4 = layer4;
    successor.plan.wormholes = retiring.plan.wormholes;
    retiring.state = DeploymentState::decommissioning;
    retiring.next = &successor;
    successor.previous = &retiring;
    source.uuid = uint128_t(0x5B21);
    member.uuid = uint128_t(0x5B22);
    source.machine = member.machine = &owner;
    source.fragment = 9;
    member.fragment = 10;
    source.applicationID = member.applicationID = replacementTCPDrainApplicationID;
    source.deploymentID = retiring.plan.config.deploymentID();
    member.deploymentID = successor.plan.config.deploymentID();
    source.state = member.state = ContainerState::healthy;
    member.runtimeReady = true;
    source.replacementTCPDrain = source.destructionWaiterDeploymentID = member.deploymentID;
    source.wormholes = member.wormholes = retiring.plan.wormholes;
    member.wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
    retiring.containers.insert(&source);
    successor.containers.insert(&member);
    brain.deployments.emplace(source.deploymentID, &retiring);
    brain.deployments.emplace(member.deploymentID, &successor);
    brain.containers.insert_or_assign(source.uuid, &source);
    brain.containers.insert_or_assign(member.uuid, &member);
  }

  ~ReplacementDrainFixture()
  {
    if (!sourceDestroyed()) delete sourceView;
    brain.deployments.clear();
    brain.containers.clear();
    brain.machines.clear();
    brain.machinesByUUID.clear();
    brain.pendingReplacementTCPRetirements.clear();
    brain.replacementSuccessorWaits.clear();
    retiring.containers.clear();
    successor.containers.clear();
    retiring.next = successor.previous = nullptr;
    owner.neuron.fslot = router.neuron.fslot = -1;
    owner.neuron.connected = router.neuron.connected = false;
    thisBrain = previousBrain;
    thisNeuron = previousNeuron;
  }

  bool sourceDestroyed() const
  {
    return !brain.containers.contains(sourceUUID);
  }

  void clearQueues()
  {
    owner.neuron.wBuffer.clear();
    router.neuron.wBuffer.clear();
  }

  void receipt(Machine& machine, SwitchboardWormholeOperationStatus status)
  {
    source.wormholeRuntimePendingMachines.insert(machine.fragment);
    source.wormholeRuntimeFailedMachines.erase(machine.fragment);
    source.wormholeRuntimePendingIOGenerations.insert_or_assign(machine.fragment, machine.neuron.ioGeneration);
    String inbound = {};
    brain.neuronHandler(&machine.neuron, buildNeuronSwitchboardWormholeAcknowledgement(
        inbound, source.generateContainerID(), source.wormholeRuntimeRevision, status, machine.neuron.ioGeneration));
  }

  void confirmEveryRouter()
  {
    receipt(owner, SwitchboardWormholeOperationStatus::applied);
    receipt(router, SwitchboardWormholeOperationStatus::applied);
  }

  // The retirement action of the last route publication queued to a machine
  // for the source; none when it published an ordinary state or nothing.
  bool lastPublication(Machine& machine, SwitchboardWormholeRetirement& action)
  {
    bool found = false;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *queued) {
      if (NeuronTopic(queued->topic) != NeuronTopic::openSwitchboardWormholes) return;
      String serialized = {};
      uint8_t *args = queued->args;
      Message::extractToStringView(args, serialized);
      SwitchboardWormholeOperation operation = {};
      SwitchboardWormholeDesiredState desired = {};
      if (!BitseryEngine::deserializeSafe(serialized, operation) ||
          operation.containerID != source.generateContainerID() ||
          !prodigyDecodeWormholeDesiredState(operation.desired, desired)) return;
      found = true;
      action = desired.retirement;
    });
    return found;
  }

  bool queued(NeuronTopic topic)
  {
    bool found = false;
    forEachMessageInBuffer(owner.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != topic) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      found = found || uuid == sourceUUID;
    });
    return found;
  }

  void deliverStopReceipt()
  {
    String inbound = {};
    const uint64_t deploymentID = source.deploymentID;
    const uint32_t containerID = source.generateContainerID();
    brain.neuronHandler(&owner.neuron, buildNeuronMessage(inbound, NeuronTopic::stopDrainedReplacement, sourceUUID,
        deploymentID, containerID, member.deploymentID, uint8_t(1)));
  }

  // Every Neuron says on its current stream which version it runs.
  void reportVersion(uint64_t version)
  {
    for (Machine *machine : {&owner, &router})
    {
      machine->neuron.reportedBinaryVersion = version;
      machine->neuron.reportedBinaryVersionIOGeneration = machine->neuron.ioGeneration;
    }
  }

  // The client handover frames queued for the source since the last clear.
  struct ClientHandoverRequests
  {
    uint32_t count = 0, perSecond = 0, limitMs = 0;
  };

  ClientHandoverRequests clientHandoverRequests()
  {
    ClientHandoverRequests requests = {};
    forEachMessageInBuffer(owner.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::clientHandover) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      Message::extractArg<ArgumentNature::fixed>(args, requests.perSecond);
      Message::extractArg<ArgumentNature::fixed>(args, requests.limitMs);
      requests.count += uuid == sourceUUID;
    });
    return requests;
  }

  // The answer comes once the question has left, and a stop follows only then.
  void answerClientHandover(ProdigyClientHandover::State state, uint32_t remaining)
  {
    clearQueues();
    String inbound = {};
    brain.neuronHandler(&owner.neuron, buildNeuronMessage(inbound, NeuronTopic::clientHandover, sourceUUID, uint8_t(state), remaining));
  }

  // Its Neuron has said that the source takes part, and it was told to begin.
  void handoverRuns()
  {
    reportVersion(ProdigyClientHandoverMinimumVersion);
    drainConfirmed();
    brain.driveReplacementTCPRetirement(&source);
    answerClientHandover(ProdigyClientHandover::State::running, ProdigyClientHandover::uncounted);
    clearQueues();
  }

  // Drain published and confirmed by every router, stop not yet sent.
  void drainConfirmed()
  {
    brain.sendNeuronOpenSwitchboardWormholes(&source, source.wormholes);
    confirmEveryRouter();
    clearQueues();
  }
};

// One retirement marker for every protocol: a UDP-only source drains behind
// its successor and is stopped only after every router withdrew it.
static void testReplacementDrainCoversUDPOnlySource(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  suite.require(fixture.brain.replacementTCPHasSuccessor(&fixture.source),
                "udp_drain_fixture_has_a_covering_successor");
  fixture.brain.sendNeuronOpenSwitchboardWormholes(&fixture.source, fixture.source.wormholes);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::drain,
               "udp_only_source_publishes_the_drain_marker_to_every_router");
  fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
  fixture.clearQueues();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(!fixture.queued(NeuronTopic::stopDrainedReplacement),
               "udp_only_source_is_held_until_every_router_withdrew_it");
  fixture.receipt(fixture.router, SwitchboardWormholeOperationStatus::applied);
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "udp_only_source_is_stopped_through_the_drain_not_killed");
  fixture.deliverStopReceipt();
  suite.expect(fixture.sourceDestroyed() &&
                   !fixture.brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID),
               "udp_only_drain_receipt_completes_the_stop_and_leaves_no_drain_set");
}

// A master that is lost after it planned a rollout's retirements leaves them
// to the next one, which must plan them again. A drain under way is replicated
// and stays one.
static void testPlannedRetirementIsPlannedAgainByTheNextMaster(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_TCP);
  ContainerView& source = fixture.source;
  BrainReplicatedContainerRuntimeState planned = {}, draining = {};
  source.state = ContainerState::aboutToDestroy;
  fixture.brain.sendNeuronOpenSwitchboardWormholes(&source, source.wormholes);
  const bool capturedDrain = fixture.brain.captureReplicatedContainerRuntimeState(&source, draining);
  source.replacementTCPDrain = source.destructionWaiterDeploymentID = 0;
  fixture.brain.pendingReplacementTCPRetirements.clear();
  fixture.brain.sendNeuronOpenSwitchboardWormholes(&source, source.wormholes);
  suite.require(capturedDrain && fixture.brain.captureReplicatedContainerRuntimeState(&source, planned),
                "inherited_retirement_fixture_captures_both_rows");

  fixture.brain.weAreMaster = false;
  (void)fixture.brain.applyReplicatedContainerRuntimeStateNow(draining);
  suite.expect(source.state == ContainerState::aboutToDestroy && source.replacementTCPDrain == fixture.member.deploymentID,
               "inherited_drain_goes_on");
  (void)fixture.brain.applyReplicatedContainerRuntimeStateNow(planned);
  suite.expect(source.state == ContainerState::healthy && source.replacementTCPDrain == 0,
               "inherited_planned_retirement_is_no_longer_marked");
  fixture.successor.state = DeploymentState::deploying;
  fixture.successor.scheduleRemainingPreviousStatelessDestruction("promotion");
  suite.expect(fixture.successor.toSchedule.size() == 1 && source.plannedWork != nullptr,
               "inherited_rollout_retires_its_predecessor");
  fixture.successor.toSchedule.clear();
  source.plannedWork = nullptr;
}

// A new master takes over while a scale-in or a move drains a replica. The
// replica holds no slot, so its end leaves the counts at what still runs and
// a later loss is replaced.
static void testInheritedDrainHoldsNoSlot(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_TCP);
  ApplicationDeployment& deployment = fixture.retiring;
  ContainerView& source = fixture.source;
  ContainerView& member = fixture.member;
  fixture.successor.containers.erase(&member);
  fixture.successor.previous = nullptr;
  deployment.next = nullptr;
  deployment.state = DeploymentState::running;
  deployment.plan.stateless.nBase = deployment.nTargetBase = 1;
  member.deploymentID = source.deploymentID;
  deployment.containers.insert(&member);
  source.lifetime = member.lifetime = ApplicationLifetime::base;
  source.replacementTCPDrain = source.destructionWaiterDeploymentID = source.deploymentID;
  source.state = ContainerState::aboutToDestroy;

  deployment.rebuildRecoveredContainerCounts();
  suite.expect(deployment.nDeployedBase == 1 && deployment.countPerMachine[&fixture.owner] == 1,
               "inherited_drain_holds_no_slot");
  fixture.brain.completeReplacementTCPRetirement(&deployment, &source);
  suite.expect(fixture.sourceDestroyed() && deployment.nDeployedBase == 1 && deployment.nHealthyBase == 1,
               "inherited_drain_leaves_the_counts_of_the_replica_that_stays");
  deployment.containers.erase(&member);
}

// The second replica of a new version crashes while a predecessor's replica
// drains behind the first. The rollout fails and the predecessor serves on with that
// replica: it is not replaced, and no later version waits for it to leave.
static void testFailedRolloutKeepsItsDrainingReplica(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_TCP);
  ApplicationDeployment& serving = fixture.retiring;
  ApplicationDeployment& failing = fixture.successor;
  ContainerView& source = fixture.source;
  fixture.brain.sendNeuronOpenSwitchboardWormholes(&source, source.wormholes);
  serving.plan.stateless.nBase = serving.nTargetBase = 2;
  serving.nDeployedBase = serving.nHealthyBase = 1;
  failing.plan.stateless.nBase = failing.nTargetBase = failing.nDeployedBase = 2;
  failing.nHealthyBase = 1;
  failing.state = DeploymentState::deploying;
  source.lifetime = fixture.member.lifetime = ApplicationLifetime::base;
  source.state = ContainerState::aboutToDestroy;
  ContainerView *crashing = new ContainerView();
  crashing->uuid = uint128_t(0x5B23);
  crashing->applicationID = fixture.member.applicationID;
  crashing->deploymentID = fixture.member.deploymentID;
  crashing->lifetime = ApplicationLifetime::base;
  crashing->state = ContainerState::scheduled;
  crashing->machine = &fixture.router;
  failing.containers.insert(crashing);
  fixture.brain.containers.insert_or_assign(crashing->uuid, crashing);
  failing.waitingOnContainers.insert_or_assign(crashing, ContainerState::healthy);
  failing.waitingOnContainers.insert_or_assign(&source, ContainerState::destroyed);
  fixture.brain.driveReplacementTCPRetirement(&source);
  fixture.clearQueues();

  failing.containerFailed(crashing, Time::now<TimeResolution::ms>(), SIGSEGV, "exited"_ctv, false);
  suite.expect(failing.state == DeploymentState::failed && serving.state == DeploymentState::running && source.state == ContainerState::healthy &&
                   serving.toSchedule.empty() && serving.containers.size() == 1 && serving.nDeployedBase == 1,
               "failed_rollout_replaces_no_replica_that_drained");

  fixture.brain.driveReplacementTCPRetirement(&source);
  fixture.confirmEveryRouter();
  fixture.brain.driveReplacementTCPRetirement(&source);
  fixture.brain.driveRestoredReplacement(&source);
  suite.expect(source.state == ContainerState::healthy && source.replacementTCPDrain == 0 && source.replacementAwaitingSuccessor == 0 &&
                   source.destructionWaiterDeploymentID == 0 && serving.nHealthyBase == 1 &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "failed_rollout_returns_the_draining_replica_to_service");
  suite.expect(failing.endFailedRollout() && failing.waitingOnContainers.empty(),
               "failed_rollout_does_not_wait_for_the_replica_it_kept");
}

// A new master finds a replica draining behind a version that has failed.
static void testInheritedDrainOfAFailedRolloutEnds(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_TCP);
  ApplicationDeployment& serving = fixture.retiring;
  ContainerView& source = fixture.source;
  serving.plan.stateless.nBase = serving.nTargetBase = 1;
  source.lifetime = ApplicationLifetime::base;
  source.state = ContainerState::aboutToDestroy;
  fixture.successor.state = DeploymentState::failed;
  serving.state = DeploymentState::running;
  serving.rebuildRecoveredContainerCounts();
  suite.expect(serving.nDeployedBase == 1 && serving.nHealthyBase == 1, "inherited_failed_rollout_drain_keeps_its_slot");
  fixture.drainConfirmed();
  fixture.brain.driveReplacementTCPRetirement(&source);
  fixture.confirmEveryRouter();
  fixture.brain.driveReplacementTCPRetirement(&source);
  fixture.brain.driveRestoredReplacement(&source);
  suite.expect(source.state == ContainerState::healthy && source.replacementAwaitingSuccessor == 0,
               "inherited_failed_rollout_drain_returns_to_service");
}

// Successor lost mid-drain: the source is restored, nothing is killed, and
// it drains again once a successor covers it.
static void testReplacementDrainRestoresOnSuccessorLoss(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.drainConfirmed();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.source.replacementRestoring &&
                   fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::restore &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "successor_lost_mid_drain_publishes_the_restore_marker");
  fixture.clearQueues();
  fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.source.replacementTCPDrain != 0 && fixture.source.replacementRestoring,
               "restore_waits_for_every_router");
  fixture.receipt(fixture.router, SwitchboardWormholeOperationStatus::applied);
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.source.replacementTCPDrain == 0 && !fixture.source.replacementRestoring &&
                   fixture.source.replacementAwaitingSuccessor == fixture.member.deploymentID &&
                   fixture.brain.replacementSuccessorWaits.contains(fixture.source.uuid) &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "successor_lost_mid_drain_restores_the_source_and_nothing_is_killed");
  fixture.brain.driveRestoredReplacement(&fixture.source);
  suite.expect(fixture.source.replacementTCPDrain == 0 && fixture.source.replacementAwaitingSuccessor != 0,
               "restored_source_keeps_serving_without_a_successor");
  fixture.member.state = ContainerState::healthy;
  fixture.brain.driveRestoredReplacement(&fixture.source);
  action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.source.replacementTCPDrain == fixture.member.deploymentID &&
                   fixture.source.replacementAwaitingSuccessor == 0 &&
                   !fixture.brain.replacementSuccessorWaits.contains(fixture.source.uuid) &&
                   fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::drain,
               "restored_source_drains_again_once_a_successor_covers_it");
}

// A restore racing the stop: once the stop was sent the source leaves on the
// stop path. Nothing is restored, so no target can return for it.
static void testReplacementDrainRestoreRacingStop(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.drainConfirmed();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.require(fixture.source.replacementTCPStopSent, "restore_race_fixture_sent_the_stop");
  fixture.clearQueues();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(!fixture.source.replacementRestoring && !fixture.lastPublication(fixture.router, action) &&
                   !fixture.lastPublication(fixture.owner, action),
               "successor_lost_after_the_stop_publishes_no_restore");
  fixture.deliverStopReceipt();
  suite.expect(fixture.sourceDestroyed() &&
                   !fixture.brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID) &&
                   !fixture.brain.replacementSuccessorWaits.contains(fixture.sourceUUID),
               "restore_racing_the_stop_completes_on_the_stop_path_with_nothing_draining");
}

// Another instance serves: a restore that a router never confirms ends at the
// bound on the immediate stop path, and names that router.
static void testReplacementDrainUnconfirmedRestoreEndsAtBound(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.drainConfirmed();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
  fixture.clearQueues();
  // The member is back, routed by every router that routes the source.
  fixture.member.state = ContainerState::healthy;
  fixture.member.wormholeRuntimePendingMachines.insert(fixture.router.fragment);
  fixture.source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - Brain::replacementDrainHardEndMs - 1;
  fixture.brain.spinApplicationProgressMessages.clear();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  String routerName = {};
  routerName.snprintf<" {itoa}"_ctv>(uint64_t(fixture.router.fragment));
  suite.expect(fixture.queued(NeuronTopic::killContainer) && fixture.source.replacementTCPDrain == 0 &&
                   !fixture.source.replacementRestoring &&
                   fixture.brain.spinApplicationProgressMessages.size() == 1 &&
                   drainReportHas(fixture.brain.spinApplicationProgressMessages[0], std::string_view("restore unconfirmed")) &&
                   drainReportHasText(fixture.brain.spinApplicationProgressMessages[0], routerName),
               "unconfirmed_restore_stops_immediately_at_the_bound_and_names_the_router");
}

// The restored source is the last instance that serves: a router that never
// confirms it does not end it. It leaves once another instance serves, with
// its own process, or when its deployment is removed or replaced.
static void testReplacementDrainKeepsTheLastServingSource(TestSuite& suite)
{
  enum class End { anotherServes, processGone, removed, confirmed, newerPlan };
  for (End end : {End::anotherServes, End::processGone, End::removed, End::confirmed, End::newerPlan})
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    ContainerView& source = fixture.source;
    auto& brain = fixture.brain;
    fixture.drainConfirmed();
    fixture.member.state = ContainerState::crashedRestarting;
    brain.driveReplacementTCPRetirement(&source);
    fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
    fixture.clearQueues();
    const int64_t bound = Brain::replacementDrainHardEndMs + 1;
    source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - bound;
    source.replacementTCPRouterRenewals.insert_or_assign(fixture.router.fragment,
        ContainerView::ReplacementTCPRouterRenewal{fixture.router.neuron.ioGeneration, Time::msSinceBoot() - 1});
    brain.spinApplicationProgressMessages.clear();
    brain.renewedNeuronControlFragments.clear();
    for (int pass = 0; pass < 3; ++pass) brain.driveReplacementTCPRetirement(&source);
    suite.expect(!fixture.queued(NeuronTopic::killContainer) && !fixture.queued(NeuronTopic::stopDrainedReplacement) &&
                     source.replacementRestoring && brain.spinApplicationProgressMessages.size() == 1 &&
                     drainReportHas(brain.spinApplicationProgressMessages[0], std::string_view("serves on until another instance")),
                 "unconfirmed_restore_keeps_the_last_serving_source_and_says_so_once");

    // The router comes back on a new stream: the restore is published again.
    fixture.router.neuron.ioGeneration += 1;
    source.wormholeRuntimePendingMachines.clear();
    source.wormholeRuntimeFailedMachines.clear();
    brain.driveReplacementTCPRetirement(&source);
    SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
    suite.expect(fixture.lastPublication(fixture.router, action) && action == SwitchboardWormholeRetirement::restore,
                 "held_restore_is_published_again_on_a_new_stream");
    // It refuses still: its stream is renewed, at a slower pace.
    const size_t before = brain.renewedNeuronControlFragments.size();
    source.replacementTCPRouterRenewals[fixture.router.fragment].atMs = Time::msSinceBoot() - Brain::replacementTCPRouterWithdrawalTimeoutMs - 1;
    brain.driveReplacementTCPRetirement(&source);
    const size_t early = brain.renewedNeuronControlFragments.size();
    source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - Brain::replacementRestoreHeldRenewalMs - 1;
    source.replacementTCPRouterRenewals[fixture.router.fragment].atMs = Time::msSinceBoot() - Brain::replacementRestoreHeldRenewalMs - 1;
    brain.driveReplacementTCPRetirement(&source);
    suite.expect(early == before && brain.renewedNeuronControlFragments.size() == before + 1,
                 "held_restore_renews_the_stream_of_a_refusing_router");
    fixture.clearQueues();

    switch (end)
    {
      case End::anotherServes:
        fixture.member.state = ContainerState::healthy;
        brain.driveReplacementTCPRetirement(&source);
        suite.expect(fixture.queued(NeuronTopic::killContainer) && source.replacementTCPDrain == 0,
                     "held_source_stops_once_another_instance_serves");
        break;
      case End::processGone:
        brain.containerRetirementInventoryByMachine[fixture.owner.uuid].authorityEpoch = brain.masterAuthorityEpoch;
        brain.containerRetirementInventoryByMachine[fixture.owner.uuid].ioGeneration = fixture.owner.neuron.ioGeneration;
        brain.driveReplacementTCPRetirement(&source);
        suite.expect(fixture.queued(NeuronTopic::killContainer) && source.replacementTCPDrain == 0,
                     "held_source_ends_when_its_machine_no_longer_has_it");
        break;
      case End::removed:
        fixture.retiring.next = nullptr;
        fixture.successor.previous = nullptr;
        brain.driveReplacementTCPRetirement(&source);
        suite.expect(fixture.queued(NeuronTopic::killContainer) && source.replacementTCPDrain == 0,
                     "held_source_stops_when_its_deployment_is_removed");
        break;
      case End::confirmed:
        fixture.receipt(fixture.router, SwitchboardWormholeOperationStatus::applied);
        brain.driveReplacementTCPRetirement(&source);
        suite.expect(source.replacementTCPDrain == 0 && !source.replacementRestoring && !source.replacementRestoreHeld &&
                         source.replacementAwaitingSuccessor == fixture.member.deploymentID,
                     "held_restore_completes_when_the_last_router_confirms");
        break;
      case End::newerPlan:
        fixture.member.state = ContainerState::healthy;
        suite.expect(ApplicationDeployment::choosePlannedStopDrain(&fixture.retiring, &source) && !source.replacementRestoring,
                     "held_source_drains_behind_a_newer_plan");
        break;
    }
  }
}

// A Brain takeover mid-drain: the new master rebuilds the drain, or the
// restore, from the replicated marker and finishes it within the bound.
static void testReplacementDrainSurvivesTakeover(TestSuite& suite)
{
  for (bool restoring : {false, true})
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    fixture.drainConfirmed();
    if (restoring)
    {
      fixture.member.state = ContainerState::crashedRestarting;
      fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    }
    BrainReplicatedContainerRuntimeState state = {};
    state.plan.uuid = fixture.source.uuid;
    state.plan.config = fixture.retiring.plan.config;
    state.plan.fragment = fixture.source.fragment;
    state.plan.wormholes = fixture.source.wormholes;
    state.machineUUID = fixture.owner.uuid;
    state.wormholeRuntimeDesired = fixture.source.wormholeRuntimeDesired;
    state.wormholeRuntimeRevision = fixture.source.wormholeRuntimeRevision;
    // The promoted master holds only replicated state.
    fixture.source.replacementTCPDrain = 0;
    fixture.source.replacementRestoring = false;
    fixture.source.destructionWaiterDeploymentID = 0;
    fixture.source.replacementTCPRouterAcks.clear();
    fixture.brain.pendingReplacementTCPRetirements.clear();
    fixture.clearQueues();
    const auto applied = fixture.brain.applyReplicatedContainerRuntimeStateNow(state);
    suite.expect(applied == Brain::ReplicatedContainerRuntimeStateApplyResult::applied &&
                     fixture.source.replacementTCPDrain == fixture.member.deploymentID &&
                     fixture.source.replacementRestoring == restoring &&
                     fixture.source.destructionWaiterDeploymentID == fixture.member.deploymentID &&
                     fixture.brain.pendingReplacementTCPRetirements.contains(fixture.source.uuid),
                 restoring ? "takeover_rebuilds_a_restore_from_the_replicated_marker"
                           : "takeover_rebuilds_a_drain_from_the_replicated_marker");
    // The new master republishes the replicated marker on every router's
    // current stream; the routers confirm and their frames are delivered.
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    fixture.confirmEveryRouter();
    fixture.clearQueues();
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    if (restoring)
      suite.expect(fixture.source.replacementTCPDrain == 0 && !fixture.source.replacementRestoring &&
                       fixture.source.replacementAwaitingSuccessor == fixture.member.deploymentID &&
                       !fixture.queued(NeuronTopic::killContainer),
                   "takeover_mid_restore_finishes_the_restore_and_clears_the_drain");
    else
    {
      suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement),
                   "takeover_mid_drain_finishes_the_drain");
      fixture.deliverStopReceipt();
      suite.expect(fixture.sourceDestroyed() &&
                       !fixture.brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID),
                   "takeover_mid_drain_completes_the_stop_and_leaves_no_drain_set");
    }
  }
}

// The source's machine rebooted during the drain: its Neuron has neither the
// container nor the exit receipt, so it leaves every stop unanswered. Only an
// inventory of this authority and stream, received after the stop, says so.
static void testReplacementDrainEndsWhenTheMachineLostTheSource(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  Brain& brain = fixture.brain;
  Machine& owner = fixture.owner;
  for (ContainerView *container : {&fixture.source, &fixture.member})
  {
    container->setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment, owner.fragment, container->fragment);
    container->addresses.emplace_back(container->meshAddress, uint8_t(128));
    owner.upsertContainerIndexEntry(container->deploymentID, container);
  }
  fixture.drainConfirmed();
  brain.driveReplacementTCPRetirement(&fixture.source);
  suite.require(fixture.queued(NeuronTopic::stopDrainedReplacement), "lost_source_fixture_sent_the_stop");
  const auto drive = [&](int64_t elapsedMs) {
    fixture.clearQueues();
    fixture.source.replacementTCPStopSentAtMs -= elapsedMs;
    fixture.source.replacementTCPStopUnansweredSinceMs -= elapsedMs;
    if (auto last = brain.containerRetirementInventoryByMachine.find(owner.uuid);
        last != brain.containerRetirementInventoryByMachine.end()) last->second.receivedAtMs -= elapsedMs;
    brain.driveReplacementTCPRetirement(&fixture.source);
  };
  const auto inventory = [&](uint64_t epoch, uint64_t ioGeneration, int64_t receivedAtMs) {
    Brain::ContainerRetirementInventory reported = {};
    reported.authorityEpoch = epoch;
    reported.ioGeneration = ioGeneration;
    reported.receivedAtMs = receivedAtMs;
    reported.present.insert(fixture.member.uuid);
    brain.containerRetirementInventoryByMachine.insert_or_assign(owner.uuid, std::move(reported));
  };
  // The Neuron's own reply, with or without the source.
  const auto deliverInventory = [&](bool withSource) {
    String upload = {};
    const uint32_t headerOffset = Message::appendHeader(upload, NeuronTopic::stateUpload);
    local_container_subnet6 fragment = {};
    fragment.dpfx = brain.brainConfig.datacenterFragment;
    fragment.mpfx[0] = uint8_t(owner.fragment >> 16);
    fragment.mpfx[1] = uint8_t(owner.fragment >> 8);
    fragment.mpfx[2] = uint8_t(owner.fragment);
    Message::appendAlignedBuffer<Alignment::one>(upload, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
    const auto append = [&](ContainerView& container, ApplicationDeployment& deployment) {
      String serialized = {};
      BitseryEngine::serialize(serialized, container.generatePlan(deployment.plan));
      Message::appendValue(upload, serialized);
    };
    append(fixture.member, fixture.successor);
    if (withSource) append(fixture.source, fixture.retiring);
    Message::finish(upload, headerOffset);
    brain.neuronHandler(&owner.neuron, reinterpret_cast<Message *>(upload.data()));
  };

  drive(5'000);
  suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement) && !owner.stateUploadRequestPending,
               "unanswered_stop_is_sent_again_and_asks_for_no_inventory_yet");

  const int64_t limitMs = 2 * 1000 * int64_t(prodigyStatelessStopTimeoutSeconds);
  drive(limitMs);
  suite.expect(!fixture.sourceDestroyed() && owner.stateUploadRequestPending &&
                   fixture.queued(NeuronTopic::stopDrainedReplacement),
               "stop_unanswered_for_long_asks_for_an_inventory");
  if (fixture.sourceDestroyed()) return;

  const int64_t now = Time::msSinceBoot();
  inventory(brain.masterAuthorityEpoch, owner.neuron.ioGeneration, fixture.source.replacementTCPStopUnansweredSinceMs - 1);
  drive(5'000);
  suite.expect(!fixture.sourceDestroyed(), "inventory_from_before_the_stop_settles_no_drain");
  if (fixture.sourceDestroyed()) return;
  inventory(brain.masterAuthorityEpoch + 1, owner.neuron.ioGeneration, now);
  drive(5'000);
  suite.expect(!fixture.sourceDestroyed(), "inventory_of_another_authority_epoch_settles_no_drain");
  if (fixture.sourceDestroyed()) return;
  inventory(brain.masterAuthorityEpoch, owner.neuron.ioGeneration - 1, now);
  drive(5'000);
  suite.expect(!fixture.sourceDestroyed(), "inventory_of_an_earlier_stream_settles_no_drain");
  if (fixture.sourceDestroyed()) return;

  deliverInventory(true);
  suite.expect(!owner.stateUploadRequestPending && owner.runtimeReady, "lost_source_inventory_reply_is_accepted");
  drive(5'000);
  suite.expect(!fixture.sourceDestroyed() && fixture.queued(NeuronTopic::stopDrainedReplacement) &&
                   !owner.stateUploadRequestPending,
               "source_still_on_its_machine_is_only_told_to_stop_again");
  if (fixture.sourceDestroyed()) return;

  drive(limitMs);
  suite.expect(owner.stateUploadRequestPending, "source_that_does_not_stop_is_looked_for_again");
  deliverInventory(false);
  suite.expect(!fixture.sourceDestroyed(), "an_inventory_alone_ends_no_drain");
  if (fixture.sourceDestroyed()) return;
  drive(5'000);
  suite.expect(fixture.sourceDestroyed() && !brain.pendingReplacementTCPRetirements.contains(fixture.sourceUUID) &&
                   !fixture.queued(NeuronTopic::killContainer) && !fixture.retiring.containers.contains(fixture.sourceView),
               "source_absent_from_the_inventory_after_the_stop_ends_its_drain");
}

// (d) Every planned stop drains behind a member of the same endpoints: for
// scale-in, compaction relocation, a planned machine drain or a canary
// rollback that member belongs to the source's own deployment. A planned
// stop never drains the last such member.
static void testPlannedStopDrainsBehindOwnDeployment(TestSuite& suite)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.retiring.next = nullptr;
  fixture.successor.previous = nullptr;
  fixture.retiring.state = DeploymentState::running;
  fixture.successor.containers.erase(&fixture.member);
  fixture.member.deploymentID = fixture.source.deploymentID;
  fixture.retiring.containers.insert(&fixture.member);
  fixture.source.destructionWaiterDeploymentID = fixture.source.deploymentID;
  fixture.source.replacementTCPDrain = 0;
  suite.expect(ApplicationDeployment::choosePlannedStopDrain(&fixture.retiring, &fixture.source) &&
                   fixture.source.replacementTCPDrain == fixture.source.deploymentID &&
                   fixture.brain.plannedStopDrains == 1 && fixture.brain.plannedStopsWithoutDrain == 0,
               "scale_in_drains_behind_a_healthy_member_of_its_own_deployment");
  fixture.member.state = ContainerState::aboutToDestroy;
  suite.expect(!ApplicationDeployment::choosePlannedStopDrain(&fixture.retiring, &fixture.source) &&
                   fixture.source.replacementTCPDrain == 0 &&
                   fixture.brain.plannedStopDrains == 1 && fixture.brain.plannedStopsWithoutDrain == 1,
               "planned_stop_never_drains_the_last_member_of_its_endpoints_and_counts_the_immediate_stop");
  fixture.member.state = ContainerState::healthy;
  fixture.source.replacementTCPDrain = fixture.source.deploymentID;
  fixture.member.replacementTCPDrain = fixture.source.deploymentID;
  suite.expect(!fixture.brain.replacementTCPHasSuccessor(&fixture.source),
               "a_draining_member_is_never_a_successor");
  fixture.member.replacementTCPDrain = 0;
  fixture.retiring.containers.erase(&fixture.member);
  suite.expect(!fixture.brain.replacementTCPHasSuccessor(&fixture.source),
               "a_source_never_succeeds_itself");
  fixture.retiring.containers.insert(&fixture.member);
  fixture.retiring.state = DeploymentState::decommissioning;
  suite.expect(!ApplicationDeployment::statelessPlannedStopDrains(fixture.retiring, fixture.source),
               "removing_the_whole_deployment_never_drains");
  fixture.retiring.state = DeploymentState::running;
  fixture.drainConfirmed();
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "scale_in_stops_the_source_through_the_drain");
  fixture.retiring.containers.erase(&fixture.member);
  fixture.successor.containers.insert(&fixture.member);
}

// A scale-in drain whose deployment is then removed stops the source at
// once instead of restoring it: nothing will succeed it.
static void testPlannedStopDrainEndsWhenDeploymentIsRemoved(TestSuite& suite, bool handsClientsOver)
{
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.retiring.next = nullptr;
  fixture.successor.previous = nullptr;
  fixture.retiring.state = DeploymentState::running;
  fixture.successor.containers.erase(&fixture.member);
  fixture.member.deploymentID = fixture.source.deploymentID;
  fixture.retiring.containers.insert(&fixture.member);
  fixture.source.replacementTCPDrain = fixture.source.destructionWaiterDeploymentID = fixture.source.deploymentID;
  if (handsClientsOver) fixture.handoverRuns();
  else fixture.brain.sendNeuronOpenSwitchboardWormholes(&fixture.source, fixture.source.wormholes);
  suite.expect(fixture.source.handsClientsOver == handsClientsOver, "deployment_removed_mid_drain_fixture_hands_over");
  fixture.clearQueues();
  fixture.retiring.state = DeploymentState::decommissioning;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  suite.expect(fixture.queued(NeuronTopic::killContainer) && !fixture.queued(NeuronTopic::stopDrainedReplacement) &&
                   !(fixture.lastPublication(fixture.owner, action) && action == SwitchboardWormholeRetirement::restore),
               "deployment_removed_mid_drain_stops_the_source_without_a_restore");
  fixture.retiring.containers.erase(&fixture.member);
  fixture.successor.containers.insert(&fixture.member);
}

// Between the withdrawal and the stop a copy hands its clients over, if its
// application takes part. One that never said so is asked once and stopped,
// and one on an older Neuron is not even asked.
static void testClientHandoverComesBeforeTheStop(TestSuite& suite)
{
  using State = ProdigyClientHandover::State;
  for (const uint64_t version : {uint64_t(0), ProdigyClientHandoverMinimumVersion - 1})
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    if (version != 0) fixture.reportVersion(version);
    fixture.drainConfirmed();
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    suite.expect(fixture.clientHandoverRequests().count == 0 && fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "client_handover_is_never_asked_of_an_older_neuron");
  }
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    fixture.reportVersion(ProdigyClientHandoverMinimumVersion);
    fixture.brain.sendNeuronOpenSwitchboardWormholes(&fixture.source, fixture.source.wormholes);
    fixture.receipt(fixture.owner, SwitchboardWormholeOperationStatus::applied);
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    suite.expect(fixture.clientHandoverRequests().count == 0, "client_handover_waits_until_every_router_withdrew_the_source");
    fixture.receipt(fixture.router, SwitchboardWormholeOperationStatus::applied);
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    const auto question = fixture.clientHandoverRequests();
    suite.expect(question.count == 1 && question.perSecond != 0 && question.limitMs == 0 &&
                     !fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "client_handover_first_asks_whether_the_copy_takes_part");
    fixture.answerClientHandover(State::unsupported, 0);
    suite.expect(fixture.clientHandoverRequests().count == 0 && fixture.queued(NeuronTopic::stopDrainedReplacement) &&
                     !fixture.source.handsClientsOver,
                 "copy_that_takes_no_part_stops_after_one_round_trip");
  }
  for (const State ending : {State::done, State::expired, State::unsupported})
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    ContainerView& source = fixture.source;
    fixture.reportVersion(ProdigyClientHandoverMinimumVersion);
    fixture.drainConfirmed();
    fixture.brain.driveReplacementTCPRetirement(&source);
    fixture.answerClientHandover(State::running, ProdigyClientHandover::uncounted);
    auto request = fixture.clientHandoverRequests();
    suite.expect(request.count == 1 && request.perSecond == ProdigyClientHandover::perSecond &&
                     request.limitMs == ProdigyClientHandover::limitMs && source.handsClientsOver &&
                     !fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "client_handover_begins_with_a_pace_and_a_limit");
    fixture.answerClientHandover(State::running, 40);
    fixture.brain.driveReplacementTCPRetirement(&source);
    suite.expect(source.clientHandover.remaining == 40 && fixture.clientHandoverRequests().count == 0 &&
                     !fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "client_handover_holds_the_stop_while_clients_are_left");
    source.clientHandover.askedAtMs -= Brain::clientHandoverAskIntervalMs;
    fixture.brain.driveReplacementTCPRetirement(&source);
    request = fixture.clientHandoverRequests();
    suite.expect(request.count == 1 && request.limitMs == ProdigyClientHandover::limitMs, "client_handover_is_asked_for_again");
    fixture.answerClientHandover(ending, ending == State::expired ? 3 : 0);
    suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
                 "client_handover_that_ended_is_followed_by_the_stop");
    fixture.deliverStopReceipt();
    suite.expect(fixture.sourceDestroyed(), "client_handover_ends_with_the_exit_of_the_copy");
  }
  // A connected Neuron that never ends the handover does not hold the copy.
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.handoverRuns();
  const int64_t limit = int64_t(ProdigyClientHandover::limitMs) + Brain::clientHandoverAnswerLimitMs;
  fixture.source.clientHandover.phaseSinceMs = Time::msSinceBoot() - limit + 5'000;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  const bool early = fixture.queued(NeuronTopic::stopDrainedReplacement);
  fixture.source.clientHandover.phaseSinceMs = Time::msSinceBoot() - limit;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(!early && fixture.queued(NeuronTopic::stopDrainedReplacement), "client_handover_that_never_ends_is_bounded");
}

// A handover takes minutes, in which streams come and go. Neither a router
// that reconnects nor the source's own Neuron that does ends it, and neither
// does a successor whose Neuron is away for some seconds.
static void testClientHandoverOutlivesLostStreams(TestSuite& suite)
{
  using State = ProdigyClientHandover::State;
  const int64_t longAgo = Brain::replacementDrainHardEndMs + 1;
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    ContainerView& source = fixture.source;
    fixture.handoverRuns();
    suite.expect(source.replacementTCPUnconfirmedSinceMs == 0, "drain_bound_ends_with_the_last_confirmation");
    fixture.router.neuron.ioGeneration += 1;
    fixture.brain.driveReplacementTCPRetirement(&source);
    suite.expect(source.replacementTCPUnconfirmedSinceMs != 0 && !fixture.queued(NeuronTopic::stopDrainedReplacement) &&
                     !fixture.queued(NeuronTopic::killContainer),
                 "router_that_reconnects_gets_the_whole_bound_again");
    fixture.confirmEveryRouter();
    fixture.answerClientHandover(State::done, 0);
    suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement), "handover_ends_after_a_router_came_back");
  }
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    ContainerView& source = fixture.source;
    fixture.handoverRuns();
    fixture.owner.neuron.connected = false;
    fixture.brain.driveReplacementTCPRetirement(&source);
    source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - longAgo;
    source.replacementSuccessorMissingSinceMs = 0;
    fixture.brain.driveReplacementTCPRetirement(&source);
    suite.expect(!fixture.sourceDestroyed() && fixture.brain.pendingReplacementTCPRetirements.contains(source.uuid) &&
                     !fixture.queued(NeuronTopic::killContainer) && !source.replacementRestoring,
                 "source_whose_neuron_is_away_is_not_stopped");
    // The successor is on the same machine, so both are back together.
    fixture.owner.neuron.connected = true;
    fixture.owner.neuron.ioGeneration += 1;
    fixture.confirmEveryRouter();
    fixture.clearQueues();
    fixture.brain.driveReplacementTCPRetirement(&source);
    suite.expect(fixture.clientHandoverRequests().count == 0 && !fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "handover_waits_for_the_version_of_a_new_stream");
    fixture.reportVersion(ProdigyClientHandoverMinimumVersion);
    fixture.brain.driveReplacementTCPRetirement(&source);
    suite.expect(fixture.clientHandoverRequests().count == 1 &&
                     fixture.clientHandoverRequests().limitMs == ProdigyClientHandover::limitMs &&
                     !fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "handover_goes_on_on_the_new_stream");
  }
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  ContainerView& source = fixture.source;
  fixture.handoverRuns();
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&source);
  suite.expect(!source.replacementRestoring && !fixture.queued(NeuronTopic::stopDrainedReplacement),
               "successor_that_is_away_for_a_moment_ends_no_handover");
  fixture.member.state = ContainerState::healthy;
  fixture.brain.driveReplacementTCPRetirement(&source);
  suite.expect(source.replacementSuccessorMissingSinceMs == 0, "successor_that_returns_starts_the_tolerance_anew");
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&source);
  source.replacementSuccessorMissingSinceMs -= Brain::replacementSuccessorLossToleranceMs;
  fixture.clearQueues();
  fixture.brain.driveReplacementTCPRetirement(&source);
  SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
  const auto cancel = fixture.clientHandoverRequests();
  suite.expect(source.replacementRestoring && fixture.lastPublication(fixture.router, action) &&
                   action == SwitchboardWormholeRetirement::restore && cancel.count == 1 && cancel.perSecond == 0 && cancel.limitMs == 0 &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement) && !fixture.queued(NeuronTopic::killContainer),
               "successor_that_stays_away_restores_the_source_and_cancels_its_handover");
  fixture.answerClientHandover(State::done, 0);
  suite.expect(!fixture.queued(NeuronTopic::stopDrainedReplacement), "late_answer_stops_no_restored_source");
}

// The Neuron keeps the clock and the count, so a new master only asks how the
// handover stands. It never stops a source because it does not know yet.
static void testClientHandoverSurvivesTakeover(TestSuite& suite)
{
  using State = ProdigyClientHandover::State;
  const auto takeOver = [](ReplacementDrainFixture& fixture) {
    BrainReplicatedContainerRuntimeState state = {};
    state.plan.uuid = fixture.source.uuid;
    state.plan.config = fixture.retiring.plan.config;
    state.plan.fragment = fixture.source.fragment;
    state.plan.wormholes = fixture.source.wormholes;
    state.machineUUID = fixture.owner.uuid;
    state.wormholeRuntimeDesired = fixture.source.wormholeRuntimeDesired;
    state.wormholeRuntimeRevision = fixture.source.wormholeRuntimeRevision;
    fixture.brain.pendingReplacementTCPRetirements.clear();
    fixture.clearQueues();
    return fixture.brain.applyReplicatedContainerRuntimeStateNow(state) == Brain::ReplicatedContainerRuntimeStateApplyResult::applied &&
           !fixture.source.handsClientsOver && fixture.source.replacementDrainInherited &&
           fixture.source.clientHandover.phase == ContainerView::ClientHandover::Phase::unknown;
  };
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    fixture.handoverRuns();
    suite.expect(takeOver(fixture), "takeover_forgets_how_the_handover_stood");
    // The new master meets the source's Neuron before the successor's.
    fixture.member.state = ContainerState::crashedRestarting;
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    suite.expect(!fixture.source.replacementRestoring && fixture.clientHandoverRequests().count == 1 &&
                     fixture.clientHandoverRequests().limitMs == 0,
                 "takeover_asks_how_the_handover_stands_before_it_restores_the_source");
    fixture.answerClientHandover(State::running, 12);
    suite.expect(!fixture.source.replacementRestoring && fixture.source.handsClientsOver, "takeover_waits_for_the_successor_of_a_handover");
    fixture.member.state = ContainerState::healthy;
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    fixture.confirmEveryRouter();
    fixture.clearQueues();
    fixture.source.clientHandover.askedAtMs = 0;
    fixture.brain.driveReplacementTCPRetirement(&fixture.source);
    suite.expect(fixture.clientHandoverRequests().count == 1 &&
                     fixture.clientHandoverRequests().limitMs == ProdigyClientHandover::limitMs &&
                     !fixture.queued(NeuronTopic::stopDrainedReplacement),
                 "takeover_keeps_a_running_handover");
    fixture.answerClientHandover(State::expired, 2);
    suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement), "takeover_mid_handover_ends_with_the_stop");
  }
  // One that takes no part is restored at once, as without handovers.
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  fixture.reportVersion(ProdigyClientHandoverMinimumVersion);
  fixture.drainConfirmed();
  (void)takeOver(fixture);
  fixture.member.state = ContainerState::crashedRestarting;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  const bool asked = !fixture.source.replacementRestoring;
  fixture.answerClientHandover(State::unsupported, 0);
  suite.expect(asked && fixture.source.replacementRestoring, "takeover_restores_a_source_that_hands_nothing_over");
}

// A copy sends its clients to all that stay, and these shall not get more
// than they can welcome from all copies that leave.
static void testClientHandoverPace(TestSuite& suite)
{
  suite.expect(Brain::clientHandoverPace(1, 1) == 200 && Brain::clientHandoverPace(3, 2) == 300 &&
                   Brain::clientHandoverPace(30, 1) == ProdigyClientHandover::maximumPerSecond &&
                   Brain::clientHandoverPace(1, 8) == 50 && Brain::clientHandoverPace(0, 0) == 50,
               "client_handover_pace_follows_the_copies_that_receive");
  using State = ProdigyClientHandover::State;
  using Phase = ContainerView::ClientHandover::Phase;
  ReplacementDrainFixture fixture(IPPROTO_UDP);
  // One more copy leaves, and only one receives.
  ContainerView second = {};
  second.uuid = uint128_t(0x5B23);
  second.machine = &fixture.owner;
  second.fragment = 11;
  second.deploymentID = fixture.source.deploymentID;
  second.state = ContainerState::aboutToDestroy;
  second.replacementTCPDrain = fixture.source.replacementTCPDrain;
  second.clientHandover.phase = Phase::runs;
  fixture.brain.containers.insert_or_assign(second.uuid, &second);
  fixture.brain.pendingReplacementTCPRetirements.insert(second.uuid);
  fixture.handoverRuns();
  const bool waited = fixture.source.clientHandover.phase == Phase::waits;
  fixture.source.clientHandover.askedAtMs -= Brain::clientHandoverAskIntervalMs;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(waited && fixture.clientHandoverRequests().count == 1 && fixture.clientHandoverRequests().limitMs == 0 &&
                   !fixture.queued(NeuronTopic::stopDrainedReplacement),
               "no_more_copies_hand_over_than_can_receive");
  // It may still find that nobody is connected to it.
  fixture.clearQueues();
  second.clientHandover.phase = Phase::ended;
  fixture.brain.driveReplacementTCPRetirement(&fixture.source);
  suite.expect(fixture.source.clientHandover.phase == Phase::runs &&
                   fixture.clientHandoverRequests().limitMs == ProdigyClientHandover::limitMs,
               "the_next_copy_hands_over_once_one_has_ended");
  fixture.answerClientHandover(State::done, 0);
  suite.expect(fixture.queued(NeuronTopic::stopDrainedReplacement), "the_next_copy_stops_after_its_handover");
  fixture.brain.pendingReplacementTCPRetirements.erase(second.uuid);
  fixture.brain.containers.erase(second.uuid);
}

// A router that starts anew gets the draining source with the others, marked
// so that no new flow reaches it. One of an older version cannot open it so.
static void testReplayBringsADrainingSourceBack(TestSuite& suite)
{
  for (const uint64_t version : {ProdigyClientHandoverMinimumVersion - 1, ProdigyClientHandoverMinimumVersion})
  {
    ReplacementDrainFixture fixture(IPPROTO_UDP);
    fixture.reportVersion(version);
    fixture.drainConfirmed();
    ApplicationDeployment::planRetirement(&fixture.source);
    fixture.brain.sendNeuronSwitchboardStateSync(&fixture.router);
    SwitchboardWormholeRetirement action = SwitchboardWormholeRetirement::none;
    const bool published = fixture.lastPublication(fixture.router, action);
    if (version < ProdigyClientHandoverMinimumVersion)
      suite.expect(!published, "replay_leaves_a_draining_source_out_for_an_older_neuron");
    else
      suite.expect(published && action == SwitchboardWormholeRetirement::drain, "replay_brings_a_draining_source_back_with_its_marker");
  }
}

static void testReplacementTCPDrainBoundsRouterWithdrawal(TestSuite& suite)
{
  TransportCredentialCohortTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.ignited = true;
  brain.nBrains = 1;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.brainConfig.datacenterFragment = 1;
  brain.captureNeuronControlRenewals = true;
  TestNeuron self = {};
  self.uuid = uint128_t(0x5A10);
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &self;
  ClusterMachine selfMember = {};
  selfMember.uuid = self.uuid;
  selfMember.isBrain = true;
  brain.authoritativeTopology.machines.push_back(selfMember);
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  suite.require(brain.isActiveMaster() && brain.containerRetirementAuthorityAcknowledged(),
                "drain_router_bound_fixture_has_current_authority");

  ScopedFreshRing ring = {};
  Machine owner = {}, router = {};
  owner.uuid = uint128_t(0x5A11);
  owner.fragment = 0x5A1u;
  router.uuid = uint128_t(0x5A12);
  router.fragment = 0x5A2u;
  uint16_t slot = 40;
  for (Machine *machine : {&owner, &router})
  {
    machine->state = MachineState::healthy;
    machine->runtimeReady = true;
    machine->neuron.machine = machine;
    machine->neuron.connected = true;
    machine->neuron.isFixedFile = true;
    machine->neuron.fslot = slot++;
    // Keep frames in wBuffer; the fake fixed-file slots never see I/O.
    machine->neuron.pendingSend = true;
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(machine->uuid, machine);
  }
  owner.neuron.ioGeneration = 11;
  router.neuron.ioGeneration = 21;

  ApplicationDeployment retiring = {}, successor = {};
  retiring.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 1);
  successor.plan = replacementTCPRetirementPlan(replacementTCPDrainApplicationID, 2);
  retiring.plan.wormholes[0].externalAddress = IPAddress("198.18.0.2", false);
  successor.plan.wormholes = retiring.plan.wormholes;
  retiring.state = DeploymentState::decommissioning;
  retiring.next = &successor;
  successor.previous = &retiring;
  ContainerView source = {}, member = {};
  source.uuid = uint128_t(0x5A21);
  member.uuid = uint128_t(0x5A22);
  source.machine = member.machine = &owner;
  source.fragment = 7;
  member.fragment = 8;
  source.applicationID = member.applicationID = replacementTCPDrainApplicationID;
  source.deploymentID = retiring.plan.config.deploymentID();
  member.deploymentID = successor.plan.config.deploymentID();
  source.state = member.state = ContainerState::healthy;
  member.runtimeReady = true;
  source.replacementTCPDrain = source.destructionWaiterDeploymentID = member.deploymentID;
  source.wormholes = member.wormholes = retiring.plan.wormholes;
  source.wormholeRuntimeRevision.assign("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"_ctv);
  member.wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
  retiring.containers.insert(&source);
  successor.containers.insert(&member);
  brain.deployments.emplace(source.deploymentID, &retiring);
  brain.deployments.emplace(member.deploymentID, &successor);
  brain.containers.insert_or_assign(source.uuid, &source);
  brain.containers.insert_or_assign(member.uuid, &member);
  suite.require(brain.replacementTCPHasSuccessor(&source), "drain_router_bound_fixture_has_a_covering_successor");

  const auto deliverReceipt = [&](SwitchboardWormholeOperationStatus status) {
    source.wormholeRuntimePendingMachines.insert(router.fragment);
    source.wormholeRuntimeFailedMachines.erase(router.fragment);
    source.wormholeRuntimePendingIOGenerations.insert_or_assign(router.fragment, router.neuron.ioGeneration);
    String inbound = {};
    brain.neuronHandler(&router.neuron, buildNeuronSwitchboardWormholeAcknowledgement(
        inbound, source.generateContainerID(), source.wormholeRuntimeRevision, status, router.neuron.ioGeneration));
  };
  const auto resetStop = [&] {
    owner.neuron.wBuffer.clear();
    source.replacementTCPStopSent = false;
  };

  // The owner withdrew; the live router rejected the withdrawal on its
  // current stream, which leaves its earlier, admitting state in place.
  source.replacementTCPRouterAcks.insert_or_assign(owner.fragment, owner.neuron.ioGeneration);
  source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - 1'000;
  deliverReceipt(SwitchboardWormholeOperationStatus::rejected);
  suite.expect(!source.replacementTCPRouterAcks.contains(router.fragment) &&
                   source.wormholeRuntimeFailedMachines.contains(router.fragment),
               "drain_does_not_count_a_rejection_on_an_unrenewed_stream_as_withdrawn");
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(!replacementTCPStopQueuedForTest(owner, source.uuid) && brain.renewedNeuronControlFragments.empty(),
               "drain_holds_source_while_a_live_router_has_not_withdrawn");

  // At the bound Brain renews that router's control stream, once per stream.
  source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - Brain::replacementTCPRouterWithdrawalTimeoutMs - 1;
  brain.driveReplacementTCPRetirement(&source);
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(brain.renewedNeuronControlFragments.size() == 1 &&
                   brain.renewedNeuronControlFragments[0] == router.fragment,
               "drain_renews_a_live_router_still_unconfirmed_at_the_bound_once");
  suite.expect(!replacementTCPStopQueuedForTest(owner, source.uuid),
               "drain_does_not_stop_source_when_it_renews_a_router");

  // The router's fresh stream began with a reset that closed the source's
  // routes; its rejected replay therefore leaves nothing admitting.
  router.neuron.ioGeneration = 22;
  deliverReceipt(SwitchboardWormholeOperationStatus::rejected);
  suite.expect(source.replacementTCPRouterAcks.contains(router.fragment) &&
                   source.replacementTCPRouterAcks[router.fragment] == 22,
               "drain_counts_a_rejection_on_a_renewed_stream_as_withdrawn");
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(replacementTCPStopQueuedForTest(owner, source.uuid),
               "drain_stops_source_once_every_live_router_has_withdrawn");

  // Dead or partitioned: before the hard end, wait for Brain's liveness
  // logic to declare an unreachable router gone.
  resetStop();
  source.replacementTCPRouterAcks.erase(router.fragment);
  router.neuron.connected = false;
  source.replacementTCPUnconfirmedSinceMs =
      Time::msSinceBoot() - (Brain::replacementTCPRouterWithdrawalTimeoutMs + Brain::replacementDrainHardEndMs) / 2;
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(!replacementTCPStopQueuedForTest(owner, source.uuid) && brain.renewedNeuronControlFragments.size() == 1,
               "drain_waits_for_the_liveness_verdict_on_an_unreachable_router_before_the_hard_end");
  router.state = MachineState::hardwareFailure;
  brain.driveReplacementTCPRetirement(&source);
  suite.expect(replacementTCPStopQueuedForTest(owner, source.uuid),
               "drain_proceeds_once_an_unreachable_router_is_evicted");

  // At the hard end the drain stops the source anyway and names the router.
  resetStop();
  router.state = MachineState::healthy;
  brain.spinApplicationProgressMessages.clear();
  source.replacementTCPUnconfirmedSinceMs = Time::msSinceBoot() - Brain::replacementDrainHardEndMs - 1;
  brain.driveReplacementTCPRetirement(&source);
  String routerName = {};
  routerName.snprintf<" {itoa}"_ctv>(uint64_t(router.fragment));
  suite.expect(replacementTCPStopQueuedForTest(owner, source.uuid) &&
                   brain.spinApplicationProgressMessages.size() == 1 &&
                   drainReportHas(brain.spinApplicationProgressMessages[0], std::string_view("never confirmed")) &&
                   drainReportHasText(brain.spinApplicationProgressMessages[0], routerName),
               "drain_hard_end_stops_past_an_unreachable_router_and_reports_it");

  brain.deployments.clear();
  brain.containers.clear();
  brain.machines.clear();
  brain.machinesByUUID.clear();
  retiring.containers.clear();
  successor.containers.clear();
  retiring.next = successor.previous = nullptr;
  owner.neuron.fslot = router.neuron.fslot = -1;
  owner.neuron.connected = router.neuron.connected = false;
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}
