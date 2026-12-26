// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// TestBrain and TestSuite fixtures.

#include <prodigy/dev/tests/management_endpoint_fixture.h>

class AsyncTaskArtifactBrain final : public TestBrain {
public:
  // This scenario's private app store, held for the brain's lifetime.
  std::optional<ScopedContainerStoreRoot> artifactRoot;
};

static bool submitAsyncTask(
    TestSuite& suite, AsyncTaskArtifactBrain& brain, Mothership& mothership,
    ScopedAsyncMothershipRing& ring, uint16_t applicationID, uint64_t& executionID)
{
  DeploymentPlan plan = {};
  seedDeployRequestPlan(plan, applicationID);
  plan.config.type = ApplicationType::task;
  plan.config.taskExecutionPolicy = TaskExecutionPolicy::runOnce;
  plan.stateless.nBase = 1;
  plan.canaryCount = 0;
  String taskPlanFailure = {};
  if (!Brain::validateTaskDeploymentPlan(plan, taskPlanFailure))
  {
    suite.expect(false, "task_admission_fixture_plan_is_valid");
    return false;
  }
  String containerBlob = prodigyDiscombobulatorBlobHeaderText();
  containerBlob.append("async-task-artifact"_ctv);
  String serialized = {};
  BitseryEngine::serialize(serialized, plan);
  String frame = {};
  brain.mothershipHandler(&mothership,
      buildMothershipMessage(frame, MothershipTopic::spinApplication, applicationID, serialized,
                             containerBlob));
  ring.runFor(500);
  executionID = plan.config.deploymentID();
  return brain.pendingRuntimePersistence.size() == 1 &&
         brain.masterAuthorityRuntimeState.taskExecutions.contains(executionID) &&
         brain.pendingMothershipSpinArtifacts.contains(executionID) && mothership.wBuffer.empty();
}

static bool beginAsyncTaskAdmission(
    TestSuite& suite, AsyncTaskArtifactBrain& brain, Mothership& mothership,
    ScopedAsyncMothershipRing& ring, uint16_t applicationID, uint64_t& executionID)
{
  String reserveFailure = {};
  if (!brain.reserveApplicationIDMapping("AsyncTaskAdmission"_ctv, applicationID, &reserveFailure))
  {
    suite.expect(false, "task_admission_reserves_application_identity");
    return false;
  }
  return submitAsyncTask(suite, brain, mothership, ring, applicationID, executionID);
}

static void testAsyncTaskAdmissionDurability(TestSuite& suite)
{
  auto setup = [&](AsyncTaskArtifactBrain& brain, Mothership& mothership,
                   ScopedAsyncMothershipRing& ring, ScopedTempDir& store,
                   ScopedSocketPair& sockets, uint16_t applicationID, uint64_t& executionID) -> bool {
    (void)ring;
    if (!suite.require(store.valid(), "task_admission_private_artifact_store_created")) return false;
    brain.artifactRoot.emplace(String(store.path.c_str()));
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    // Exercise admission independently of scheduling: absent follower receipts
    // keep the newly admitted task at the authoritative replication gate.
    brain.nBrains = 3;
    brain.ignited = true;
    brain.persistedMachineInventoryEnumerated = true;
    brain.holdRuntimePersistence = true;
    if (!sockets.create(suite, "task_admission_socket_pair")) return false;
    mothership.isFixedFile = false;
    mothership.fd = sockets.takeLeft();
    if (mothership.fd < 0 || !brain.activateMothershipConnection(&mothership)) return false;
    RingDispatcher::installMultiplexee(&mothership, &brain);
    return beginAsyncTaskAdmission(suite, brain, mothership, ring, applicationID, executionID);
  };

  {
    ScopedAsyncMothershipRing ring = {};
    ScopedTempDir store = {};
    ScopedSocketPair sockets = {};
    AsyncTaskArtifactBrain brain = {};
    Mothership mothership = {};
    uint64_t executionID = 0;
    if (suite.require(setup(brain, mothership, ring, store, sockets, 60'120, executionID),
                      "task_admission_failure_fixture_ready"))
    {
      suite.expect(mothership.wBuffer.empty() && !brain.deployments.contains(executionID),
                   "task_admission_holds_okay_and_provisioning_before_durable_receipt");
      brain.finishRuntimePersistence(false);
      suite.expect(!brain.masterAuthorityRuntimeState.taskExecutions.contains(executionID) &&
                       !brain.deployments.contains(executionID),
                   "task_admission_write_failure_rolls_back_candidate_without_provisioning");
    }
    if (brain.artifactIO) { (void)quiesceArtifactIOForTest(brain.artifactIO.get()); brain.artifactIO.reset(); }
    RingDispatcher::eraseMultiplexee(&mothership);
    brain.activeMotherships.erase(&mothership);
    if (mothership.fd >= 0) { ::close(mothership.fd); mothership.fd = -1; }
  }

  {
    ScopedAsyncMothershipRing ring = {};
    ScopedTempDir store = {};
    ScopedSocketPair sockets = {};
    AsyncTaskArtifactBrain brain = {};
    Mothership mothership = {};
    uint64_t executionID = 0;
    if (suite.require(setup(brain, mothership, ring, store, sockets, 60'121, executionID),
                      "task_admission_success_fixture_ready"))
    {
      brain.finishRuntimePersistence(true);
      suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.contains(executionID) &&
                       brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::accepted,
                   "task_admission_receipt_preserves_accepted_execution");
      suite.expect(brain.deployments.contains(executionID),
                   "task_admission_durable_receipt_admits_deployment");
      uint32_t acknowledgments = 0;
      forEachMessageInBuffer(mothership.wBuffer, [&](Message *message) {
        if (MothershipTopic(message->topic) == MothershipTopic::spinApplication &&
            message->args[0] == uint8_t(SpinApplicationResponseCode::okay)) ++acknowledgments;
      });
      suite.expect(acknowledgments == 1, "task_admission_durable_receipt_releases_okay_once");
    }
    if (brain.artifactIO) { (void)quiesceArtifactIOForTest(brain.artifactIO.get()); brain.artifactIO.reset(); }
    RingDispatcher::eraseMultiplexee(&mothership);
    brain.activeMotherships.erase(&mothership);
    if (mothership.fd >= 0) { ::close(mothership.fd); mothership.fd = -1; }
  }

  {
    ScopedAsyncMothershipRing ring = {};
    ScopedTempDir store = {};
    ScopedSocketPair sockets = {};
    AsyncTaskArtifactBrain brain = {};
    Mothership mothership = {};
    uint64_t executionID = 0;
    if (suite.require(setup(brain, mothership, ring, store, sockets, 60'122, executionID),
                      "task_admission_stale_fixture_ready"))
    {
      ++brain.masterAuthorityEpoch;
      brain.finishRuntimePersistence(false);
      suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.contains(executionID) &&
                       !brain.deployments.contains(executionID) && mothership.wBuffer.empty(),
                   "task_admission_stale_receipt_suppresses_provisioning_and_response");
    }
    if (brain.artifactIO) { (void)quiesceArtifactIOForTest(brain.artifactIO.get()); brain.artifactIO.reset(); }
    RingDispatcher::eraseMultiplexee(&mothership);
    brain.activeMotherships.erase(&mothership);
    if (mothership.fd >= 0) { ::close(mothership.fd); mothership.fd = -1; }
  }

  // Another change is made while the acceptance is being written.
  for (const auto& [applicationID, first, second] : std::initializer_list<std::tuple<uint16_t, bool, bool>>{
           {60'123, true, true}, {60'124, false, true}, {60'125, false, false}})
  {
    ScopedAsyncMothershipRing ring = {};
    ScopedTempDir store = {};
    ScopedSocketPair sockets = {};
    AsyncTaskArtifactBrain brain = {};
    Mothership mothership = {};
    uint64_t executionID = 0;
    if (suite.require(setup(brain, mothership, ring, store, sockets, applicationID, executionID),
                      "task_admission_superseded_fixture_ready"))
    {
      brain.commitMasterAuthorityStateChangeAsync({});
      const uint64_t laterGeneration = brain.masterAuthorityRuntimeState.generation;
      brain.finishRuntimePersistence(first);
      if (first == false)
      {
        suite.expect(brain.pendingMothershipSpinArtifacts.contains(executionID) && mothership.wBuffer.empty() &&
                         !brain.deployments.contains(executionID),
                     "task_admission_failed_write_waits_for_the_later_revision_that_contains_it");
        brain.finishRuntimePersistence(second);
      }
      if (first || second)
      {
        suite.expect(brain.deployments.contains(executionID) &&
                         brain.masterAuthorityRuntimeState.taskExecutions.contains(executionID),
                     "task_admission_durable_under_a_later_revision_admits_deployment");
      }
      else
      {
        suite.expect(!brain.deployments.contains(executionID) &&
                         !brain.masterAuthorityRuntimeState.taskExecutions.contains(executionID) &&
                         brain.masterAuthorityRuntimeState.generation > laterGeneration,
                     "task_admission_superseded_failure_withdraws_only_its_execution");
      }
    }
    if (brain.artifactIO) { (void)quiesceArtifactIOForTest(brain.artifactIO.get()); brain.artifactIO.reset(); }
    RingDispatcher::eraseMultiplexee(&mothership);
    brain.activeMotherships.erase(&mothership);
    if (mothership.fd >= 0) { ::close(mothership.fd); mothership.fd = -1; }
  }

  // The client leaves while its acceptance is being written.
  {
    ScopedAsyncMothershipRing ring = {};
    ScopedTempDir store = {};
    ScopedSocketPair sockets = {};
    ScopedSocketPair retrySockets = {};
    AsyncTaskArtifactBrain brain = {};
    Mothership mothership = {};
    Mothership retry = {};
    uint64_t executionID = 0;
    if (suite.require(setup(brain, mothership, ring, store, sockets, 60'126, executionID),
                      "task_admission_abandoned_fixture_ready"))
    {
      brain.activeMotherships.erase(&mothership);
      brain.finishRuntimePersistence(true);
      const int64_t acceptedAtMs = brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).acceptedAtMs;
      suite.expect(brain.deployments.contains(executionID) == false &&
                       brain.pendingMothershipSpinArtifacts.contains(executionID) == false,
                   "task_admission_abandoned_by_its_client_starts_nothing");
      retry.isFixedFile = false;
      if (suite.require(retrySockets.create(suite, "task_admission_retry_socket_pair"),
                        "task_admission_retry_socket_ready"))
      {
        retry.fd = retrySockets.takeLeft();
        (void)brain.activateMothershipConnection(&retry);
        RingDispatcher::installMultiplexee(&retry, &brain);
        suite.expect(submitAsyncTask(suite, brain, retry, ring, 60'126, executionID),
                     "task_admission_retry_never_attaches_to_a_task_nobody_runs");
        if (brain.pendingRuntimePersistence.size()) brain.finishRuntimePersistence(true);
        suite.expect(brain.deployments.contains(executionID) &&
                         brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).acceptedAtMs == acceptedAtMs,
                     "task_admission_retry_starts_the_abandoned_task");
      }
    }
    if (brain.artifactIO) { (void)quiesceArtifactIOForTest(brain.artifactIO.get()); brain.artifactIO.reset(); }
    for (Mothership *stream : {&mothership, &retry})
    {
      RingDispatcher::eraseMultiplexee(stream);
      brain.activeMotherships.erase(stream);
      if (stream->fd >= 0) { ::close(stream->fd); stream->fd = -1; }
    }
  }
}

static void testAsyncTaskTerminalDurability(TestSuite& suite)
{
  auto startTerminal = [](TestBrain& brain, uint16_t applicationID, uint32_t versionID) {
    ApplicationDeployment deployment = {};
    deployment.plan.config.applicationID = applicationID;
    deployment.plan.config.versionID = versionID;
    deployment.plan.config.type = ApplicationType::task;
    const uint64_t executionID = deployment.plan.config.deploymentID();
    TaskExecutionRecord record = {};
    record.executionID = executionID;
    record.applicationID = applicationID;
    record.versionID = versionID;
    record.policy = TaskExecutionPolicy::runOnce;
    record.state = TaskExecutionState::running;
    record.currentAttemptNumber = 1;
    brain.masterAuthorityRuntimeState.taskExecutions.insert_or_assign(executionID, record);
    ContainerView container = {};
    container.uuid = uint128_t(executionID) + 1;
    container.taskAttemptNumber = 1;
    TaskTermination termination = {};
    termination.kind = TaskTerminationKind::exited;
    termination.exitCode = 0;
    brain.noteTaskAttemptTerminal(&deployment, &container, termination);
    return executionID;
  };

  {
    TestBrain brain;
    brain.weAreMaster = true;
    brain.holdRuntimePersistence = true;
    const uint64_t executionID = startTerminal(brain, 60'101, 1);
    suite.expect(brain.pendingRuntimePersistence.size() == 1 &&
                     brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::succeeded,
                 "task_terminal_holds_ack_and_follow_up_until_durable_receipt");
    brain.finishRuntimePersistence(false);
    suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::running &&
                     !brain.masterAuthorityRuntimeStateDurable,
                 "task_terminal_write_failure_restores_running_attempt_without_ack");
  }

  {
    TestBrain brain;
    brain.weAreMaster = true;
    brain.holdRuntimePersistence = true;
    const uint64_t executionID = startTerminal(brain, 60'102, 1);
    brain.finishRuntimePersistence(true);
    suite.expect(brain.masterAuthorityRuntimeStateDurable &&
                     brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::succeeded,
                 "task_terminal_durable_receipt_commits_terminal_attempt_before_follow_up");
  }

  {
    TestBrain brain;
    brain.weAreMaster = true;
    brain.holdRuntimePersistence = true;
    const uint64_t executionID = startTerminal(brain, 60'103, 1);
    ++brain.masterAuthorityEpoch;
    brain.finishRuntimePersistence(false);
    suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::succeeded &&
                     brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).currentAttemptNumber == 1,
                 "task_terminal_stale_epoch_failure_does_not_rollback_newer_authority_state");
  }

  {
    TestBrain brain;
    brain.weAreMaster = true;
    brain.holdRuntimePersistence = true;
    ApplicationDeployment deployment = {};
    deployment.plan.config.applicationID = 60'104;
    deployment.plan.config.versionID = 1;
    deployment.plan.config.type = ApplicationType::task;
    const uint64_t executionID = deployment.plan.config.deploymentID();
    TaskExecutionRecord record = {};
    record.executionID = executionID;
    record.applicationID = deployment.plan.config.applicationID;
    record.versionID = deployment.plan.config.versionID;
    record.policy = TaskExecutionPolicy::runOnce;
    record.state = TaskExecutionState::running;
    record.currentAttemptNumber = 1;
    brain.masterAuthorityRuntimeState.taskExecutions.insert_or_assign(executionID, record);
    Machine machine = {};
    machine.uuid = 0x60104;
    machine.neuron.ioGeneration = 41;
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    ContainerView container = {};
    container.uuid = 0x60105;
    container.machine = &machine;
    container.taskAttemptNumber = 1;
    brain.deployments.insert_or_assign(executionID, &deployment);
    brain.containers.insert_or_assign(container.uuid, &container);
    TaskTermination termination = {};
    termination.kind = TaskTerminationKind::exited;
    brain.noteTaskAttemptTerminal(&deployment, &container, termination);
    machine.neuron.ioGeneration += 1;
    brain.finishRuntimePersistence(true);
    suite.expect(machine.neuron.wBuffer.empty() && brain.deployments.contains(executionID),
                 "task_terminal_reused_neuron_stream_suppresses_stale_ack_and_follow_up");
    brain.containers.erase(container.uuid);
    brain.deployments.erase(executionID);
    brain.machinesByUUID.erase(machine.uuid);
  }
}

// A master with one task whose first attempt runs on one machine. The end of
// an attempt deletes the container and, for a finished task, the deployment.
class TaskAttemptFixture final {
public:
  ScopedRing ring = {};
  ScopedTempDir store = {};
  std::optional<ScopedContainerStoreRoot> artifactRoot;
  NoopBrainIaaS iaas = {};
  Rack rack = {};
  Machine machine = {};
  TestBrain brain;
  BrainBase *previousBrain = thisBrain;
  uint64_t executionID = 0;
  uint128_t containerUUID = 0;

  TaskAttemptFixture(uint16_t applicationID, TaskExecutionPolicy policy)
  {
    if (store.valid()) artifactRoot.emplace(String(store.path.c_str()));
    thisBrain = &brain;
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.ignited = true;
    brain.nBrains = 1;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;

    rack.uuid = applicationID;
    machine.uuid = uint128_t(applicationID) << 32;
    machine.state = MachineState::healthy;
    machine.rack = &rack;
    machine.neuron.machine = &machine;
    machine.neuron.connected = true;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 23;
    machine.neuron.ioGeneration = 9;
    machine.fragment = 0x1235;
    brain.brainConfig.datacenterFragment = 1;
    brain.neurons.insert(&machine.neuron);
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

    // It places no instance, so a start is only counted.
    ApplicationDeployment *deployment = new ApplicationDeployment();
    seedDeployRequestPlan(deployment->plan, applicationID);
    deployment->plan.config.type = ApplicationType::task;
    deployment->plan.config.taskExecutionPolicy = policy;
    deployment->plan.canaryCount = 0;
    deployment->plan.stateless.nBase = 0;
    executionID = deployment->plan.config.deploymentID();
    brain.deployments.insert_or_assign(executionID, deployment);

    TaskExecutionRecord record = {};
    record.executionID = executionID;
    record.applicationID = applicationID;
    record.versionID = 1;
    record.policy = policy;
    record.state = TaskExecutionState::running;
    record.currentAttemptNumber = 1;
    record.attemptsStarted = 1;
    brain.masterAuthorityRuntimeState.taskExecutions.insert_or_assign(executionID, record);

    ContainerView *container = new ContainerView();
    containerUUID = machine.uuid + 1;
    container->uuid = containerUUID;
    container->deploymentID = executionID;
    container->applicationID = applicationID;
    container->machine = &machine;
    container->taskAttemptNumber = 1;
    container->state = ContainerState::scheduled;
    deployment->containers.insert(container);
    brain.containers.insert_or_assign(container->uuid, container);
    machine.upsertContainerIndexEntry(executionID, container);
  }

  ~TaskAttemptFixture()
  {
    dropContainer();
    if (auto found = brain.deployments.find(executionID); found != brain.deployments.end())
    {
      ApplicationDeployment *deployment = found->second;
      brain.deployments.erase(executionID);
      delete deployment;
    }
    brain.neurons.erase(&machine.neuron);
    brain.machines.erase(&machine);
    brain.machinesByUUID.erase(machine.uuid);
    thisBrain = previousBrain;
  }

  void dropContainer(void)
  {
    auto found = brain.containers.find(containerUUID);
    if (found == brain.containers.end()) return;
    ContainerView *container = found->second;
    machine.removeContainerIndexEntry(executionID, container);
    brain.deployments.at(executionID)->containers.erase(container);
    brain.containers.erase(containerUUID);
    delete container;
  }

  TaskExecutionRecord& record(void)
  {
    return brain.masterAuthorityRuntimeState.taskExecutions.at(executionID);
  }

  void reportExit(int exitCode)
  {
    reportExit(exitCode, containerUUID);
  }

  void reportExit(int exitCode, uint128_t reportedUUID)
  {
    TaskTermination termination = {};
    termination.kind = TaskTerminationKind::exited;
    termination.exitCode = exitCode;
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, termination);
    brain.neuronHandler(&machine.neuron,
        buildNeuronMessage(frame, NeuronTopic::taskAttemptTerminal, executionID, uint32_t(1), reportedUUID, serialized));
  }

  // The machine reports that it runs nothing.
  void uploadEmptyInventory(void)
  {
    String upload = {};
    const uint32_t headerOffset = Message::appendHeader(upload, NeuronTopic::stateUpload);
    local_container_subnet6 fragment = {};
    fragment.dpfx = 1;
    fragment.mpfx[0] = 0x00;
    fragment.mpfx[1] = 0x12;
    fragment.mpfx[2] = 0x35;
    Message::appendAlignedBuffer<Alignment::one>(upload, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
    Message::finish(upload, headerOffset);
    brain.neuronHandler(&machine.neuron, reinterpret_cast<Message *>(upload.data()));
  }

  uint32_t acknowledgements(void)
  {
    uint32_t count = 0;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) == NeuronTopic::taskAttemptTerminalAck) count += 1;
    });
    return count;
  }

  uint32_t starts(void)
  {
    uint32_t count = 0;
    for (const String& message : brain.spinApplicationProgressMessages)
    {
      if (message.equal("task attempt dispatched"_ctv)) count += 1;
    }
    return count;
  }

  bool retired(void)
  {
    return brain.deployments.contains(executionID) == false && brain.containers.contains(containerUUID) == false;
  }
};

// The end of an attempt is finished exactly once, whatever else happened
// while its outcome was being written.
static void testAsyncTaskAttemptCompletion(TestSuite& suite)
{
  {
    TaskAttemptFixture f(60'131, TaskExecutionPolicy::runOnce);
    BrainView follower = {};
    follower.connected = true;
    follower.isFixedFile = true;
    follower.fslot = 24;
    f.brain.brains.insert(&follower);
    f.brain.holdRuntimePersistence = true;
    f.reportExit(0);
    f.brain.commitMasterAuthorityStateChangeAsync({});
    suite.expect(f.retired() == false && f.acknowledgements() == 0, "task_terminal_waits_for_its_durable_receipt");
    f.brain.finishRuntimePersistence(true);
    suite.expect(f.retired() && f.acknowledgements() == 1 && f.record().state == TaskExecutionState::succeeded,
                 "task_terminal_durable_receipt_finishes_the_attempt_after_a_later_change");
    suite.expect(countTopicFrames(follower.wBuffer, BrainTopic::cullDeployment) == 1,
                 "finished_task_plan_is_culled_from_the_other_brains");
    f.brain.brains.erase(&follower);
  }

  {
    TaskAttemptFixture f(60'132, TaskExecutionPolicy::runOnce);
    f.brain.holdRuntimePersistence = true;
    f.reportExit(0);
    f.machine.neuron.ioGeneration += 1;
    f.brain.finishRuntimePersistence(true);
    suite.expect(f.retired() == false && f.acknowledgements() == 0, "task_terminal_never_acks_a_replaced_stream");
    f.reportExit(0);
    suite.expect(f.retired() && f.acknowledgements() == 1 && f.record().attemptsSucceeded == 1,
                 "task_terminal_repeated_on_a_new_stream_finishes_the_recorded_attempt_once");
    f.reportExit(0);
    suite.expect(f.acknowledgements() == 2 && f.record().attemptsSucceeded == 1,
                 "task_terminal_repeated_after_the_finish_is_only_acknowledged");
  }

  {
    TaskAttemptFixture f(60'133, TaskExecutionPolicy::runOnce);
    f.brain.holdRuntimePersistence = true;
    f.reportExit(0);
    f.brain.commitMasterAuthorityStateChangeAsync({});
    const uint64_t laterGeneration = f.brain.masterAuthorityRuntimeState.generation;
    f.brain.finishRuntimePersistence(false);
    suite.expect(f.record().state == TaskExecutionState::succeeded && f.retired() == false &&
                     f.brain.masterAuthorityRuntimeState.generation == laterGeneration,
                 "task_terminal_failed_write_does_not_undo_a_later_change");
    f.brain.reconcileTaskExecutions();
    suite.expect(f.retired() == false, "task_terminal_outcome_is_not_finished_before_it_is_durable");
    f.brain.finishRuntimePersistence(true);
    f.brain.reconcileTaskExecutions();
    suite.expect(f.retired() && f.acknowledgements() == 1 && f.record().attemptsSucceeded == 1,
                 "task_terminal_durable_under_a_later_revision_is_finished_by_the_reconciler");
  }

  {
    TaskAttemptFixture f(60'134, TaskExecutionPolicy::untilSucceeded);
    f.reportExit(1);
    suite.expect(f.brain.deployments.contains(f.executionID) && f.brain.containers.contains(f.containerUUID) == false &&
                     f.acknowledgements() == 1 && f.starts() == 1 && f.record().state == TaskExecutionState::retrying,
                 "task_terminal_failure_starts_the_next_attempt_once");
  }

  for (const auto& [applicationID, state, healthyAfter] :
       std::initializer_list<std::tuple<uint16_t, ContainerState, uint32_t>>{
           {60'135, ContainerState::healthy, 0}, {60'136, ContainerState::crashedRestarting, 1}})
  {
    // Only a healthy container holds a healthy slot.
    TaskAttemptFixture f(applicationID, TaskExecutionPolicy::untilSucceeded);
    ApplicationDeployment *deployment = f.brain.deployments.at(f.executionID);
    ContainerView *container = f.brain.containers.at(f.containerUUID);
    container->lifetime = ApplicationLifetime::base;
    container->state = state;
    deployment->nDeployedBase = 1;
    deployment->nHealthyBase = 1;
    f.reportExit(1);
    suite.expect(f.brain.containers.contains(f.containerUUID) == false && deployment->nDeployedBase == 0 &&
                     deployment->nHealthyBase == healthyAfter,
                 "ended_task_attempt_releases_its_healthy_slot");
  }
}

// The Brain that launched an attempt can stop before its view reached the
// others. The Neuron's report still says how the attempt ended.
static void testTaskAttemptWithoutAViewEndsByItsReport(TestSuite& suite)
{
  {
    TaskAttemptFixture f(60'171, TaskExecutionPolicy::runOnce);
    f.dropContainer();
    f.brain.reconcileTaskExecutions();
    suite.expect(f.record().state == TaskExecutionState::running && f.starts() == 0 &&
                     f.brain.deployments.contains(f.executionID),
                 "task_attempt_without_a_view_or_a_report_is_neither_lost_nor_restarted");
    f.brain.holdRuntimePersistence = true;
    f.reportExit(0);
    f.reportExit(0);
    suite.expect(f.record().state == TaskExecutionState::succeeded && f.acknowledgements() == 0,
                 "task_report_without_a_view_is_not_acknowledged_before_it_is_durable");
    f.brain.finishRuntimePersistence(true);
    f.brain.reconcileTaskExecutions();
    suite.expect(f.retired() && f.acknowledgements() == 1 && f.starts() == 0 && f.record().attemptsSucceeded == 1,
                 "task_report_without_a_view_finishes_the_execution");
  }

  {
    // The assignment was lost with the view: the task must not run again.
    TaskAttemptFixture f(60'172, TaskExecutionPolicy::runOnce);
    f.dropContainer();
    f.record().state = TaskExecutionState::accepted;
    f.record().currentAttemptNumber = 0;
    f.record().attemptsStarted = 0;
    f.reportExit(0);
    f.brain.reconcileTaskExecutions();
    suite.expect(f.retired() && f.acknowledgements() == 1 && f.starts() == 0 &&
                     f.record().state == TaskExecutionState::succeeded && f.record().attemptsStarted == 1,
                 "task_report_of_an_unrecorded_assignment_finishes_the_execution");
  }

  {
    TaskAttemptFixture f(60'173, TaskExecutionPolicy::untilSucceeded);
    f.dropContainer();
    f.reportExit(1);
    f.brain.reconcileTaskExecutions();
    suite.expect(f.record().attemptsFailed == 1 && f.acknowledgements() == 1 && f.starts() == 1,
                 "failed_task_report_without_a_view_starts_the_next_attempt_once");
  }

  {
    TaskAttemptFixture f(60'174, TaskExecutionPolicy::runOnce);
    f.reportExit(0, f.containerUUID + 1);
    suite.expect(f.record().state == TaskExecutionState::running && f.acknowledgements() == 0 &&
                     f.brain.containers.contains(f.containerUUID),
                 "task_report_of_another_container_does_not_end_the_live_attempt");
  }
}

// Only a master that knows every machine's containers may start a task it
// took over, and only one whose attempt is neither live nor over.
static void testTaskExecutionStartsOnceAfterRecovery(TestSuite& suite)
{
  for (TaskExecutionState state : {TaskExecutionState::accepted, TaskExecutionState::retrying})
  {
    const uint16_t applicationID = state == TaskExecutionState::accepted ? 60'141 : 60'142;
    TaskAttemptFixture f(applicationID, TaskExecutionPolicy::untilSucceeded);
    ApplicationDeployment *deployment = f.brain.deployments.at(f.executionID);
    f.record().state = state;
    (void)f.brain.startDeploymentAfterAuthoritativeReplication(deployment);
    f.brain.reconcileTaskExecutions();
    suite.expect(f.starts() == 0 && deployment->state == DeploymentState::none,
                 "task_with_a_live_attempt_is_not_started_again");
    f.dropContainer();
    f.brain.recoveringPersistedNeuronInventory = true;
    (void)f.brain.startDeploymentAfterAuthoritativeReplication(deployment);
    f.brain.reconcileTaskExecutions();
    suite.expect(f.starts() == 0, "task_is_not_started_before_every_machine_reported");
    f.brain.recoveringPersistedNeuronInventory = false;
    f.brain.reconcileTaskExecutions();
    suite.expect(f.starts() == 1, "task_without_a_live_attempt_is_started_after_recovery");
    f.brain.reconcileTaskExecutions();
    suite.expect(f.starts() == 1, "task_started_after_recovery_is_started_once");
  }

  {
    TaskAttemptFixture f(60'143, TaskExecutionPolicy::runOnce);
    f.dropContainer();
    f.record().state = TaskExecutionState::succeeded;
    f.brain.reconcileTaskExecutions();
    suite.expect(f.retired() && f.starts() == 0, "finished_task_found_after_recovery_is_retired_not_started");
  }
}

// Neither an inventory nor an outage tells how an attempt ended. Its report
// or the declared failure of its machine does, and only that ends it.
static void testTaskAttemptOfALostMachineEndsOnce(TestSuite& suite)
{
  {
    TaskAttemptFixture f(60'161, TaskExecutionPolicy::untilSucceeded);
    const auto untouched = [&] {
      return f.brain.containers.contains(f.containerUUID) && f.record().state == TaskExecutionState::running &&
             f.starts() == 0;
    };
    f.brain.containers.at(f.containerUUID)->state = ContainerState::healthy;
    f.uploadEmptyInventory();
    suite.expect(f.brain.persistedMachineInventoryUploaded.contains(f.machine.uuid) && untouched(),
                 "task_attempt_absent_from_an_inventory_waits_for_its_report");
    f.brain.evacuateFailedMachineContainers(&f.machine, true);
    suite.expect(untouched(), "task_attempt_is_held_while_its_machine_is_only_missing");
    f.brain.evacuateFailedMachineContainers(&f.machine);
    suite.expect(f.brain.containers.contains(f.containerUUID) == false && f.starts() == 1 &&
                     f.record().state == TaskExecutionState::retrying && f.record().attemptsLost == 1,
                 "task_attempt_of_a_failed_machine_is_lost_and_retried_once");
  }

  {
    TaskAttemptFixture f(60'162, TaskExecutionPolicy::runOnce);
    f.brain.evacuateFailedMachineContainers(&f.machine);
    suite.expect(f.retired() && f.starts() == 0 && f.record().state == TaskExecutionState::lost,
                 "run_once_task_of_a_failed_machine_is_lost_and_never_run_again");
  }

  // The report follows the inventory on the same stream, so a recovering
  // master has the Neuron answer for the attempt before it may be lost.
  const auto recover = [](TaskAttemptFixture& f) {
    ContainerView *container = f.brain.containers.at(f.containerUUID);
    container->state = ContainerState::healthy;
    container->fragment = 1;
    f.brain.persistedMachineInventoryEnumerated = true;
    f.brain.recoveringPersistedNeuronInventory = true;
    f.uploadEmptyInventory();
  };
  {
    TaskAttemptFixture f(60'163, TaskExecutionPolicy::runOnce);
    recover(f);
    String blocker = {};
    suite.expect(f.brain.finalizePersistedNeuronInventoryRecovery(&blocker) == false &&
                     blocker.equals("restored container inventory replay is incomplete"_ctv) &&
                     f.brain.containers.contains(f.containerUUID) && f.record().state == TaskExecutionState::running,
                 "recovery_waits_for_the_report_of_a_task_attempt_absent_from_an_inventory");
    f.reportExit(0);
    suite.expect(f.retired() && f.record().state == TaskExecutionState::succeeded && f.record().attemptsLost == 0,
                 "task_report_behind_an_inventory_is_the_outcome_of_the_attempt");
  }

  {
    TaskAttemptFixture f(60'164, TaskExecutionPolicy::runOnce);
    recover(f);
    for (uint32_t reply = 0; reply < 2; ++reply) f.uploadEmptyInventory();
    suite.expect(f.brain.pendingRestoredContainerInventory.contains(f.containerUUID) == false &&
                     f.brain.persistedInventoryConfirmedAbsentContainers.contains(f.containerUUID),
                 "task_attempt_absent_from_every_replay_is_left_to_the_recovery_finalizer");
  }
}

// A change of the management endpoint can follow one that is being written.
static void testAsyncManagementEndpointDurability(TestSuite& suite)
{
  TestBrain brain;
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.holdRuntimePersistence = true;
  Mothership mothership = {};
  const auto configure = [&](uint16_t port) {
    MothershipManagementEndpointConfigureRequest request = {};
    request.config = managementEndpointFixture();
    request.config.port = port;
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, request);
    brain.mothershipHandler(&mothership,
        buildMothershipMessage(frame, MothershipTopic::configureManagementEndpoint, serialized));
  };
  const auto port = [&] { return brain.masterAuthorityRuntimeState.mothershipManagementEndpoint.port; };
  configure(8443);
  suite.expect(port() == 8443 && brain.pendingRuntimePersistence.size() == 1,
               "management_endpoint_waits_for_its_durable_receipt");
  brain.finishRuntimePersistence(false);
  suite.expect(port() == 0, "management_endpoint_failed_write_is_undone");
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  configure(8443);
  configure(9443);
  brain.finishRuntimePersistence(false);
  suite.expect(port() == 9443, "management_endpoint_failed_write_does_not_undo_a_later_change");
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  suite.expect(port() == 9443, "management_endpoint_later_change_becomes_durable");
}

// A plan can outlive its execution on a Brain that missed the cull.
static void testPromotionNeverRunsAnEndedTask(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  ScopedTempDir store = {};
  if (!suite.require(store.valid(), "ended_task_promotion_private_artifact_store_created")) return;
  ScopedContainerStoreRoot artifactRoot(String(store.path.c_str()));
  TestBrain brain = {};
  NoopBrainIaaS iaas = {};
  TestNeuron self = {};
  self.uuid = 0x6015000;
  NeuronBase *savedNeuron = thisNeuron;
  BrainBase *savedBrain = thisBrain;
  thisNeuron = &self;
  thisBrain = &brain;
  brain.iaas = &iaas;

  const std::string socketPath = "/tmp/prodigy-ended-task-" + std::to_string(int(getpid())) + ".sock";
  const char *oldSocketPath = std::getenv("PRODIGY_MOTHERSHIP_SOCKET");
  const bool hadSocketPath = oldSocketPath != nullptr;
  const std::string savedSocketPath = oldSocketPath ? oldSocketPath : "";
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

  auto addPlan = [&](uint16_t applicationID, std::optional<TaskExecutionState> state) {
    DeploymentPlan plan = {};
    seedDeployRequestPlan(plan, applicationID);
    plan.config.type = ApplicationType::task;
    plan.config.taskExecutionPolicy = TaskExecutionPolicy::runOnce;
    const uint64_t executionID = plan.config.deploymentID();
    brain.deploymentPlans.insert_or_assign(executionID, plan);
    BrainReplicatedContainerRuntimeState row = {};
    row.machineUUID = uint128_t(0x6015001);
    row.plan.uuid = uint128_t(executionID) + 1;
    row.plan.config = plan.config;
    row.plan.state = ContainerState::scheduled;
    brain.pendingReplicatedContainerRuntimeStates[executionID].push_back(row);
    if (state)
    {
      TaskExecutionRecord record = {};
      record.executionID = executionID;
      record.applicationID = applicationID;
      record.versionID = plan.config.versionID;
      record.state = *state;
      record.currentAttemptNumber = 1;
      brain.masterAuthorityRuntimeState.taskExecutions.insert_or_assign(executionID, record);
    }
    return executionID;
  };
  const uint64_t ended = addPlan(60'151, TaskExecutionState::succeeded);
  const uint64_t pruned = addPlan(60'152, std::nullopt);
  const uint64_t running = addPlan(60'153, TaskExecutionState::running);

  if (suite.require(brain.selfElectAsMasterForTest("ended-task"), "ended_task_promotion_elects"))
  {
    suite.expect(brain.deployments.contains(ended) == false && brain.deployments.contains(pruned) == false &&
                     brain.deploymentPlans.empty() &&
                     brain.pendingReplicatedContainerRuntimeStates.contains(ended) == false &&
                     brain.pendingReplicatedContainerRuntimeStates.contains(pruned) == false,
                 "promotion_cleans_up_an_ended_task_instead_of_running_it");
    suite.expect(brain.deployments.contains(running), "promotion_keeps_a_task_whose_execution_is_open");
    brain.forfeitMasterStatus();
  }
  for (auto& [deploymentID, deployment] : brain.deployments)
  {
    (void)deploymentID;
    delete deployment;
  }
  brain.deployments.clear();
  thisBrain = savedBrain;
  thisNeuron = savedNeuron;
  ::unlink(socketPath.c_str());
  if (hadSocketPath) ::setenv("PRODIGY_MOTHERSHIP_SOCKET", savedSocketPath.c_str(), 1);
  else ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
}

static void runAsyncTaskTests(TestSuite& suite)
{
  testAsyncTaskAdmissionDurability(suite);
  testAsyncTaskTerminalDurability(suite);
  testAsyncTaskAttemptCompletion(suite);
  testTaskExecutionStartsOnceAfterRecovery(suite);
  testTaskAttemptWithoutAViewEndsByItsReport(suite);
  testTaskAttemptOfALostMachineEndsOnce(suite);
  testPromotionNeverRunsAnEndedTask(suite);
  testAsyncManagementEndpointDurability(suite);
}
