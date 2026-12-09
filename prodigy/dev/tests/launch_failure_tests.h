// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// TestBrain, TestNeuron and TestSuite fixtures.
//
// A Neuron container launch that fails must reach Brain with a named reason,
// and Brain must never keep believing a container launches or runs when its
// Neuron never confirmed the start. Every fixture stays in private temporary
// directories: nothing here touches host /var/lib/prodigy or a real cgroup.
// The test Neuron does not own the machine root cgroup, so every spin below
// stops at that refusal before any system state is changed.

class ScopedTaskAttemptJournalRoot final {
public:

  std::string saved = {};
  bool hadSaved = false;

  explicit ScopedTaskAttemptJournalRoot(const std::string& root)
  {
    if (const char *value = ::getenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT"))
    {
      saved = value;
      hadSaved = true;
    }
    ::setenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT", root.c_str(), 1);
  }

  ~ScopedTaskAttemptJournalRoot()
  {
    if (hadSaved)
    {
      ::setenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT", saved.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT");
    }
  }
};

class ScopedLaunchTestNeuron final {
public:

  NeuronBase *saved = nullptr;

  explicit ScopedLaunchTestNeuron(NeuronBase *neuron)
  {
    saved = thisNeuron;
    thisNeuron = neuron;
  }

  ~ScopedLaunchTestNeuron()
  {
    thisNeuron = saved;
  }
};

static bool launchFailureTextContains(const String& text, const char *needle)
{
  const std::string haystack(reinterpret_cast<const char *>(text.data()), text.size());
  return haystack.find(needle) != std::string::npos;
}

static ContainerPlan launchFailurePlan(ApplicationType type, uint16_t applicationID, uint128_t uuid)
{
  ContainerPlan plan = {};
  plan.uuid = uuid;
  plan.config.applicationID = applicationID;
  plan.config.versionID = 1;
  plan.config.type = type;
  plan.state = ContainerState::scheduled;
  plan.fragment = 1;
  plan.isStateful = (type == ApplicationType::stateful);
  if (type == ApplicationType::task)
  {
    plan.taskAttemptNumber = 1;
  }
  return plan;
}

struct ObservedLaunchFrames {
  uint32_t containerFailed = 0;
  uint32_t taskTerminal = 0;
  uint32_t launched = 0;
  uint128_t failedUUID = 0;
  bool failedRestarted = true;
  String failedReport = {};
  uint64_t terminalDeploymentID = 0;
  uint32_t terminalAttempt = 0;
  uint128_t terminalUUID = 0;
  TaskTermination termination = {};
  uint128_t launchedUUID = 0;
};

static ObservedLaunchFrames observeLaunchFrames(String& buffer)
{
  ObservedLaunchFrames observed = {};
  forEachMessageInBuffer(buffer, [&](Message *message) {
    uint8_t *args = message->args;
    switch (NeuronTopic(message->topic))
    {
      case NeuronTopic::containerFailed:
        {
          observed.containerFailed += 1;
          int64_t failureTimeMs = 0;
          int signal = 0;
          String report = {};
          bool restarted = true;
          Message::extractArg<ArgumentNature::fixed>(args, observed.failedUUID);
          Message::extractArg<ArgumentNature::fixed>(args, failureTimeMs);
          Message::extractArg<ArgumentNature::fixed>(args, signal);
          Message::extractToStringView(args, report);
          Message::extractArg<ArgumentNature::fixed>(args, restarted);
          observed.failedReport.assign(report);
          observed.failedRestarted = restarted;
          break;
        }
      case NeuronTopic::taskAttemptTerminal:
        {
          observed.taskTerminal += 1;
          Message::extractArg<ArgumentNature::fixed>(args, observed.terminalDeploymentID);
          Message::extractArg<ArgumentNature::fixed>(args, observed.terminalAttempt);
          Message::extractArg<ArgumentNature::fixed>(args, observed.terminalUUID);
          String serialized = {};
          Message::extractToStringView(args, serialized);
          String owned = {};
          owned.assign(serialized);
          (void)BitseryEngine::deserializeSafe(owned, observed.termination);
          break;
        }
      case NeuronTopic::containerLaunched:
        {
          observed.launched += 1;
          Message::extractArg<ArgumentNature::fixed>(args, observed.launchedUUID);
          break;
        }
      default:
        break;
    }
  });
  return observed;
}

static void testTaskAttemptJournalCreatesMissingDirectoryTree(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "task_journal_missing_dir_temp_root_created")) return;
  // A fresh machine: not even the /var/lib/prodigy level exists yet.
  const std::string root = (temp.path / "fresh-machine/var/lib/prodigy/task-attempts").string();
  ScopedTaskAttemptJournalRoot scopedRoot(root);
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  ContainerPlan plan = launchFailurePlan(ApplicationType::task, 62'301, uint128_t(0x62301));
  bool skipLaunch = true;
  String failure = {};
  const bool admitted = static_cast<NeuronBase&>(neuron).prepareTaskAttemptLaunch(plan, skipLaunch, &failure);
  suite.expect(admitted && skipLaunch == false && failure.size() == 0,
               "task_journal_missing_directory_tree_is_created_and_launch_admitted");
  const std::string journal = root + "/" + std::to_string(plan.config.deploymentID()) + "-1.bin";
  suite.expect(std::filesystem::is_directory(root) && std::filesystem::is_regular_file(journal),
               "task_journal_record_is_written_inside_the_created_directory");

  // The ordinary spin passes the journal gate on the same fresh tree: the
  // only refusal left is this fixture's root cgroup, never the journal.
  ContainerPlan next = launchFailurePlan(ApplicationType::task, 62'302, uint128_t(0x62302));
  neuron.brainOutboundForTest().clear();
  ContainerManager::spinContainer(next, 0, NeuronContainerMetricPolicy {});
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.taskTerminal == 1 &&
                   launchFailureTextContains(observed.termination.summary, "root cgroup") &&
                   launchFailureTextContains(observed.termination.summary, "journal") == false,
               "task_launch_on_fresh_machine_passes_the_journal_gate");
}

static void testTaskAttemptJournalUncreatableIsNamedLaunchFailure(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "task_journal_uncreatable_temp_root_created")) return;
  // A regular file where a parent directory must be: creation is impossible
  // even for root (permission bits alone do not stop root).
  const std::filesystem::path blocker = temp.path / "blocker";
  {
    std::ofstream file(blocker);
    file << "not a directory";
  }
  const std::string root = (blocker / "task-attempts").string();
  ScopedTaskAttemptJournalRoot scopedRoot(root);
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  ContainerPlan plan = launchFailurePlan(ApplicationType::task, 62'303, uint128_t(0x62303));
  ContainerManager::spinContainer(plan, 0, NeuronContainerMetricPolicy {});
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.taskTerminal == 1 && observed.containerFailed == 0 &&
                   observed.terminalUUID == plan.uuid && observed.terminalAttempt == 1 &&
                   observed.terminalDeploymentID == plan.config.deploymentID(),
               "task_journal_uncreatable_launch_failure_reaches_brain");
  suite.expect(observed.termination.kind == TaskTerminationKind::startupFailed &&
                   launchFailureTextContains(observed.termination.summary, "task attempt journal directory unavailable") &&
                   launchFailureTextContains(observed.termination.summary, "exists and is not a directory"),
               "task_journal_uncreatable_launch_failure_is_named");

  // Without root, a read-only parent is the same named refusal.
  if (::geteuid() != 0)
  {
    const std::filesystem::path readOnly = temp.path / "read-only";
    std::filesystem::create_directories(readOnly);
    ::chmod(readOnly.c_str(), 0555);
    ScopedTaskAttemptJournalRoot readOnlyRoot((readOnly / "var/lib/prodigy/task-attempts").string());
    neuron.brainOutboundForTest().clear();
    ContainerPlan second = launchFailurePlan(ApplicationType::task, 62'304, uint128_t(0x62304));
    ContainerManager::spinContainer(second, 0, NeuronContainerMetricPolicy {});
    ObservedLaunchFrames readOnlyObserved = observeLaunchFrames(neuron.brainOutboundForTest());
    suite.expect(readOnlyObserved.taskTerminal == 1 &&
                     launchFailureTextContains(readOnlyObserved.termination.summary, "task attempt journal directory unavailable"),
                 "task_journal_read_only_parent_is_named_launch_failure");
    ::chmod(readOnly.c_str(), 0755);
  }
}

static void testEveryContainerKindLaunchFailureReachesBrain(TestSuite& suite)
{
  ScopedTempDir temp = {};
  if (!suite.require(temp.valid(), "launch_failure_kinds_temp_root_created")) return;
  ScopedTaskAttemptJournalRoot scopedRoot((temp.path / "task-attempts").string());
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);

  struct Case {
    const char *name;
    ApplicationType type;
    uint16_t applicationID;
    uint128_t uuid;
    uint128_t replaceUUID;
  };
  const Case cases[] = {
      {"stateless", ApplicationType::stateless, 62'311, uint128_t(0x62311), 0},
      {"stateful", ApplicationType::stateful, 62'312, uint128_t(0x62312), 0},
      {"replacement", ApplicationType::stateless, 62'313, uint128_t(0x62313), uint128_t(0x62399)},
  };
  for (const Case& kind : cases)
  {
    neuron.brainOutboundForTest().clear();
    ContainerManager::spinContainer(launchFailurePlan(kind.type, kind.applicationID, kind.uuid), kind.replaceUUID,
                                    NeuronContainerMetricPolicy {});
    ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
    suite.expect(observed.containerFailed == 1 && observed.failedUUID == kind.uuid &&
                     observed.failedRestarted == false &&
                     launchFailureTextContains(observed.failedReport, "root cgroup initialization requires"),
                 testName("launch_failure_reaches_brain_named", kind.name));
    suite.expect(neuron.isPendingContainerLaunch(kind.uuid) == false,
                 testName("launch_failure_releases_pending_claim", kind.name));
  }

  neuron.brainOutboundForTest().clear();
  ContainerPlan task = launchFailurePlan(ApplicationType::task, 62'314, uint128_t(0x62314));
  ContainerManager::spinContainer(task, 0, NeuronContainerMetricPolicy {});
  ObservedLaunchFrames taskObserved = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(taskObserved.taskTerminal == 1 && taskObserved.containerFailed == 0 &&
                   taskObserved.termination.kind == TaskTerminationKind::startupFailed &&
                   launchFailureTextContains(taskObserved.termination.summary, "root cgroup initialization requires"),
               "launch_failure_reaches_brain_named_task");

  // In-place restart: Brain heard restarted=true when the process died. A
  // restart that cannot start the process again must name that failure.
  neuron.brainOutboundForTest().clear();
  neuron.failRestartProcessForTest = true;
  neuron.restartProcessFailureForTest.assign("warm restart failed: injected start refusal"_ctv);
  Container restarted = {};
  restarted.plan = launchFailurePlan(ApplicationType::stateful, 62'315, uint128_t(0x62315));
  suite.expect(neuron.restartFailedContainerOrReportForTest(&restarted) == false,
               "restart_failure_returns_not_restarted");
  ObservedLaunchFrames restartObserved = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(restartObserved.containerFailed == 1 && restartObserved.failedUUID == restarted.plan.uuid &&
                   restartObserved.failedRestarted == false &&
                   launchFailureTextContains(restartObserved.failedReport, "injected start refusal"),
               "launch_failure_reaches_brain_named_in_place_restart");

  // A fenced restart (no attempt was made) stays silent: its owner reports.
  neuron.brainOutboundForTest().clear();
  neuron.restartProcessFailureForTest.clear();
  (void)neuron.restartFailedContainerOrReportForTest(&restarted);
  suite.expect(observeLaunchFrames(neuron.brainOutboundForTest()).containerFailed == 0,
               "restart_without_attempt_does_not_report_failure");
  neuron.failRestartProcessForTest = false;
}

static void testNeuronAnswersLaunchConfirmationRequests(TestSuite& suite)
{
  TestNeuron neuron = {};
  neuron.seedBrainStreamForTest(false);
  ScopedLaunchTestNeuron scopedNeuron(&neuron);
  auto request = [&](uint128_t uuid) {
    String frame = {};
    Message::construct(frame, NeuronTopic::containerLaunched, uuid);
    neuron.dispatchBrainMessageForTest(reinterpret_cast<Message *>(frame.data()));
  };

  Container live = {};
  live.plan = launchFailurePlan(ApplicationType::stateless, 62'321, uint128_t(0x62321));
  neuron.containers.insert_or_assign(live.plan.uuid, &live);
  request(live.plan.uuid);
  ObservedLaunchFrames observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.launched == 1 && observed.launchedUUID == live.plan.uuid,
               "neuron_confirms_launch_of_running_container_immediately");
  neuron.containers.erase(live.plan.uuid);

  neuron.brainOutboundForTest().clear();
  ContainerPlan pending = launchFailurePlan(ApplicationType::stateless, 62'322, uint128_t(0x62322));
  const uint64_t admission = neuron.beginPendingContainerLaunch(pending);
  request(pending.uuid);
  suite.expect(admission != 0 && observeLaunchFrames(neuron.brainOutboundForTest()).launched == 0,
               "neuron_defers_launch_confirmation_until_pending_launch_starts");
  neuron.noteContainerLaunched(pending.uuid);
  observed = observeLaunchFrames(neuron.brainOutboundForTest());
  suite.expect(observed.launched == 1 && observed.launchedUUID == pending.uuid,
               "neuron_confirms_pending_launch_when_process_starts");
  neuron.finishPendingContainerLaunch(pending.uuid, admission);

  neuron.brainOutboundForTest().clear();
  request(uint128_t(0x62323));
  neuron.noteContainerLaunched(uint128_t(0x62323));
  suite.expect(observeLaunchFrames(neuron.brainOutboundForTest()).launched == 0,
               "neuron_never_confirms_a_launch_it_does_not_own");
}

static ApplicationDeployment *makeLaunchFailureTaskDeployment(TestBrain& brain, uint16_t applicationID)
{
  ApplicationDeployment *deployment = new ApplicationDeployment();
  deployment->plan.config.applicationID = applicationID;
  deployment->plan.config.versionID = 1;
  deployment->plan.config.type = ApplicationType::task;
  deployment->plan.config.taskExecutionPolicy = TaskExecutionPolicy::runOnce;
  const uint64_t executionID = deployment->plan.config.deploymentID();
  TaskExecutionRecord record = {};
  record.executionID = executionID;
  record.applicationID = applicationID;
  record.versionID = 1;
  record.policy = TaskExecutionPolicy::runOnce;
  record.state = TaskExecutionState::running;
  record.currentAttemptNumber = 1;
  record.attemptsStarted = 1;
  brain.masterAuthorityRuntimeState.taskExecutions.insert_or_assign(executionID, record);
  brain.deployments.insert_or_assign(executionID, deployment);
  return deployment;
}

static void testRunOnceTaskLaunchFailureReportsFailed(TestSuite& suite)
{
  TestBrain brain;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;
  Machine machine = {};
  machine.uuid = uint128_t(0x62331);
  machine.neuron.machine = &machine;
  machine.neuron.ioGeneration = 17;
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
  ApplicationDeployment *deployment = makeLaunchFailureTaskDeployment(brain, 62'331);
  const uint64_t executionID = deployment->plan.config.deploymentID();
  ContainerView *container = new ContainerView();
  container->uuid = uint128_t(0x62332);
  container->machine = &machine;
  container->deploymentID = executionID;
  container->taskAttemptNumber = 1;
  container->state = ContainerState::scheduled;
  brain.containers.insert_or_assign(container->uuid, container);

  // The generic failure path (here the exact error a fake machine produced)
  // is a failed attempt of a runOnce task, never a "running" one.
  String frame = {};
  brain.neuronHandler(&machine.neuron,
      buildNeuronMessage(frame, NeuronTopic::containerFailed, container->uuid, int64_t(1'700'000'000'000), int(0),
          "failed to create temporary blob path for /var/lib/prodigy/task-attempts/1-1.bin errno=2(No such file or directory)"_ctv,
          false));
  const TaskExecutionRecord& record = brain.masterAuthorityRuntimeState.taskExecutions.at(executionID);
  suite.expect(record.state == TaskExecutionState::failed && record.attemptsFailed == 1 &&
                   record.hasFinalAttempt && record.finalAttempt.termination.kind == TaskTerminationKind::startupFailed,
               "run_once_task_launch_failure_reports_failed");
  const String outcome = prodigyTaskExecutionReportOutcome(record);
  suite.expect(launchFailureTextContains(outcome, " termination=startupFailed reason=\"failed to create temporary blob path") &&
                   launchFailureTextContains(outcome, "errno=2(No such file or directory)"),
               "run_once_task_launch_failure_reason_is_in_task_report");

  // Keep the stack fixtures alive: a reused stream suppresses the follow-up.
  machine.neuron.ioGeneration += 1;
  brain.finishRuntimePersistence(true);
  suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::failed,
               "run_once_task_launch_failure_commits_failed");
  brain.containers.erase(container->uuid);
  brain.deployments.erase(executionID);
  brain.machinesByUUID.erase(machine.uuid);
  delete container;
  delete deployment;
  thisBrain = previousBrain;
}

static void testBrainBoundsUnconfirmedContainerLaunch(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  TestBrain brain;
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  BrainBase *previousBrain = thisBrain;
  thisBrain = &brain;

  Rack rack = {};
  rack.uuid = 62'341;
  Machine machine = {};
  machine.uuid = uint128_t(0x62341);
  machine.state = MachineState::healthy;
  machine.rack = &rack;
  machine.neuron.machine = &machine;
  machine.neuron.connected = true;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = 23;
  machine.neuron.ioGeneration = 9;
  machine.neuron.reportedBinaryVersion = ProdigyBinaryVersion;
  machine.neuron.reportedBinaryVersionIOGeneration = 9;
  brain.machines.insert(&machine);
  brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);

  auto framesOf = [&](NeuronTopic topic, uint128_t uuid) {
    uint32_t count = 0;
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != topic) return;
      uint8_t *args = message->args;
      uint128_t frameUUID = 0;
      Message::extractArg<ArgumentNature::fixed>(args, frameUUID);
      if (frameUUID == uuid) count += 1;
    });
    return count;
  };

  ApplicationDeployment *taskDeployment = makeLaunchFailureTaskDeployment(brain, 62'342);
  const uint64_t executionID = taskDeployment->plan.config.deploymentID();
  ContainerView *task = new ContainerView();
  task->uuid = uint128_t(0x62342);
  task->machine = &machine;
  task->deploymentID = executionID;
  task->taskAttemptNumber = 1;
  task->state = ContainerState::scheduled;
  brain.containers.insert_or_assign(task->uuid, task);

  // An older Neuron cannot confirm a start: it is never asked or judged.
  machine.neuron.reportedBinaryVersion = ProdigyBinaryVersion - 1;
  brain.requestContainerLaunchConfirmation(task);
  suite.expect(task->launchConfirmationDeadlineMs == 0 && framesOf(NeuronTopic::containerLaunched, task->uuid) == 0,
               "launch_deadline_skips_neuron_behind_brain_version");
  machine.neuron.reportedBinaryVersion = ProdigyBinaryVersion;

  // A same-version Neuron is asked, and its confirmation settles the bound.
  brain.requestContainerLaunchConfirmation(task);
  suite.expect(task->launchConfirmationDeadlineMs > 0 && task->launchConfirmationIOGeneration == 9 &&
                   framesOf(NeuronTopic::containerLaunched, task->uuid) == 1,
               "launch_deadline_asks_same_version_neuron_to_confirm");
  String frame = {};
  brain.neuronHandler(&machine.neuron, buildNeuronMessage(frame, NeuronTopic::containerLaunched, task->uuid));
  suite.expect(task->launchConfirmationDeadlineMs == 0, "launch_deadline_cleared_by_neuron_confirmation");
  brain.expireUnconfirmedContainerLaunches(Time::now<TimeResolution::ms>() + int64_t(prodigyBrainContainerLaunchConfirmationTimeoutMs) + 1);
  suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::running &&
                   framesOf(NeuronTopic::killContainer, task->uuid) == 0,
               "confirmed_launch_is_never_expired");

  // Unconfirmed: nothing before the deadline, a named failure at it.
  brain.requestContainerLaunchConfirmation(task);
  const int64_t deadline = task->launchConfirmationDeadlineMs;
  brain.expireUnconfirmedContainerLaunches(deadline - 1);
  suite.expect(brain.masterAuthorityRuntimeState.taskExecutions.at(executionID).state == TaskExecutionState::running,
               "unconfirmed_launch_waits_for_its_deadline");
  brain.expireUnconfirmedContainerLaunches(deadline);
  const TaskExecutionRecord& record = brain.masterAuthorityRuntimeState.taskExecutions.at(executionID);
  suite.expect(record.state == TaskExecutionState::failed && record.hasFinalAttempt &&
                   record.finalAttempt.termination.kind == TaskTerminationKind::startupFailed &&
                   launchFailureTextContains(record.finalAttempt.termination.summary, "not confirmed by its neuron"),
               "unconfirmed_task_launch_becomes_named_failed_attempt");
  suite.expect(framesOf(NeuronTopic::killContainer, task->uuid) == 1 && task->launchConfirmationExpired,
               "unconfirmed_launch_is_killed_on_its_neuron");
  // The kill echo must not tear down the view while the terminal commit runs.
  brain.neuronHandler(&machine.neuron, buildNeuronMessage(frame, NeuronTopic::killContainer, task->uuid));
  suite.expect(brain.containers.contains(task->uuid), "unconfirmed_launch_kill_echo_keeps_task_view_for_commit");

  // A request that belonged to a replaced stream is asked again, not failed.
  ContainerView *reconnected = new ContainerView();
  reconnected->uuid = uint128_t(0x62343);
  reconnected->machine = &machine;
  reconnected->deploymentID = executionID;
  brain.containers.insert_or_assign(reconnected->uuid, reconnected);
  brain.requestContainerLaunchConfirmation(reconnected);
  machine.neuron.ioGeneration = 10;
  machine.neuron.reportedBinaryVersionIOGeneration = 10;
  brain.expireUnconfirmedContainerLaunches(reconnected->launchConfirmationDeadlineMs);
  suite.expect(reconnected->launchConfirmationIOGeneration == 10 && reconnected->launchConfirmationDeadlineMs > 0 &&
                   framesOf(NeuronTopic::containerLaunched, reconnected->uuid) == 2 &&
                   framesOf(NeuronTopic::killContainer, reconnected->uuid) == 0,
               "launch_request_from_replaced_stream_is_asked_again");
  brain.containers.erase(reconnected->uuid);
  delete reconnected;

  // Any other container kind fails through the deployment's failure owner.
  ApplicationDeployment stateless = {};
  stateless.plan = makeDeploymentPlan(62'344, 1);
  stateless.plan.canaryCount = 0;
  stateless.plan.stateless.nBase = 1;
  stateless.state = DeploymentState::deploying;
  stateless.nTargetBase = 1;
  stateless.nDeployedBase = 1;
  brain.deployments.insert_or_assign(stateless.plan.config.deploymentID(), &stateless);
  brain.deploymentsByApp.insert_or_assign(stateless.plan.config.applicationID, &stateless);
  ContainerView *replica = new ContainerView();
  replica->uuid = uint128_t(0x62344);
  replica->deploymentID = stateless.plan.config.deploymentID();
  replica->applicationID = stateless.plan.config.applicationID;
  replica->machine = &machine;
  replica->lifetime = ApplicationLifetime::base;
  replica->state = ContainerState::scheduled;
  stateless.containers.insert(replica);
  stateless.countPerMachine[&machine] = 1;
  stateless.countPerRack[&rack] = 1;
  stateless.waitingOnContainers.insert_or_assign(replica, ContainerState::healthy);
  brain.containers.insert_or_assign(replica->uuid, replica);
  machine.upsertContainerIndexEntry(replica->deploymentID, replica);
  brain.requestContainerLaunchConfirmation(replica);
  brain.expireUnconfirmedContainerLaunches(replica->launchConfirmationDeadlineMs);
  suite.expect(stateless.state == DeploymentState::failed && stateless.failureReports.size() == 1 &&
                   launchFailureTextContains(stateless.failureReports[0].report, "not confirmed by its neuron") &&
                   brain.containers.contains(uint128_t(0x62344)) == false,
               "unconfirmed_stateless_launch_fails_deployment_with_named_reason");

  machine.neuron.ioGeneration += 1;
  brain.finishRuntimePersistence(true);
  brain.containers.erase(task->uuid);
  brain.deployments.erase(executionID);
  brain.deployments.erase(stateless.plan.config.deploymentID());
  brain.deploymentsByApp.erase(stateless.plan.config.applicationID);
  brain.machines.erase(&machine);
  brain.machinesByUUID.erase(machine.uuid);
  delete task;
  delete taskDeployment;
  thisBrain = previousBrain;
}

static void runLaunchFailureTests(TestSuite& suite)
{
  testTaskAttemptJournalCreatesMissingDirectoryTree(suite);
  testTaskAttemptJournalUncreatableIsNamedLaunchFailure(suite);
  testEveryContainerKindLaunchFailureReachesBrain(suite);
  testNeuronAnswersLaunchConfirmationRequests(suite);
  testRunOnceTaskLaunchFailureReportsFailed(suite);
  testBrainBoundsUnconfirmedContainerLaunch(suite);
}
