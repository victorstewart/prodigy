#pragma once

static void testRetiringWorkerResume(TestSuite& suite, const auto& prepareFresh, const auto& releaseFresh)
{
  // This selector runs without a control ring. Supply the accepted inventory
  // epoch and simulate published departures at the topology boundary.
  class RetirementBrain : public ResumableAddMachinesBrain {
  public:
    bool machineReportedItsContainers(const Machine *machine) const override
    {
      return machine && machine->runtimeReady && machine->inventoryAcceptedEpoch == masterAuthorityEpoch;
    }
  };
  using Action = RetireMachineTypeAction;
  String snapshot;
  for (bool resume : {false, true})
  {
    RetirementBrain brain;
    AutoProvisionBrainIaaS provider;
    ApplicationDeployment deployment;
    prepareFresh(brain, provider, deployment);
    auto& state = brain.masterAuthorityRuntimeState;
    if (resume)
    {
      ProdigyMasterAuthorityRuntimeState restored = {};
      const bool loaded = BitseryEngine::deserializeSafe(snapshot, restored) &&
                          restored.machineSchemas.size() == 2 && restored.machineSchemas.front().retiring;
      suite.expect(loaded, "retiring_worker_mark_restores_on_fresh_master");
      if (!loaded)
      {
        releaseFresh(brain);
        return;
      }
      state = std::move(restored);
      brain.commitMasterAuthorityStateChangeAsync({}, false);
    }
    else
    {
      auto alternative = state.machineSchemas.front();
      alternative.schema = "staying-vm"_ctv;
      state.machineSchemas.push_back(alternative);
    }
    brain.upsertManagedMachineSchemaConfig(state.machineSchemas.back());
    const String target = state.machineSchemas.front().schema;
    auto& topology = brain.authoritativeTopology;
    topology.machines.front().cloud.schema = state.machineSchemas.back().schema;
    for (uint128_t id : {0x622, 0x621})
    {
      auto& worker = topology.machines.emplace_back();
      worker.uuid = id;
      worker.source = ClusterMachineSource::adopted;
      worker.cloud.schema = target;
    }
    auto machines = std::make_unique<Machine[]>(topology.machines.size());
    for (size_t i = 0; i < topology.machines.size(); ++i)
    {
      const auto& entry = topology.machines[i];
      auto& machine = machines[i];
      machine.uuid = entry.uuid;
      machine.isBrain = entry.isBrain;
      machine.slug = entry.cloud.schema;
      machine.state = MachineState::healthy;
      machine.runtimeReady = true;
      machine.inventoryAcceptedEpoch = brain.masterAuthorityEpoch;
      brain.machines.insert(&machine);
      brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    }
    deployment.state = DeploymentState::running;
    deployment.nTargetBase = 1;
    deployment.nHealthyBase = 1;
    ContainerView member = {};
    member.uuid = 0x623;
    member.machine = &machines[0];
    member.deploymentID = deployment.plan.config.deploymentID();
    member.applicationID = deployment.plan.config.applicationID;
    member.state = ContainerState::healthy;
    member.runtimeReady = true;
    member.isStateful = true;
    brain.containers.insert_or_assign(member.uuid, &member);

    RetireMachineType reply = {};
    String failure;
    bool commit = false;
    const auto plan = [&](Action action) {
      reply = {};
      reply.action = action;
      reply.clusterUUID = brain.brainConfig.clusterUUID;
      reply.schema = target;
      failure.clear();
      return brain.planMachineTypeRetirement(reply, commit, failure);
    };
    // What the master answers to the step that removes an emptied worker.
    const auto remove = [&](uint128_t uuid) {
      Mothership stream;
      stream.fslot = 31;
      stream.isFixedFile = true;
      stream.inProcess = [](bool) {};
      brain.activeMotherships.insert(&stream);
      RetireMachineType step = {};
      step.clusterUUID = brain.brainConfig.clusterUUID;
      step.schema = target;
      step.action = Action::remove;
      step.machineUUID = uuid;
      brain.advanceRetiringWorker(&stream, step);
      AddMachines answer = {};
      forEachMessageInBuffer(stream.wBuffer, [&](Message *message) {
        String bytes = {};
        uint8_t *args = message->args;
        Message::extractToStringView(args, bytes);
        (void)BitseryEngine::deserializeSafe(bytes, answer);
      });
      brain.activeMotherships.erase(&stream);
      return answer;
    };
    const auto depart = [&](Machine& machine) {
      topology.machines.pop_back();
      ++topology.version;
      brain.machines.erase(&machine);
      brain.machinesByUUID.erase(machine.uuid);
    };
    if (!resume)
    {
      member.processLost = true;
      suite.expect(!plan(Action::begin) && !commit && !reply.waiting && textContains(failure, "a member is unhealthy"),
                   "retiring_begin_refuses_an_unhealthy_member");
      member.processLost = false;
      suite.expect(plan(Action::begin) && commit && reply.machineUUID == 0x621 &&
                       textContains(reply.plan, "Adopted machine stays at the provider"),
                   "retiring_adopted_workers_begin_in_uuid_order");
      brain.commitMasterAuthorityStateChangeAsync({});
      BitseryEngine::serialize(snapshot, state);
    }
    else
    {
      suite.expect(!prodigyMachineReadyForScheduling(&machines[2]) && plan(Action::next) &&
                       !commit && reply.machineUUID == 0x621,
                   "retiring_fresh_master_resumes_first_adopted_worker");
      // Process loss can be visible before the deployment count changes.
      member.processLost = true;
      depart(machines[2]);
      suite.expect(plan(Action::next) && !commit && reply.waiting && !reply.machineUUID && reply.growth.empty() &&
                       state.machineSchemas.front().retiring && textContains(reply.plan, "a member is unhealthy"),
                   "retiring_member_loss_holds_second_worker");
      auto answer = remove(0x622);
      suite.expect(!answer.success && answer.isProgress && textContains(answer.failure, "a member is unhealthy"),
                   "retiring_removal_says_what_it_waits_for");
      member.processLost = false;
      brain.masterAuthorityRuntimeStateDurable = false;
      suite.expect(plan(Action::next) && !commit && reply.waiting && !reply.machineUUID, "retiring_waits_for_a_state_write");
      answer = remove(0x622);
      suite.expect(!answer.success && answer.isProgress, "retiring_removal_waits_for_a_state_write");
      brain.masterAuthorityRuntimeStateDurable = true;
      suite.expect(plan(Action::next) && !commit && !reply.waiting && reply.machineUUID == 0x622,
                   "retiring_recovered_member_releases_second_worker");
      answer = remove(0x622);
      suite.expect(!answer.success && !answer.isProgress && textContains(answer.failure, "no longer confirmed empty"),
                   "retiring_removal_refuses_a_worker_that_is_not_leaving");
      depart(machines[1]);
      const uint32_t needed = brain.requiredMasterAuthorityStateReaderVersion();
      suite.expect(plan(Action::next) && commit && reply.done && !state.machineSchemas.front().retiring &&
                       !state.machineSchemas.front().budget && !provider.spinCalls && !provider.destroyCalls,
                   "retiring_adopted_workers_finish_at_zero_budget_without_provider_calls");
      suite.expect(needed == 55 && brain.requiredMasterAuthorityStateReaderVersion() == 0, "retiring_finish_accepts_an_older_release");
      suite.expect(plan(Action::next) && !commit && reply.done, "retiring_finished_worker_retry_is_idempotent");
    }
    brain.containers.clear();
    brain.machinesByUUID.clear();
    brain.machines.clear();
    releaseFresh(brain);
  }
}

static void testRetiringFences(TestSuite& suite, const auto& prepareFresh, const auto& releaseFresh)
{
  testRetiringWorkerResume(suite, prepareFresh, releaseFresh);
  ResumableAddMachinesBrain brain;
  AutoProvisionBrainIaaS provider;
  ApplicationDeployment deployment;
  prepareFresh(brain, provider, deployment);
  auto& state = brain.masterAuthorityRuntimeState;
  auto& schema = state.machineSchemas.front();
  Machine machine = {};
  machine.uuid = 0x612;
  machine.slug = schema.schema;
  machine.state = MachineState::healthy;
  machine.lifetime = schema.lifetime;
  machine.hardware.cpu.architecture = schema.cpu.architecture;
  machine.totalLogicalCores = machine.ownedLogicalCores = machine.nLogicalCores_available = 8;
  machine.totalMemoryMB = machine.ownedMemoryMB = machine.memoryMB_available = 16384;
  machine.totalStorageMB = machine.ownedStorageMB = machine.storageMB_available = 65536;
  seedPlacementInventory(machine, 8192, 57344);
  const auto fits = [&] { return ApplicationDeployment::nFitOnMachine(&deployment, &machine, 1) == 1; };
  suite.expect(prodigyMachineReadyForScheduling(&machine) && fits(), "retiring_fixture_has_capacity");

  // A healthy member still serves. Even a caller that bypasses the normal
  // machine scan (such as a compaction) cannot use the space it frees.
  schema.retiring = true;
  suite.expect(prodigyMachineServes(&machine) && !prodigyMachineReadyForScheduling(&machine) && !fits(),
               "retiring_machine_serves_without_taking_placements");
  brain.machines.insert(&machine);
  suite.expect(deployment.completePlacementInventory(), "retiring_machine_needs_no_placement_inventory");
  brain.machines.erase(&machine);
  bool offered = false;
  suite.expect(deployment.visitApprovedMachineShapes(deployment.plan.config, false, [&](const auto&) { offered = true; }) &&
                   !offered, "retiring_machine_not_offered_for_supply");

  GrowMachines growth = {};
  growth.clusterUUID = brain.brainConfig.clusterUUID;
  growth.count = 1;
  growth.schema = schema.schema;
  String failure;
  bool commit = false;
  suite.expect(!brain.applyMachineGrowth(growth, commit, failure) && !commit &&
                   failure == "cannot grow a retiring machine type"_ctv, "retiring_machine_refuses_manual_growth");

  AddMachines request = {};
  Brain::ManagedAddMachinesWork work;
  const auto marked = state.machineSchemas;
  ++schema.budget;
  suite.expect(!brain.buildManagedMachineSchemaRequest(brain.authoritativeTopology, request, work, &failure, &marked),
               "retiring_machine_rejects_budget_change");
  --schema.budget;
  Vector<ClusterMachine> bootstrap;
  Vector<CreateMachinesInstruction> stale;
  stale.push_back(brain.managedMachineInstruction(schema, 1, false));
  request.clusterUUID = brain.brainConfig.clusterUUID;
  suite.expect(!brain.journalAddMachinesOperation(request, brain.authoritativeTopology, bootstrap, &stale, false) &&
                   state.pendingAddMachinesOperations.empty() && !provider.spinCalls,
               "retiring_machine_rejects_stale_order_before_reservation");

  TestNeuron local = {};
  local.uuid = brain.authoritativeTopology.machines.front().uuid;
  auto *savedNeuron = thisNeuron;
  thisNeuron = &local;
  BrainView old = {};
  old.connected = true;
  old.version = ProdigyRetireMachineTypeMinimumVersion - 1;
  brain.brains.insert(&old);
  RetireMachineType requestMark = {};
  requestMark.clusterUUID = brain.brainConfig.clusterUUID;
  requestMark.schema = schema.schema;
  requestMark.action = RetireMachineTypeAction::begin;
  failure.clear();
  suite.expect(!brain.planMachineTypeRetirement(requestMark, commit, failure) && !commit &&
                   textContains(failure, "cannot read a retirement mark"),
               "retiring_command_refuses_an_older_connected_brain");
  brain.brains.erase(&old);

  // A Brain that is away may return, so the command waits. It cannot confirm a
  // cancellation, and the answer that says so needs no receipt of that Brain.
  auto& away = brain.authoritativeTopology.machines.emplace_back();
  away.uuid = 0x613;
  away.isBrain = true;
  ++brain.nBrains;
  requestMark.action = RetireMachineTypeAction::cancel;
  failure.clear();
  suite.expect(!brain.planMachineTypeRetirement(requestMark, commit, failure) && !commit && !requestMark.waiting &&
                   textContains(failure, "a Brain is away") && state.machineSchemas.front().retiring,
               "retiring_cancel_refuses_while_a_brain_is_away");
  {
    Mothership stream;
    stream.fslot = 31;
    stream.isFixedFile = true;
    stream.inProcess = [](bool) {};
    brain.activeMotherships.insert(&stream);
    RetireMachineType next = {}, answer = {};
    next.clusterUUID = requestMark.clusterUUID;
    next.schema = requestMark.schema;
    next.action = RetireMachineTypeAction::next;
    String body = {}, frame = {};
    BitseryEngine::serialize(body, next);
    brain.mothershipHandler(&stream, buildMothershipMessage(frame, MothershipTopic::retireMachineType, body));
    forEachMessageInBuffer(stream.wBuffer, [&](Message *message) {
      String bytes = {};
      uint8_t *args = message->args;
      Message::extractToStringView(args, bytes);
      (void)BitseryEngine::deserializeSafe(bytes, answer);
    });
    suite.expect(answer.success && answer.waiting && textContains(answer.plan, "a Brain is away") && brain.pendingMachineTypeReplies.empty(),
                 "retiring_command_waits_for_a_brain_that_is_away");
    brain.pendingMachineTypeReplies.clear();
    brain.activeMotherships.erase(&stream);
  }
  brain.authoritativeTopology.machines.pop_back();
  --brain.nBrains;
  requestMark.action = RetireMachineTypeAction::cancel;
  failure.clear();
  const uint32_t needed = brain.requiredMasterAuthorityStateReaderVersion();
  suite.expect(brain.planMachineTypeRetirement(requestMark, commit, failure) && commit &&
                   requestMark.done && !state.machineSchemas.front().retiring,
               "retiring_command_clears_the_mark_on_cancel");
  suite.expect(needed == 55 && brain.requiredMasterAuthorityStateReaderVersion() == 0, "retiring_cancel_accepts_an_older_release");
  thisNeuron = savedNeuron;
  suite.expect(prodigyMachineReadyForScheduling(&machine) && fits(), "retiring_cancel_restores_placement");
  const auto unmarked = state.machineSchemas;
  ++state.machineSchemas.front().budget;
  suite.expect(brain.buildManagedMachineSchemaRequest(brain.authoritativeTopology, request, work, &failure, &unmarked),
               "retiring_cancel_restores_budget_changes");
  suite.expect(brain.applyMachineGrowth(growth, commit, failure) && commit, "retiring_cancel_restores_manual_growth");
  releaseFresh(brain);
}
