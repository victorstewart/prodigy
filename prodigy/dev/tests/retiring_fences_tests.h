#pragma once

static void testRetiringFences(TestSuite& suite, const auto& prepareFresh, const auto& releaseFresh)
{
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

  state.machineSchemas.front().retiring = false;
  suite.expect(prodigyMachineReadyForScheduling(&machine) && fits(), "retiring_cancel_restores_placement");
  const auto unmarked = state.machineSchemas;
  ++state.machineSchemas.front().budget;
  suite.expect(brain.buildManagedMachineSchemaRequest(brain.authoritativeTopology, request, work, &failure, &unmarked),
               "retiring_cancel_restores_budget_changes");
  suite.expect(brain.applyMachineGrowth(growth, commit, failure) && commit, "retiring_cancel_restores_manual_growth");
  releaseFresh(brain);
}
