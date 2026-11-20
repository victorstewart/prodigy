#include <cassert>
#include <cstdio>
#include <cstring>

#include <prodigy/persistent.state.h>
#include <prodigy/container.contract.h>
#include <prodigy/retained.container.recovery.h>

static DeploymentPlan deployment(bool stateful)
{
  DeploymentPlan plan = {};
  plan.config.type = stateful ? ApplicationType::stateful : ApplicationType::stateless;
  plan.config.applicationID = 77;
  plan.config.versionID = 9;
  plan.config.memoryMB = 256;
  plan.config.storageMB = 128;
  plan.config.nLogicalCores = 1;
  plan.isStateful = stateful;
  if (stateful)
  {
    plan.stateful.clientPrefix = 0x1100000000000000ULL;
    plan.stateful.siblingPrefix = 0x1200000000000000ULL;
    plan.stateful.cousinPrefix = 0x1300000000000000ULL;
    plan.stateful.seedingPrefix = 0x1400000000000000ULL;
    plan.stateful.shardingPrefix = 0x1500000000000000ULL;
    plan.stateful.neverShard = true;
    plan.stateful.writerMode = StatefulWriterMode::allMasters;
  }
  return plan;
}

static ContainerParameters parametersFor(const DeploymentPlan& deployment)
{
  ContainerParameters parameters = {};
  parameters.uuid = 0x7711;
  parameters.deploymentID = deployment.config.deploymentID();
  parameters.memoryMB = deployment.config.memoryMB;
  parameters.storageMB = deployment.config.storageMB;
  parameters.nLogicalCores = uint16_t(applicationSharedCPUCoreHint(deployment.config));
  parameters.cpuMode = deployment.config.cpuMode;
  parameters.requestedCPUMillis = applicationRequestedCPUMillis(deployment.config);
  parameters.private6.network.is6 = true;
  parameters.private6.cidr = 128;
  std::memcpy(parameters.private6.network.v6, container_network_subnet6.value, 11);
  parameters.private6.network.v6[11] = 7;
  parameters.private6.network.v6[12] = 0x01;
  parameters.private6.network.v6[13] = 0x02;
  parameters.private6.network.v6[14] = 0x03;
  parameters.private6.network.v6[15] = 4;
  if (deployment.isStateful)
  {
    parameters.statefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment.stateful, deployment.config.applicationID, 0);
    parameters.statefulMeshRoles.cousin = 0;
    parameters.statefulMeshRoles.sharding = 0;
    parameters.statefulMeshRoles.topologyBridge = 0;
    parameters.statefulTopology.shardGroup = 0;
    parameters.statefulTopology.workerCount = prodigyStatefulWorkerCountForLogicalCores(deployment.config.nLogicalCores);
    parameters.statefulTopology.topologyEpoch = parameters.statefulTopology.workerCount;
    parameters.statefulTopology.sourceEpoch = parameters.statefulTopology.workerCount;
    parameters.statefulTopology.targetEpoch = parameters.statefulTopology.workerCount;
    parameters.statefulTopology.servingMode = StatefulTopologyServingMode::serve;
    parameters.advertisesOnPorts[parameters.statefulMeshRoles.sibling] = 12001;
    parameters.advertisesOnPorts[parameters.statefulMeshRoles.seeding] = 12002;
    parameters.advertisesOnPorts[parameters.statefulMeshRoles.client] = 12003;
  }
  return parameters;
}

static constexpr uint8_t datacenterFragment = 7;
static constexpr uint32_t machineFragment = 0x010203;
static constexpr int64_t observedCreatedAtMs = 1790039900000LL;

static void expectValidStateless(void)
{
  DeploymentPlan plan = deployment(false);
  ContainerParameters parameters = parametersFor(plan);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure));
  assert(bootstrap.plan.uuid == parameters.uuid);
  assert(bootstrap.plan.config.deploymentID() == parameters.deploymentID);
  assert(bootstrap.plan.lifetime == ApplicationLifetime::base);
  assert(bootstrap.plan.state == ContainerState::scheduled && bootstrap.plan.runtimeReady == false);
  assert(bootstrap.plan.createdAtMs == observedCreatedAtMs);
  assert(bootstrap.plan.addresses.size() == 1 && bootstrap.plan.fragment == 4);
}

static void expectValidStateful(void)
{
  DeploymentPlan plan = deployment(true);
  ContainerParameters parameters = parametersFor(plan);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure));
  assert(bootstrap.plan.isStateful && bootstrap.plan.nShardGroups == 1 && bootstrap.plan.shardGroup == 0);
  assert(bootstrap.plan.advertisements.size() == 3);
  assert(bootstrap.plan.statefulMeshRoles.cousin == 0 && bootstrap.plan.statefulMeshRoles.sharding == 0);
}

static void expectLiveStatefulTopologyPreflight(void)
{
  DeploymentIdentityReport identity = {};
  identity.version = 6;
  identity.found = true;
  identity.live = true;
  identity.clusterUUID = 0x101;
  identity.applicationID = 3;
  identity.versionID = 9;
  identity.deploymentID = (uint64_t(identity.applicationID) << 48) | identity.versionID;
  identity.isStateful = true;
  identity.nShardGroups = 1;
  String failure = {};
  assert(prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));

  identity.nShardGroups = 3;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));
  assert(failure == "retained recovery multi-shard runtime topology is unproven"_ctv);

  identity.version = 7;
  identity.nDeployed = 3;
  identity.statefulRuntimeCohortConverged = true;
  for (uint32_t index = 0; index < identity.nDeployed; ++index)
  {
    DeploymentIdentityStatefulMember member = {};
    member.containerUUID = 0x201 + index;
    member.clusterUUID = identity.clusterUUID;
    member.servingMode = StatefulTopologyServingMode::applicationDataAuthority;
    identity.statefulRuntimeCohort.push_back(member);
  }
  assert(prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));

  identity.statefulRuntimeCohort[1].servingMode = StatefulTopologyServingMode::serve;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));
  assert(failure == "retained recovery does not support an active non-application multi-shard stateful deployment"_ctv);

  identity.statefulRuntimeCohort[1].servingMode = StatefulTopologyServingMode::applicationDataAuthority;
  identity.nShardGroups = 1;
  identity.versionID += 1;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));

  identity.versionID -= 1;
  identity.nShardGroups = 0;
  assert(!prodigyRetainedRecoveryLiveStatefulTopologySupported(identity, &failure));
  assert(failure == "retained recovery multi-shard runtime topology is unproven"_ctv);
}

static void expectReplicaAndShardableRecovery()
{
  DeploymentPlan plan=deployment(true);plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;plan.stateful.neverShard=false;
  auto parameters=parametersFor(plan);
  const auto roles=StatefulMeshRoles::forShardGroup(plan.stateful,plan.config.applicationID,0);
  parameters.statefulMeshRoles=roles;parameters.statefulMeshRoles.client=0;parameters.statefulMeshRoles.topologyBridge=0;
  parameters.advertisesOnPorts.erase(roles.client);
  parameters.advertisesOnPorts[roles.cousin]=12004;parameters.advertisesOnPorts[roles.sharding]=12005;
  NeuronContainerBootstrap bootstrap;String failure;
  const bool okay=prodigyBuildRetainedContainerBootstrap(plan,parameters,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure);
  if (!okay) std::fprintf(stderr,"replica reconstruction: %s\n",failure.c_str());
  assert(okay);
  assert(bootstrap.plan.statefulMeshRoles.client==0 && bootstrap.plan.advertisements.size()==4);
  parameters.statefulTopology.operationID=99;
  assert(!prodigyBuildRetainedContainerBootstrap(plan,parameters,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure));
}
static void expectCompactStartupCPURecovery()
{
  DeploymentPlan plan=deployment(false);plan.config.cpuMode=ApplicationCPUMode::shared;plan.config.sharedCPUMillis=250;
  auto parameters=parametersFor(plan);String raw;assert(ProdigyWire::serializeContainerParameters(raw,parameters));
  ContainerParameters decoded;assert(ProdigyWire::deserializeStartupContainerParameters(raw,decoded));
  assert(decoded.requestedCPUMillis==0);
  prodigyRestoreRetainedStartupCPUFields(raw,plan,decoded);
  NeuronContainerBootstrap bootstrap;String failure;
  assert(prodigyBuildRetainedContainerBootstrap(plan,decoded,machineFragment,datacenterFragment,observedCreatedAtMs,bootstrap,&failure));
}

static void expectGraphReplicaRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app; plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    plan.stateful.seedingAlways = true;
    plan.stateful.clientPrefix = 0;
    plan.stateful.siblingPrefix = prodigyRuntimeStatefulServicePrefix(app, 2);
    plan.stateful.cousinPrefix = prodigyRuntimeStatefulServicePrefix(app, 3);
    plan.stateful.seedingPrefix = prodigyRuntimeStatefulServicePrefix(app, 4);
    plan.stateful.shardingPrefix = prodigyRuntimeStatefulServicePrefix(app, 5);
    plan.whiteholes.emplace_back();
    assert(prodigyGraphDeploymentPlanCanonical(plan, true));
    auto parameters = parametersFor(plan);
    parameters.advertisesOnPorts.erase(0);
    parameters.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
    Whitehole egress = plan.whiteholes[0]; egress.hasAddress = true;
    egress.address = IPAddress("2001:db8::7", true); egress.sourcePort = 12009; egress.bindingNonce = 91;
    parameters.whiteholes.push_back(egress);
    NeuronContainerBootstrap bootstrap; String failure;
    auto recover = [&](const ContainerParameters& candidate) {
      return prodigyBuildRetainedContainerBootstrap(plan, candidate, machineFragment, datacenterFragment,
          observedCreatedAtMs, bootstrap, &failure);
    };
    assert(recover(parameters));
    assert(bootstrap.plan.shardGroup == 0 && bootstrap.plan.nShardGroups == 1 &&
        bootstrap.plan.statefulMeshRoles.client == 0 && bootstrap.plan.advertisements.size() == 2 &&
        bootstrap.plan.whiteholes[0].bindingNonce == egress.bindingNonce &&
        bootstrap.plan.statefulTopology.servingMode == StatefulTopologyServingMode::catchupOnly);
    String encoded; BitseryEngine::serialize(encoded, parameters); ContainerParameters readback;
    assert(BitseryEngine::deserializeSafe(encoded, readback) && recover(readback));
    auto bad = parameters; bad.statefulTopology.shardGroup = 1; assert(!recover(bad));
    bad = parameters; bad.statefulTopology.servingMode = StatefulTopologyServingMode::serve; assert(!recover(bad));
    bad = parameters; ++bad.statefulTopology.topologyEpoch; assert(!recover(bad));
    bad = parameters; bad.statefulMeshRoles.client = prodigyRuntimeStatefulServicePrefix(app, 1); assert(!recover(bad));
    bad = parameters; bad.advertisesOnPorts[prodigyRuntimeStatefulServicePrefix(app, 1)] = 12003; assert(!recover(bad));
    bad = parameters; bad.whiteholes[0].bindingNonce = 0; assert(!recover(bad));
    assert(!prodigyGraphTopologyCanonical(plan, parameters.statefulTopology, 2));
    plan.config.applicationID = 10;
    assert(!prodigyGraphDeploymentPlanCanonical(plan, true));
  }
}

static void expectGraphAllMastersRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app;
    plan.stateful.writerMode = StatefulWriterMode::allMasters;
    plan.stateful.seedingAlways = false;
    plan.stateful.clientPrefix = prodigyRuntimeStatefulServicePrefix(app, 1);
    plan.stateful.siblingPrefix = prodigyRuntimeStatefulServicePrefix(app, 2);
    plan.stateful.cousinPrefix = prodigyRuntimeStatefulServicePrefix(app, 3);
    plan.stateful.seedingPrefix = prodigyRuntimeStatefulServicePrefix(app, 4);
    plan.stateful.shardingPrefix = prodigyRuntimeStatefulServicePrefix(app, 5);
    assert(prodigyGraphDeploymentPlanCanonical(plan, false));
    assert(!prodigyGraphDeploymentPlanCanonical(plan, true));
    auto parameters = parametersFor(plan);
    NeuronContainerBootstrap bootstrap; String failure;
    assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    const auto generated = StatefulMeshRoles::forShardGroup(plan.stateful, app, 0);
    assert(bootstrap.plan.statefulMeshRoles.client == generated.client);
    assert(bootstrap.plan.statefulMeshRoles.seeding == generated.seeding);
    assert(bootstrap.plan.statefulMeshRoles.cousin == 0 && bootstrap.plan.statefulMeshRoles.sharding == 0);
    assert(bootstrap.plan.nShardGroups == 1 && bootstrap.plan.shardGroup == 0);
    assert(bootstrap.plan.whiteholes.empty());
    auto badPlan = plan; badPlan.stateful.clientPrefix = 0;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; ++badPlan.stateful.siblingPrefix;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; ++badPlan.stateful.seedingPrefix;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; badPlan.stateful.seedingAlways = true;
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    badPlan = plan; badPlan.whiteholes.emplace_back();
    assert(!prodigyGraphDeploymentPlanCanonical(badPlan, false));
    auto badParameters = parameters; badParameters.statefulTopology.shardGroup = 1;
    assert(!prodigyBuildRetainedContainerBootstrap(plan, badParameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    badParameters = parameters; badParameters.statefulTopology.servingMode = StatefulTopologyServingMode::catchupOnly;
    assert(!prodigyBuildRetainedContainerBootstrap(plan, badParameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    assert(!prodigyGraphTopologyCanonical(plan, parameters.statefulTopology, 2));
  }
}

static void expectLegacyGraphWriterEgressRecovery()
{
  for (uint16_t app : {uint16_t(2), uint16_t(5)}) {
    DeploymentPlan plan = deployment(true);
    plan.config.applicationID = app; plan.stateful.writerMode = StatefulWriterMode::localSingleWriter; plan.stateful.seedingAlways = true;
    plan.stateful.clientPrefix = prodigyRuntimeStatefulServicePrefix(app, 1);
    plan.stateful.siblingPrefix = prodigyRuntimeStatefulServicePrefix(app, 2);
    plan.stateful.cousinPrefix = prodigyRuntimeStatefulServicePrefix(app, 3);
    plan.stateful.seedingPrefix = prodigyRuntimeStatefulServicePrefix(app, 4);
    plan.stateful.shardingPrefix = prodigyRuntimeStatefulServicePrefix(app, 5);
    plan.whiteholes.emplace_back();
    assert(prodigyGraphDeploymentPlanCanonical(plan, false));
    auto parameters = parametersFor(plan);
    Whitehole egress = plan.whiteholes[0]; egress.hasAddress = true;
    egress.address = IPAddress("2001:db8::8", true); egress.sourcePort = 12010; egress.bindingNonce = 92;
    parameters.whiteholes.push_back(egress);
    NeuronContainerBootstrap bootstrap; String failure;
    assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    auto bad = parameters; bad.whiteholes.clear();
    assert(!prodigyBuildRetainedContainerBootstrap(plan, bad, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
    bad = parameters; bad.whiteholes[0].bindingNonce = 0;
    assert(!prodigyBuildRetainedContainerBootstrap(plan, bad, machineFragment, datacenterFragment,
        observedCreatedAtMs, bootstrap, &failure));
  }
}

static void expectColdInventoryRejectsRetainedUnownedProcesses()
{
  const auto scratch = std::filesystem::current_path() / ".run";
  std::filesystem::create_directories(scratch);
  std::string temporary = (scratch / "prodigy-inventory-unit-XXXXXX").string();
  const char *created = mkdtemp(temporary.data());
  assert(created);
  const std::filesystem::path root = created;
  String failure;
  bool knowsOwner = false;
  auto owner = [&](const std::string& name, pid_t pid) {
    return knowsOwner && name == "7711" && pid == 123;
  };
  assert(prodigyContainerInventoryCgroupsOwned(root / "missing", owner, failure));
  assert(prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  const auto slice = root / "7711.slice";
  std::filesystem::create_directories(slice / "leaf");
  std::ofstream(slice / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(slice / "leaf" / "cgroup.procs") << "456\n123\n";
  // Regression: a cold empty map must not release the Brain recovery barrier.
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  assert(failure.size() > 0);
  knowsOwner = true;
  assert(prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  // A stale PID or an unreported second slice is not a complete inventory.
  std::ofstream(slice / "leaf" / "cgroup.procs") << "456\n";
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::ofstream(slice / "leaf" / "cgroup.procs") << "123\n";
  const auto extra = root / "8822.slice";
  std::filesystem::create_directories(extra / "leaf");
  std::ofstream(extra / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(extra / "leaf" / "cgroup.procs") << "789\n";
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::ofstream(extra / "cgroup.events") << "populated 0\nfrozen 0\n";
  assert(prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::filesystem::remove(slice / "leaf" / "cgroup.procs");
  assert(!prodigyContainerInventoryCgroupsOwned(root, owner, failure));
  std::filesystem::remove_all(root);
}

int main()
{
  expectGraphReplicaRecovery();
  expectGraphAllMastersRecovery();
  expectLegacyGraphWriterEgressRecovery();
  expectColdInventoryRejectsRetainedUnownedProcesses();
  expectCompactStartupCPURecovery();
  expectReplicaAndShardableRecovery();
  expectValidStateless();
  expectValidStateful();
  expectLiveStatefulTopologyPreflight();

  DeploymentPlan plan = deployment(false);
  ContainerParameters parameters = parametersFor(plan);
  NeuronContainerBootstrap bootstrap = {};
  String failure = {};

  parameters.deploymentID += 1;
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
  parameters = parametersFor(plan);
  parameters.memoryMB += 1;
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
  parameters = parametersFor(plan);
  parameters.private6.network.v6[14] ^= 1;
  assert(prodigyBuildRetainedContainerBootstrap(plan, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);

  DeploymentPlan stateful = deployment(true);
  parameters = parametersFor(stateful);
  parameters.statefulMeshRoles.cousin = StatefulMeshRoles::forShardGroup(stateful.stateful, stateful.config.applicationID, 0).cousin;
  assert(prodigyBuildRetainedContainerBootstrap(stateful, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
  parameters = parametersFor(stateful);
  parameters.advertisesOnPorts[0xbeef] = 12345;
  assert(prodigyBuildRetainedContainerBootstrap(stateful, parameters, machineFragment, datacenterFragment, observedCreatedAtMs, bootstrap, &failure) == false);
}
