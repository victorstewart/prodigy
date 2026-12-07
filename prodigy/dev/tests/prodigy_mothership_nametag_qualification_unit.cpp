#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <vector>

#include <prodigy/containerstore.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <enums/datacenter.h>
#include <networking/message.h>

static String digest(char value)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(value);
  return result;
}


static DeploymentIdentityReport allMastersReceipt(uint128_t clusterUUID, uint64_t deploymentID,
    uint16_t applicationID, uint32_t groups, DeploymentIdentityStoreKind kind)
{
  DeploymentIdentityReport report = {};
  report.version = 3; report.found = report.live = report.isStateful = true;
  report.clusterUUID = clusterUUID; report.deploymentID = deploymentID; report.applicationID = applicationID;
  report.nShardGroups = groups; report.nTarget = report.nDeployed = report.nHealthy = groups * 3;
  report.statefulRuntimeCohortConverged = true;
  for (uint32_t group = 0; group < groups; ++group) for (uint32_t replica = 0; replica < 3; ++replica) {
    auto& member = report.statefulRuntimeCohort.emplace_back();
    member.storeKind = kind; member.shardGroup = group;
    member.clusterUUID = clusterUUID; member.machineUUID = 0xe000 + (clusterUUID - 0x100) * 10 + replica;
    member.replicaUUID = member.containerUUID = 0xf000 + uint64_t(clusterUUID) * 100 + group * 3 + replica;
    member.writable = member.clientServing = member.allMasters = true;
    member.siblingSessionUUID = member.containerUUID + 0x100; member.siblingSessionGeneration = 1;
    member.siblingSessionHealthy = true; member.seededFromClusterUUID = clusterUUID + 1;
    member.seededFromContainerUUID = member.containerUUID + 0x200; member.seedCatchupSHA256 = digest('b');
    member.seedCatchupGeneration = 1; member.replayWatermarkSHA256 = digest('c');
    member.catchupWatermarkSHA256 = digest('d');
    member.sourceContentWatermarkSHA256 = digest('e'); member.sourceCatchupWatermarkSHA256 = digest('f');
  }
  return report;
}

static void setNametagDatabaseRoles(DeploymentPlan& plan)
{
  const uint16_t app = plan.config.applicationID;
  const bool truth = app == MeshRegistry::Truth::applicationID;
  plan.stateful.clientPrefix = prodigyRuntimeStatefulServicePrefix(app, 1);
  plan.stateful.siblingPrefix = prodigyRuntimeStatefulServicePrefix(app, 2);
  plan.stateful.cousinPrefix = prodigyRuntimeStatefulServicePrefix(app, truth ? 4 : 3);
  plan.stateful.seedingPrefix = prodigyRuntimeStatefulServicePrefix(app, truth ? 3 : 4);
  plan.stateful.shardingPrefix = prodigyRuntimeStatefulServicePrefix(app, 5);
}

static void nametagCanonicalDeploymentPlans()
{
  DeploymentPlan plan = {};
  plan.isStateful = true;
  plan.config.type = ApplicationType::stateful;
  plan.config.versionID = 1;
  plan.stateful.writerMode = StatefulWriterMode::allMasters;
  for (uint16_t app : {MeshRegistry::Hot::applicationID, MeshRegistry::Cold::applicationID,
                       MeshRegistry::Radar::applicationID, MeshRegistry::Pulse::applicationID}) {
    plan.config.applicationID = app;
    setNametagDatabaseRoles(plan);
    const bool graph = app == MeshRegistry::Radar::applicationID || app == MeshRegistry::Pulse::applicationID;
    plan.stateful.neverShard = graph;
    assert(prodigyNametagCurrentDatabasePlanValid(plan));
    plan.stateful.neverShard = !graph;
    assert(!prodigyNametagDatabaseShardingModeValid(plan) && !prodigyNametagCurrentDatabasePlanValid(plan));
    plan.stateful.neverShard = graph;
    plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
    assert(!prodigyNametagCurrentDatabasePlanValid(plan));
    plan.stateful.writerMode = StatefulWriterMode::allMasters;
    plan.advertisements.emplace_back(prodigyRuntimeStatefulServicePrefix(app, 1),
        ContainerState::scheduled, ContainerState::destroying, 80);
    assert(!prodigyNametagCurrentDatabasePlanValid(plan));
    plan.advertisements.clear();
  }
  plan.config.applicationID = MeshRegistry::Truth::applicationID;
  setNametagDatabaseRoles(plan);
  plan.stateful.neverShard = false;
  assert(!prodigyNametagDatabaseShardingModeValid(plan));
  plan.stateful.neverShard = true;
  assert(prodigyNametagDatabaseShardingModeValid(plan) && !prodigyNametagCurrentDatabasePlanValid(plan));
  plan.stateful.writerMode = StatefulWriterMode::globalSingleWriter;
  assert(prodigyNametagCurrentDatabasePlanValid(plan));
  std::swap(plan.stateful.seedingPrefix, plan.stateful.cousinPrefix);
  assert(!prodigyNametagCurrentDatabasePlanValid(plan));
  std::swap(plan.stateful.seedingPrefix, plan.stateful.cousinPrefix);
  plan.isStateful = false;
  assert(!prodigyNametagCurrentDatabasePlanValid(plan));

  DeploymentPlan app6 = {};
  app6.config.applicationID = MeshRegistry::Nametag::applicationID;
  app6.config.type = ApplicationType::stateless;
  app6.config.versionID = 1;
  constexpr uint64_t clients[] = {MeshRegistry::Hot::clients, MeshRegistry::Cold::clients, MeshRegistry::Radar::clients,
      MeshRegistry::Pulse::clients, MeshRegistry::Truth::clients};
  for (const uint64_t service : clients)
    app6.subscriptions.emplace_back(service, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any);
  for (const uint64_t service : {MeshRegistry::Hot::siblings, MeshRegistry::Hot::seeding, MeshRegistry::Hot::sharding,
                                 MeshRegistry::Hot::cousins})
    app6.subscriptions.emplace_back(service, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all);
  DeploymentIdentityReport report = {};
  report.applicationID = app6.config.applicationID;
  report.deploymentID = app6.config.deploymentID();
  const auto observed = [&](DeploymentPlan candidate) {
    report.normalizedDeploymentPlan.clear();
    assert(BitseryEngine::serialize(report.normalizedDeploymentPlan, candidate));
    assert(prodigyComputeSHA256Hex(report.normalizedDeploymentPlan, report.canonicalPlanSHA256));
    return mothershipNametagCanonicalPlanObserved(report);
  };
  assert(prodigyNametagDatabaseClientSubscriptionsValid(app6) && observed(app6));
  for (uint32_t i = 0; i < std::size(clients); ++i) {
    auto wrong = app6;
    wrong.subscriptions[i].nature = SubscriptionNature::all;
    assert(!prodigyNametagDatabaseClientSubscriptionsValid(wrong) && !observed(wrong));
    wrong.subscriptions[i].service = MeshServices::constrainPrefixToGroup(clients[i], 0);
    assert(!prodigyNametagDatabaseClientSubscriptionsValid(wrong) && !observed(wrong));
    wrong.subscriptions[i].nature = SubscriptionNature::any;
    assert(prodigyNametagDatabaseClientSubscriptionsValid(wrong) && !observed(wrong));
    wrong = app6; wrong.subscriptions[i].startAt = ContainerState::destroying;
    assert(!observed(wrong));
    wrong = app6; wrong.subscriptions[i].stopAt = ContainerState::healthy;
    assert(!observed(wrong));
    wrong = app6; wrong.subscriptions[i].service = MeshRegistry::Hot::siblings;
    assert(!observed(wrong));
    wrong = app6; wrong.subscriptions.push_back(app6.subscriptions[i]);
    assert(!observed(wrong));
  }
}


static int testStatefulReseedRegistry(const char *mothership = nullptr)
{
  auto directory = (std::filesystem::temp_directory_path() / "prodigy-stateful-reseed-XXXXXX").string();
  assert(::mkdtemp(directory.data()) != nullptr);
  const auto registryPath = directory + "/clusters";
  String path(registryPath.c_str()), failure;
  auto registry = std::make_unique<MothershipClusterRegistry>(path);
  MothershipStatefulReseedRecord reseed;
  auto& recovery = reseed.intent;
  recovery.stale.targetClusterUUID = 0x310;
  recovery.stale.targetDeploymentID = (uint64_t(3) << 48) | 1;
  recovery.stale.targetContainerUUID = 0x311;
  recovery.stale.applicationID = 3;
  recovery.stale.storeKind = DeploymentIdentityStoreKind::kv;
  recovery.stale.shardGroup = 1; recovery.stale.nShardGroups = 3;
  recovery.replacementDeploymentID = recovery.stale.targetDeploymentID;
  recovery.replacementContainerUUID = 0x312;
  recovery.replacementPlanSHA256 = digest('d');
  recovery.seedGeneration = 2;
  auto& donor = recovery.source;
  donor.operationUUID = 0x316; donor.requestUUID = 0x317;
  donor.sourceClusterUUID = recovery.stale.targetClusterUUID;
  donor.sourceDeploymentID = recovery.stale.targetDeploymentID;
  donor.sourceContainerUUID = 0x319; donor.applicationID = 3;
  donor.storeKind = DeploymentIdentityStoreKind::kv;
  donor.shardGroup = 1; donor.nShardGroups = 3;
  donor.retainUntilMilliseconds = Time::now<TimeResolution::ms>() + 30'000;
  assert(mothershipStatefulReseedRecordValid(reseed));
  auto missingCommitments = reseed;
  missingCommitments.manifestVersion = MothershipStatefulReseedRecord::donorEvidenceVersion;
  missingCommitments.donors.push_back({donor, 0, 0, 0});
  assert(!mothershipStatefulReseedRecordValid(missingCommitments));

  auto localWithRoute = recovery; localWithRoute.seedRouteUUID = 0x31b;
  assert(!mothershipStatefulReseedIntentValid(localWithRoute));
  auto localSelfSeed = recovery; localSelfSeed.source.sourceContainerUUID = localSelfSeed.stale.targetContainerUUID;
  assert(!mothershipStatefulReseedIntentValid(localSelfSeed));
  auto remote = recovery; remote.source.sourceClusterUUID = 0x318;
  remote.seedRouteUUID = 0x313; remote.targetGatewayMachineUUID = 0x314; remote.sourceGatewayMachineUUID = 0x315;
  assert(!mothershipStatefulReseedIntentValid(remote));
  assert(mothershipStatefulReseedIntentValid(remote, true));
  MothershipStatefulReseedRemoteStage remoteStage;
  remoteStage.stale = remote.stale;
  ++remoteStage.stale.targetContainerUUID;
  remoteStage.source = remote.source;
  remoteStage.routeUUID = remote.seedRouteUUID;
  remoteStage.targetGatewayMachineUUID = remote.targetGatewayMachineUUID;
  remoteStage.sourceGatewayMachineUUID = remote.sourceGatewayMachineUUID;
  remoteStage.pairUUID = 0x401;
  assert(registry->persistStatefulReseedRemoteStage(remoteStage, &failure));
  auto changedRoute = remoteStage; ++changedRoute.pairUUID;
  assert(!registry->persistStatefulReseedRemoteStage(changedRoute, &failure));
  auto badShard = remoteStage; ++badShard.source.shardGroup;
  assert(!mothershipStatefulReseedRemoteStageValid(badShard));
  auto qualified = remoteStage;
  qualified.replacementContainerUUID = 0x410;
  qualified.sessionUUID = 0x411;
  assert(!mothershipStatefulReseedRemoteStageValid(qualified));
  qualified.sessionLeaseGeneration = 3;
  assert(registry->persistStatefulReseedRemoteStage(qualified, &failure));
  assert(registry->persistStatefulReseedRemoteStage(remoteStage, &failure));
  auto changedSession = qualified; ++changedSession.sessionUUID;
  assert(!registry->persistStatefulReseedRemoteStage(changedSession, &failure));
  auto changedTarget = qualified; ++changedTarget.replacementContainerUUID;
  assert(!registry->persistStatefulReseedRemoteStage(changedTarget, &failure));
  bool remoteFound = false;
  MothershipStatefulReseedRemoteStage restoredRemote;
  assert(registry->loadStatefulReseedRemoteStage(remoteStage.stale.targetContainerUUID, restoredRemote, remoteFound, &failure) &&
      remoteFound && restoredRemote.sessionUUID == qualified.sessionUUID &&
      restoredRemote.sessionLeaseGeneration == qualified.sessionLeaseGeneration);
  auto legacyGraph = recovery;
  legacyGraph.stale.applicationID = 2; legacyGraph.stale.storeKind = DeploymentIdentityStoreKind::graph;
  legacyGraph.stale.targetDeploymentID = (uint64_t(2) << 48) | 1; legacyGraph.replacementDeploymentID = legacyGraph.stale.targetDeploymentID;
  legacyGraph.source.applicationID = 2; legacyGraph.source.storeKind = DeploymentIdentityStoreKind::graph; legacyGraph.source.sourceDeploymentID = legacyGraph.stale.targetDeploymentID;
  assert(!mothershipStatefulReseedIntentValid(legacyGraph));
  MothershipStatefulReseedRecord localRecord; localRecord.intent = recovery;
  localRecord.cut = recovery.source; localRecord.cut.response = localRecord.cut.ready = true;
  localRecord.cut.memberRequestUUID = 0x31c; localRecord.cut.cutUUID = 0x31d; localRecord.cut.cutGeneration = 1;
  localRecord.cut.contentSHA256 = digest('a'); localRecord.cut.headsSHA256 = digest('b');
  ProdigyStatefulStoreSeedAuthority localAuthority;
  assert(mothershipStatefulReseedAuthority(localRecord, localAuthority) &&
      localAuthority.protocolVersion == ProdigyStatefulStoreSeedAuthority::localSourceCutVersion &&
      localAuthority.sourceClusterUUID == localAuthority.targetClusterUUID && !localAuthority.seedRouteUUID);
  ProdigyStatefulStoreReceipt localReceipt;
  localReceipt.protocolVersion = ProdigyStatefulStoreReceipt::localSourceCutVersion;
  localReceipt.localContainerUUID = localAuthority.targetContainerUUID;
  localReceipt.localClusterUUID = localAuthority.targetClusterUUID;
  localReceipt.deploymentID = localAuthority.targetDeploymentID;
  localReceipt.storeKind = localAuthority.storeKind; localReceipt.shardGroup = localAuthority.shardGroup;
  localReceipt.nShardGroups = localAuthority.nShardGroups; localReceipt.writable = true;
  localReceipt.siblingSessionUUID = 0x31e; localReceipt.siblingSessionGeneration = localAuthority.seedGeneration;
  localReceipt.siblingSessionHealthy = true; localReceipt.seededFromClusterUUID = localAuthority.sourceClusterUUID;
  localReceipt.seededFromContainerUUID = localAuthority.sourceContainerUUID;
  localReceipt.seedGeneration = localAuthority.seedGeneration; localReceipt.seedFixtureSHA256 = localAuthority.fixtureSHA256;
  localReceipt.appliedWatermarkSHA256 = digest('c');
  localReceipt.sourceContentWatermarkSHA256 = localReceipt.materializedContentSHA256 = localAuthority.sourceContentWatermarkSHA256;
  localReceipt.sourceCatchupWatermarkSHA256 = localReceipt.materializedHeadsSHA256 = localAuthority.sourceCatchupWatermarkSHA256;
  localReceipt.operationUUID = localAuthority.operationUUID;
  localReceipt.sourceBaselineOperationUUID = localAuthority.sourceBaselineOperationUUID;
  localReceipt.sourceRequestUUID = localAuthority.sourceRequestUUID;
  localReceipt.sourceMemberRequestUUID = localAuthority.sourceMemberRequestUUID;
  localReceipt.sourceDeploymentID = localAuthority.sourceDeploymentID;
  localReceipt.cutUUID = localAuthority.cutUUID; localReceipt.cutGeneration = localAuthority.cutGeneration;
  localReceipt.sourceCutScope = localAuthority.sourceCutScope;
  localReceipt.retainUntilMilliseconds = localAuthority.retainUntilMilliseconds;
  localReceipt.cutMaterialized = localReceipt.committedHeadsDominateCut = true;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(localReceipt, localAuthority));
  auto routed = localAuthority;
  routed.protocolVersion = ProdigyStatefulStoreSeedAuthority::donorPoolVersion;
  routed.manifestSHA256 = digest('d');
  routed.sourceClusterUUID = 0xabc; routed.seedRouteUUID = 0x31f;
  ProdigyStatefulStoreSeedCandidateAuthorization routedCandidate;
  routedCandidate.sourceClusterUUID = routed.sourceClusterUUID; routedCandidate.sourceDeploymentID = routed.sourceDeploymentID;
  routedCandidate.sourceContainerUUID = routed.sourceContainerUUID; routedCandidate.seedRouteUUID = routed.seedRouteUUID;
  routedCandidate.sourceRequestUUID = routed.sourceRequestUUID; routedCandidate.sourceMemberRequestUUID = routed.sourceMemberRequestUUID;
  routedCandidate.cutUUID = routed.cutUUID; routedCandidate.cutGeneration = routed.cutGeneration;
  routedCandidate.targetGatewayMachineUUID = 20; routedCandidate.sourceGatewayMachineUUID = 21;
  routedCandidate.pairingID = 22; routedCandidate.leaseGeneration = 23;
  routed.candidateAuthorizations.push_back(routedCandidate);
  auto routedReceipt = localReceipt;
  routedReceipt.protocolVersion = ProdigyStatefulStoreReceipt::sourceCutVersion;
  routedReceipt.seededFromClusterUUID = routed.sourceClusterUUID;
  routedReceipt.seedRouteUUID = routed.seedRouteUUID;
  routedReceipt.siblingSessionUUID = routedCandidate.pairingID; routedReceipt.siblingSessionGeneration = routedCandidate.leaseGeneration;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(routedReceipt, routed));
  routedReceipt.protocolVersion = ProdigyStatefulStoreReceipt::localSourceCutVersion;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(routedReceipt, routed));
  localReceipt.seedRouteUUID = 0x31f;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(localReceipt, localAuthority));
  localReceipt.seedRouteUUID = 0;
  auto query = mothershipStatefulReseedStagingQuery(recovery);
  assert(prodigyStatefulStoreReseedValid(query) && query.checksBootstrap() && !query.staged &&
         query.targetContainerUUID == recovery.replacementContainerUUID && query.shardGroup == 1 && query.nShardGroups == 3);
  auto response = query;
  response.staged = response.response = true;
  String encodedStaging;
  ProdigyStatefulStoreReseed decodedStaging;
  assert(prodigyStatefulStoreReseedValid(response) && BitseryEngine::serialize(encodedStaging, response) &&
         encodedStaging.size() <= 128 && BitseryEngine::deserializeSafe(encodedStaging, decodedStaging) &&
         decodedStaging == response && !prodigyStatefulStoreReseedValid(decodedStaging, true));
  auto retirement = mothershipStatefulReseedRetirementQuery(recovery);
  assert(prodigyStatefulStoreReseedValid(retirement) && retirement.retiresMember() && !retirement.completed &&
      retirement.targetContainerUUID == recovery.replacementContainerUUID);
  auto retirementResponse = retirement; retirementResponse.response = retirementResponse.completed = true;
  String encodedRetirement; ProdigyStatefulStoreReseed decodedRetirement;
  assert(prodigyStatefulStoreReseedValid(retirementResponse) && BitseryEngine::serialize(encodedRetirement, retirementResponse) &&
      BitseryEngine::deserializeSafe(encodedRetirement, decodedRetirement) && decodedRetirement == retirementResponse);
  localRecord.authorityDispatched = true; localRecord.receipt = localReceipt; localRecord.retirementConfirmed = true;
  assert(mothershipStatefulReseedRecordValid(localRecord));
  auto prematureRetirement = localRecord; prematureRetirement.receipt = {.protocolVersion = 0};
  assert(!mothershipStatefulReseedRecordValid(prematureRetirement));
  query.bootstrapOperationUUID = 0;
  assert(!prodigyStatefulStoreReseedValid(query));
  auto memberStage = recovery.stale;
  memberStage.protocolVersion = memberStage.memberStageVersion;
  memberStage.bootstrapSourceClusterUUID = recovery.source.sourceClusterUUID;
  memberStage.bootstrapOperationUUID = recovery.source.operationUUID;
  memberStage.bootstrapSeedGeneration = recovery.seedGeneration;
  assert(prodigyStatefulStoreReseedValid(memberStage));
  auto memberPending = memberStage; memberPending.response = true;
  assert(prodigyStatefulStoreReseedValid(memberPending) && !memberPending.staged && !memberPending.replacementContainerUUID);
  auto memberReady = memberPending; memberReady.staged = true; memberReady.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(prodigyStatefulStoreReseedValid(memberReady));
  ++memberReady.replacementContainerUUID;
  assert(prodigyStatefulStoreReseedValid(memberReady));
  auto stagedAsStale = recovery; stagedAsStale.stale = memberStage;
  assert(!mothershipStatefulReseedIntentValid(stagedAsStale));
  auto retirementAsStale = recovery; retirementAsStale.stale = retirement;
  assert(!mothershipStatefulReseedIntentValid(retirementAsStale));
  MothershipStatefulReseedStageRecord stage;
  stage.intent.stale = recovery.stale;
  stage.intent.source = recovery.source;
  stage.intent.replacementDeploymentID = recovery.stale.targetDeploymentID;
  stage.intent.seedRouteUUID = recovery.seedRouteUUID;
  stage.intent.targetGatewayMachineUUID = recovery.targetGatewayMachineUUID;
  stage.intent.sourceGatewayMachineUUID = recovery.sourceGatewayMachineUUID;
  stage.intent.seedGeneration = recovery.seedGeneration;
  DeploymentPlan plan;
  plan.config.applicationID = recovery.stale.applicationID;
  plan.config.versionID = 1;
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  plan.stateful.writerMode = StatefulWriterMode::allMasters;
  assert(BitseryEngine::serialize(stage.intent.replacementPlan, plan));
  assert(prodigyComputeSHA256Hex(stage.intent.replacementPlan, stage.intent.replacementPlanSHA256));
  recovery.replacementPlanSHA256 = stage.intent.replacementPlanSHA256;
  bool resumed = false;
  assert(registry->persistStatefulReseedStage(stage, resumed, &failure) && !resumed);

  // The expired attempt can have reached Brain before its reply was lost.
  const uint64_t expiredAt = stage.intent.source.retainUntilMilliseconds;
  auto renewedStage = stage;
  renewedStage.intent.source.retainUntilMilliseconds += 10'000;
  assert(!registry->persistStatefulReseedStage(renewedStage, resumed, &failure, expiredAt - 1));
  auto changedOperation = renewedStage;
  ++changedOperation.intent.source.operationUUID;
  assert(!registry->persistStatefulReseedStage(changedOperation, resumed, &failure, expiredAt));
  registry.reset();
  registry = std::make_unique<MothershipClusterRegistry>(path);
  assert(registry->persistStatefulReseedStage(renewedStage, resumed, &failure, expiredAt) && resumed);
  assert(!renewedStage.replacementContainerUUID);
  auto lateStageReply = stage;
  lateStageReply.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(!registry->persistStatefulReseedStage(lateStageReply, resumed, &failure, expiredAt));
  stage = std::move(renewedStage);
  auto invalidStage = stage;
  invalidStage.intent.stale = memberStage;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  invalidStage = stage;
  invalidStage.replacementContainerUUID = recovery.stale.targetContainerUUID;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  stage.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(registry->persistStatefulReseedStage(stage, resumed, &failure) && resumed);
  invalidStage = stage;
  ++invalidStage.replacementContainerUUID;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  auto wrongShard = recovery;
  ++wrongShard.source.shardGroup;
  assert(!mothershipStatefulReseedIntentValid(wrongShard));
  auto heldRenewal = stage;
  heldRenewal.replacementContainerUUID = 0;
  heldRenewal.intent.source.retainUntilMilliseconds += 10'000;
  assert(registry->persistStatefulReseedStage(heldRenewal, resumed, &failure,
                                             stage.intent.source.retainUntilMilliseconds) && resumed);
  assert(heldRenewal.replacementContainerUUID == recovery.replacementContainerUUID);
  assert(!registry->persistStatefulReseed(reseed, &failure));
  stage = heldRenewal;
  donor.retainUntilMilliseconds = stage.intent.source.retainUntilMilliseconds;
  if (mothership)
  {
    // The exact held stage is durable by this point. Exercise the real CLI
    // handoff without any donor traffic or deployment lifecycle operations.
    MothershipProdigyCluster cluster = {};
    cluster.name.assign("reseed-handoff-test"_ctv);
    cluster.clusterUUID = recovery.stale.targetClusterUUID;
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;
    cluster.architecture = nametagCurrentBuildMachineArchitecture();
    cluster.test.specified = true;
    mothershipDeriveTestClusterWorkspaceRoot(cluster.clusterUUID, cluster.test.workspaceRoot);
    cluster.test.machineCount = 1;
    cluster.nBrains = 1;
    cluster.topology.version = 1;
    ClusterMachine machine = {};
    machine.uuid = 0x10000;
    machine.isBrain = true;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.backing = ClusterMachineBacking::owned;
    machine.lifetime = MachineLifetime::owned;
    cluster.topology.machines.push_back(machine);
    assert(registry->createCluster(cluster, nullptr, &failure));

    auto unbound = recovery;
    unbound.replacementContainerUUID = 0;
    unbound.replacementPlanSHA256.clear();
    String unboundBytes, expectedBoundBytes;
    assert(BitseryEngine::serialize(unboundBytes, unbound));
    assert(BitseryEngine::serialize(expectedBoundBytes, recovery));
    const auto input = directory + "/unbound.bin";
    const auto mismatchedInput = directory + "/mismatched-unbound.bin";
    auto mismatched = unbound;
    ++mismatched.seedGeneration;
    String mismatchedBytes;
    assert(BitseryEngine::serialize(mismatchedBytes, mismatched));
    assert(ContainerStore::atomicWriteRuntimeFile(String(mismatchedInput.c_str()), mismatchedBytes, &failure));
    const auto blockedParent = directory + "/regular-file";
    const auto badOutput = blockedParent + "/bound.bin";
    const auto goodOutput = directory + "/bound.bin";
    assert(ContainerStore::atomicWriteRuntimeFile(String(input.c_str()), unboundBytes, &failure));
    assert(ContainerStore::atomicWriteRuntimeFile(String(blockedParent.c_str()), unboundBytes, &failure));
    registry.reset();
    auto runStage = [&](const std::string& inputPath, const std::string& output) {
      const pid_t child = fork();
      assert(child >= 0);
      if (child == 0)
      {
        if (setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", directory.c_str(), 1) != 0) _exit(127);
        execl(mothership, mothership, "stageStatefulReseedReplacement", inputPath.c_str(), output.c_str(), nullptr);
        _exit(127);
      }
      int status = 0;
      assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
      return WEXITSTATUS(status);
    };
    assert(runStage(mismatchedInput, goodOutput) == EXIT_FAILURE);
    assert(!std::filesystem::exists(goodOutput));
    assert(runStage(input, badOutput) == EXIT_FAILURE);
    assert(!std::filesystem::exists(badOutput));
    assert(runStage(input, goodOutput) == EXIT_SUCCESS);
    String actualBoundBytes;
    Filesystem::openReadAtClose(-1, String(goodOutput.c_str()), actualBoundBytes);
    assert(actualBoundBytes == expectedBoundBytes);
    registry = std::make_unique<MothershipClusterRegistry>(path);
  }
  assert(registry->persistStatefulReseed(reseed, &failure));
  auto postAdmissionRenewal = heldRenewal;
  postAdmissionRenewal.intent.source.retainUntilMilliseconds += 10'000;
  assert(!registry->persistStatefulReseedStage(postAdmissionRenewal, resumed, &failure,
                                              donor.retainUntilMilliseconds));
  auto changed = reseed;
  ++changed.intent.replacementContainerUUID;
  assert(!registry->persistStatefulReseed(changed, &failure));
  reseed.cut = donor;
  reseed.cut.response = reseed.cut.ready = true;
  reseed.cut.memberRequestUUID = 0x320;
  reseed.cut.cutUUID = 0x321; reseed.cut.cutGeneration = 1;
  reseed.cut.contentSHA256 = digest('e'); reseed.cut.headsSHA256 = digest('f');
  assert(registry->persistStatefulReseed(reseed, &failure));
  auto conflictingCut = reseed;
  ++conflictingCut.cut.cutGeneration;
  assert(!registry->persistStatefulReseed(conflictingCut, &failure));
  reseed.authorityDispatched = true;
  assert(registry->persistStatefulReseed(reseed, &failure));
  ProdigyStatefulStoreSeedAuthority reseedAuthority;
  assert(mothershipStatefulReseedAuthority(reseed, reseedAuthority));
  auto persistedReceipt = localReceipt;
  persistedReceipt.localContainerUUID = reseedAuthority.targetContainerUUID;
  persistedReceipt.localClusterUUID = reseedAuthority.targetClusterUUID;
  persistedReceipt.deploymentID = reseedAuthority.targetDeploymentID;
  persistedReceipt.seededFromClusterUUID = reseedAuthority.sourceClusterUUID;
  persistedReceipt.seededFromContainerUUID = reseedAuthority.sourceContainerUUID;
  persistedReceipt.seedGeneration = persistedReceipt.siblingSessionGeneration = reseedAuthority.seedGeneration;
  persistedReceipt.seedFixtureSHA256 = reseedAuthority.fixtureSHA256;
  persistedReceipt.sourceContentWatermarkSHA256 = persistedReceipt.materializedContentSHA256 = reseedAuthority.sourceContentWatermarkSHA256;
  persistedReceipt.sourceCatchupWatermarkSHA256 = persistedReceipt.materializedHeadsSHA256 = reseedAuthority.sourceCatchupWatermarkSHA256;
  persistedReceipt.operationUUID = reseedAuthority.operationUUID;
  persistedReceipt.sourceBaselineOperationUUID = reseedAuthority.sourceBaselineOperationUUID;
  persistedReceipt.sourceRequestUUID = reseedAuthority.sourceRequestUUID;
  persistedReceipt.sourceMemberRequestUUID = reseedAuthority.sourceMemberRequestUUID;
  persistedReceipt.sourceDeploymentID = reseedAuthority.sourceDeploymentID;
  persistedReceipt.cutUUID = reseedAuthority.cutUUID; persistedReceipt.cutGeneration = reseedAuthority.cutGeneration;
  persistedReceipt.sourceCutScope = reseedAuthority.sourceCutScope;
  persistedReceipt.retainUntilMilliseconds = reseedAuthority.retainUntilMilliseconds;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(persistedReceipt, reseedAuthority));
  reseed.receipt = persistedReceipt;
  assert(registry->persistStatefulReseed(reseed, &failure));
  reseed.retirementConfirmed = true;
  assert(registry->persistStatefulReseed(reseed, &failure));
  MothershipStatefulReseedRecord confirmed;
  bool confirmedFound = false;
  assert(registry->loadStatefulReseed(reseed.intent.stale.targetContainerUUID, confirmed, confirmedFound, &failure) &&
      confirmedFound && confirmed.retirementConfirmed && confirmed.receipt == persistedReceipt);

  registry.reset();
  {
    MothershipClusterRegistry reopened(path);
    MothershipStatefulReseedStageRecord recoveredStage;
    bool stageFound = false;
    assert(reopened.loadStatefulReseedStage(recovery.stale.targetContainerUUID, recoveredStage, stageFound, &failure) &&
           stageFound && recoveredStage.intent == stage.intent && recoveredStage.replacementContainerUUID == stage.replacementContainerUUID);
    MothershipStatefulReseedRecord recoveredReseed;
    bool reseedFound = false;
    assert(reopened.loadStatefulReseed(reseed.intent.stale.targetContainerUUID, recoveredReseed, reseedFound, &failure) && reseedFound);
    assert(recoveredReseed.authorityDispatched && mothershipStatefulReseedAuthority(recoveredReseed, reseedAuthority) &&
           reseedAuthority.targetContainerUUID == recovery.replacementContainerUUID &&
           reseedAuthority.sourceCatchupWatermarkSHA256 == reseed.cut.headsSHA256 &&
           recoveredReseed.retirementConfirmed);
  }
  std::filesystem::remove_all(directory);
  std::puts("PASS: held member binding, source cut and reseed dispatch survive registry reopen");
  return 0;
}


// Source population is the single-site Nametag control operation that remains
// after the three-site orchestration was retired.
static void testSourceBaseline()
{
  const auto root = std::filesystem::temp_directory_path() / "prodigy-nametag-source-baseline-unit";
  std::filesystem::remove_all(root);
  String path(root.c_str());
  auto registry = std::make_unique<MothershipClusterRegistry>(path);
  String failure = {}; bool resumed = false;

  // Source population is deliberately outside the row matrix.  It admits an
  // empty-but-ready EWR cohort, then persists only the authenticated App11
  // readback under its immutable operation tuple.
  auto emptySource = allMastersReceipt(0x100, (uint64_t(MeshRegistry::Hot::applicationID) << 48) | 1,
      MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv);
  emptySource.version = 4;
  for (auto& member : emptySource.statefulRuntimeCohort) {
    member.sourceContentWatermarkSHA256.clear(); member.sourceCatchupWatermarkSHA256.clear();
  }
  assert(mothershipNametagAllMastersDeploymentReadyForSeedSelection(emptySource, 0x100,
      emptySource.deploymentID, MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  auto notReady = emptySource; notReady.statefulRuntimeCohort.pop_back();
  assert(!mothershipNametagAllMastersDeploymentReadyForSeedSelection(notReady, 0x100,
      emptySource.deploymentID, MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  ProdigyNametagSourceBaselineCommand baseline = {};
  baseline.operationUUID = 0xba51; baseline.ewrClusterUUID = 0x100;
  baseline.probeDeploymentID = (uint64_t(11) << 48) | 1;
  baseline.hotDeploymentID = (uint64_t(MeshRegistry::Hot::applicationID) << 48) | 2;
  baseline.coldDeploymentID = (uint64_t(MeshRegistry::Cold::applicationID) << 48) | 3;
  baseline.radarDeploymentID = (uint64_t(MeshRegistry::Radar::applicationID) << 48) | 4;
  baseline.pulseDeploymentID = (uint64_t(MeshRegistry::Pulse::applicationID) << 48) | 5;
  baseline.truthDeploymentID = (uint64_t(MeshRegistry::Truth::applicationID) << 48) | 6;
  // Source-baseline fields are SHA-256 hex digests, not arbitrary fixtures.
  baseline.fixtureManifestSHA256 = digest('a'); baseline.deadlineAtMilliseconds = 100;
  assert(prodigyNametagSourceBaselineCommandValid(baseline));
  auto wrongAppBaseline = baseline;
  wrongAppBaseline.probeDeploymentID = (uint64_t(MeshRegistry::Nametag::applicationID) << 48) | 1;
  assert(!prodigyNametagSourceBaselineCommandValid(wrongAppBaseline));
  auto malformedBaseline = baseline; malformedBaseline.fixtureManifestSHA256.clear();
  assert(!prodigyNametagSourceBaselineCommandValid(malformedBaseline));
  MothershipNametagSourceBaselineExchange baselineRequest = {}; baselineRequest.command = baseline;
  assert(mothershipNametagSourceBaselineExchangeRequestValid(baselineRequest));
  // Exercise the same framing and decoding used by the Mothership and Brain.
  String baselineRequestBytes = {};
  assert(BitseryEngine::serialize(baselineRequestBytes, baselineRequest));
  String baselineWire = {};
  Message::construct(baselineWire, MothershipTopic::nametagSourceBaseline, baselineRequestBytes);
  Message *baselineMessage = reinterpret_cast<Message *>(baselineWire.data());
  assert(baselineMessage->topic == uint16_t(MothershipTopic::nametagSourceBaseline));
  uint8_t *baselineArgs = baselineMessage->args;
  String baselinePayload = {};
  Message::extractToStringView(baselineArgs, baselinePayload);
  assert(baselineArgs == baselineMessage->terminal());
  MothershipNametagSourceBaselineExchange decodedBaselineRequest = {};
  assert(BitseryEngine::deserializeSafe(baselinePayload, decodedBaselineRequest));
  assert(mothershipNametagSourceBaselineExchangeRequestValid(decodedBaselineRequest));
  ProdigyNametagSourceBaselineEnvelope decodedExecute = {};
  decodedExecute.direction = ProdigyNametagSourceBaselineDirection::execute;
  decodedExecute.command = decodedBaselineRequest.command;
  assert(prodigyNametagSourceBaselineEnvelopeValid(decodedExecute));
  ProdigyNametagSourceBaselineReceipt baselineReceipt = {};
  baselineReceipt.operationUUID = baseline.operationUUID; baselineReceipt.ewrClusterUUID = baseline.ewrClusterUUID;
  baselineReceipt.localContainerUUID = 0xc001; baselineReceipt.probeDeploymentID = baseline.probeDeploymentID;
  baselineReceipt.fixtureManifestSHA256 = baseline.fixtureManifestSHA256; baselineReceipt.canonicalReadbackDigest = digest('b');
  baselineReceipt.deadlineAtMilliseconds = baseline.deadlineAtMilliseconds; baselineReceipt.observedAtMilliseconds = 99;
  for (uint16_t applicationID : {uint16_t(MeshRegistry::Hot::applicationID), uint16_t(MeshRegistry::Cold::applicationID)})
    for (uint32_t group = 0; group < 3; ++group) baselineReceipt.storeDigests.push_back({applicationID, group, digest('c')});
  for (uint16_t applicationID : {uint16_t(MeshRegistry::Pulse::applicationID), uint16_t(MeshRegistry::Radar::applicationID), uint16_t(MeshRegistry::Truth::applicationID)})
    baselineReceipt.storeDigests.push_back({applicationID, 0, digest('c')});
  assert(prodigyNametagSourceBaselineReceiptValid(baselineReceipt));
  auto duplicateGroup = baselineReceipt; duplicateGroup.storeDigests[1].shardGroup = 0;
  assert(!prodigyNametagSourceBaselineReceiptValid(duplicateGroup));
  auto staleReceipt = baselineReceipt; staleReceipt.observedAtMilliseconds = 101;
  assert(!prodigyNametagSourceBaselineReceiptValid(staleReceipt));
  MothershipNametagSourceBaselineExchange baselineResponse = {};
  baselineRequest.command.action = ProdigyNametagSourceBaselineAction::query;
  baselineResponse.command = baselineRequest.command; baselineResponse.success = baselineResponse.completed = true; baselineResponse.receipt = baselineReceipt;
  assert(mothershipNametagSourceBaselineExchangeResponseValid(baselineRequest, baselineResponse));
  baselineResponse.receipt.fixtureManifestSHA256 = digest('d');
  assert(!mothershipNametagSourceBaselineExchangeResponseValid(baselineRequest, baselineResponse));
  baselineResponse.receipt = baselineReceipt;
  ++baselineResponse.command.coldDeploymentID;
  assert(!mothershipNametagSourceBaselineExchangeResponseValid(baselineRequest, baselineResponse));
  ProdigyNametagSourceBaselineEnvelope baselineEnvelope = {};
  baselineEnvelope.direction = ProdigyNametagSourceBaselineDirection::receipt;
  baselineEnvelope.command = baseline; baselineEnvelope.receipt = baselineReceipt;
  assert(prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  auto singleBaseline = baselineEnvelope;
  singleBaseline.command.protocolVersion = baseline.singleShardVersion;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(singleBaseline));
  singleBaseline.receipt.protocolVersion = baseline.singleShardVersion;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(singleBaseline));
  singleBaseline.receipt.storeDigests.clear();
  for (const auto& row : baselineReceipt.storeDigests)
    if (!row.shardGroup) singleBaseline.receipt.storeDigests.push_back(row);
  assert(singleBaseline.receipt.storeDigests.size() == 5 && prodigyNametagSourceBaselineEnvelopeValid(singleBaseline));
  MothershipNametagSourceBaselineRecord singleBaselineRecord;
  singleBaselineRecord.command = singleBaseline.command;
  singleBaselineRecord.receipt = singleBaseline.receipt;
  String singleBaselineBytes;
  MothershipNametagSourceBaselineRecord decodedSingleBaseline;
  assert(mothershipNametagSourceBaselineRecordValid(singleBaselineRecord) &&
      BitseryEngine::serialize(singleBaselineBytes, singleBaselineRecord) &&
      BitseryEngine::deserializeSafe(singleBaselineBytes, decodedSingleBaseline) &&
      mothershipNametagSourceBaselineRecordValid(decodedSingleBaseline));
  ++decodedSingleBaseline.receipt.storeDigests.front().shardGroup;
  assert(!mothershipNametagSourceBaselineRecordValid(decodedSingleBaseline));
  // Query is a direction change, not permission to alter the durable tuple.
  auto baselineQuery = baseline; baselineQuery.action = ProdigyNametagSourceBaselineAction::query;
  assert(prodigyNametagSourceBaselineCommandSameOperation(baseline, baselineQuery));
  auto changedStoreQuery = baselineQuery; ++changedStoreQuery.hotDeploymentID;
  assert(!prodigyNametagSourceBaselineCommandSameOperation(baseline, changedStoreQuery));
  baselineEnvelope.command = baseline;
  baselineEnvelope.direction = ProdigyNametagSourceBaselineDirection::execute;
  baselineEnvelope.receipt = {};
  assert(prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  baselineEnvelope.receipt = baselineReceipt;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  baselineEnvelope.receipt = {};
  baselineEnvelope.command.action = ProdigyNametagSourceBaselineAction::query;
  assert(!prodigyNametagSourceBaselineEnvelopeValid(baselineEnvelope));
  MothershipNametagSourceBaselineIntent baselineIntent = {}; baselineIntent.ewrClusterName.assign("task-ewr"_ctv); baselineIntent.deadlineSeconds = 60;
  baselineIntent.command = baseline; MothershipNametagSourceBaselineIntent recordedBaselineIntent = {};
  assert(!registry->persistNametagSourceBaselineIntent(baselineIntent, recordedBaselineIntent, resumed, &failure));
  writeHistoricalFixture("nametag_source_baseline_intents"_ctv, String{}, baseline.operationUUID, baselineIntent);
  assert(registry->persistNametagSourceBaselineIntent(baselineIntent, recordedBaselineIntent, resumed, &failure) && resumed);
  auto replayConflict = baselineIntent; replayConflict.command.deadlineAtMilliseconds++;
  assert(!registry->persistNametagSourceBaselineIntent(replayConflict, recordedBaselineIntent, resumed, &failure));
  MothershipNametagSourceBaselineRecord baselineRecord = {};
  baselineRecord.command = baseline; baselineRecord.receipt = baselineReceipt;
  MothershipNametagSourceBaselineRecord recordedBaseline = {};
  assert(registry->recordNametagSourceBaseline(baselineRecord, recordedBaseline, resumed, &failure) && !resumed);
  assert(registry->recordNametagSourceBaseline(baselineRecord, recordedBaseline, resumed, &failure) && resumed);
  baselineRecord.receipt.canonicalReadbackDigest = digest('e');
  assert(!registry->recordNametagSourceBaseline(baselineRecord, recordedBaseline, resumed, &failure));
  registry.reset();
  {
    MothershipClusterRegistry reopened(path);
    MothershipNametagSourceBaselineRecord reopenedBaseline = {}; bool baselineFound = false;
    assert(reopened.loadNametagSourceBaseline(baseline.operationUUID, reopenedBaseline, baselineFound, &failure) && baselineFound);
    assert(reopenedBaseline.receipt.canonicalReadbackDigest == baselineReceipt.canonicalReadbackDigest);
  }
  std::filesystem::remove_all(root);
}

int main(int argc, char **argv)
{
  if ((argc == 2 || argc == 3) && std::string_view(argv[1]) == "--stateful-reseed-only")
    return testStatefulReseedRegistry(argc == 3 ? argv[2] : nullptr);
  nametagCanonicalDeploymentPlans();
  testSourceBaseline();
  std::puts("PASS: nametag source baseline");
  return 0;
}
