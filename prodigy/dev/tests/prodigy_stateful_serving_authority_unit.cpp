#include <prodigy/stateful.serving.authority.h>
#include <prodigy/stateful.local.topology.handoff.h>
#include <cstdio>
#include <cstdlib>

static unsigned failures = 0;
static void check(bool value, const char *name)
{
  if (!value) { std::fprintf(stderr, "FAIL: %s\n", name); ++failures; }
}

static Vector<BrainReplicatedContainerRuntimeState> cohort(StatefulWorkerTopologyUpgradePhase phase, bool allMasters = false)
{
  Vector<BrainReplicatedContainerRuntimeState> states;
  const bool steady = phase == StatefulWorkerTopologyUpgradePhase::none;
  const bool blue = phase == StatefulWorkerTopologyUpgradePhase::blueDraining;
  for (unsigned index = 0; index < (steady ? 3u : 6u); ++index)
  {
    const bool source = index >= 3;
    BrainReplicatedContainerRuntimeState state = {};
    state.machineUUID = 100 + index;
    auto& plan = state.plan;
    plan.uuid = 10 + index;
    plan.config.applicationID = 7;
    plan.config.versionID = 9;
    plan.config.type = ApplicationType::stateful;
    plan.config.nLogicalCores = source ? 2 : 4;
    plan.isStateful = true;
    plan.statefulMeshRoles.client = 99;
    auto& topology = plan.statefulTopology;
    topology.operationID = steady ? 0 : 77;
    topology.topologyEpoch = source ? 11 : 22;
    topology.sourceEpoch = steady ? 22 : 11;
    topology.targetEpoch = 22;
    topology.workerCount = source ? 2 : 4;
    topology.servingMode = steady ? StatefulTopologyServingMode::serve :
        (source ? (blue ? StatefulTopologyServingMode::drainOnly : StatefulTopologyServingMode::serve) :
                  (blue ? StatefulTopologyServingMode::serve : StatefulTopologyServingMode::catchupOnly));
    topology.bridgeMode = steady ? StatefulTopologyBridgeMode::none :
        (blue ? StatefulTopologyBridgeMode::targetToSource : StatefulTopologyBridgeMode::sourceToTarget);
    const bool serving = topology.servingMode == StatefulTopologyServingMode::serve;
    if (serving && (allMasters || index % 3 == 0))
      plan.advertisements.emplace(99, Advertisement(99, ContainerState::healthy, ContainerState::destroying, 1234 + index));
    states.push_back(std::move(state));
  }
  return states;
}

static ProdigyStatefulServingAuthority authorityFor(const Vector<BrainReplicatedContainerRuntimeState>& states,
    StatefulWorkerTopologyUpgradePhase phase, bool allMasters = false)
{
  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = states[0].plan.config.deploymentID();
  authority.applicationID = 7;
  authority.operationID = 77;
  authority.revision = 10;
  authority.phase = phase;
  authority.sourceEpoch = 11;
  authority.targetEpoch = 22;
  authority.targetConfig = states[0].plan.config;
  authority.allMasters = allMasters;
  for (const auto& state : states)
  {
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = state.plan.uuid;
    member.machineUUID = state.machineUUID;
    member.shardGroup = state.plan.shardGroup;
    member.isSource = state.plan.statefulTopology.topologyEpoch == 11;
    member.advertiseClient = state.plan.advertisements.contains(99);
    check(prodigyStatefulServingRuntimeDigest(state, member.planSHA256), "construct member digest");
    authority.members.push_back(std::move(member));
  }
  return authority;
}

// The retired cross-cluster data-authority slots stay reserved. Encodings
// that name them, with or without their former tails, must not decode.
static void testRetiredDataAuthorityFailsClosed()
{
  ProdigyStatefulServingAuthority authority;
  authority.deploymentID = 1; authority.applicationID = 3; authority.revision = 1;
  authority.phase = StatefulWorkerTopologyUpgradePhase::reserved3;
  authority.targetConfig.applicationID = 3;
  String encoded; BitseryEngine::serialize(encoded, authority);
  ProdigyStatefulServingAuthority decodedAuthority;
  check(!BitseryEngine::deserializeSafe(encoded, decodedAuthority), "retired serving phase fails closed");
  encoded.clear(); authority.phase = StatefulWorkerTopologyUpgradePhase::none;
  BitseryEngine::serialize(encoded, authority);
  check(BitseryEngine::deserializeSafe(encoded, decodedAuthority), "steady serving phase still decodes");

  StatefulTopology topology;
  topology.shardGroup = 1; topology.topologyEpoch = 2; topology.workerCount = 2;
  topology.servingMode = StatefulTopologyServingMode::reserved4;
  encoded.clear(); BitseryEngine::serialize(encoded, topology);
  StatefulTopology decodedTopology;
  check(!BitseryEngine::deserializeSafe(encoded, decodedTopology), "retired serving mode fails closed");
  ContainerPlan plan; plan.statefulTopology = topology;
  encoded.clear(); BitseryEngine::serialize(encoded, plan);
  ContainerPlan decodedPlan;
  check(!BitseryEngine::deserializeSafe(encoded, decodedPlan), "plan carrying retired serving mode fails closed");
  topology.servingMode = StatefulTopologyServingMode::serve;
  encoded.clear(); BitseryEngine::serialize(encoded, topology);
  check(BitseryEngine::deserializeSafe(encoded, decodedTopology) &&
      decodedTopology.servingMode == StatefulTopologyServingMode::serve, "serving mode still decodes");
  plan.statefulTopology = topology;
  encoded.clear(); BitseryEngine::serialize(encoded, plan);
  check(BitseryEngine::deserializeSafe(encoded, decodedPlan), "plan carrying serving mode still decodes");
}

struct LegacyBridgeWire {
  uint64_t roles[6] = {1, 2, 3, 4, 5, 0x1122334455667788ULL};
  uint64_t operationID = 19;
  uint32_t shardGroup = 7;
  uint32_t topologyEpoch = 11;
  uint32_t workerCount = 2;
  uint8_t servingMode = 2;
  uint32_t sourceEpoch = 11;
  uint32_t targetEpoch = 17;
  uint8_t bridgeMode = 1;
  uint64_t sentinel = 0xFEDCBA9876543210ULL;
};

template <typename S>
static void serialize(S&& s, LegacyBridgeWire& v)
{
  for (auto& role : v.roles) s.value8b(role);
  s.value8b(v.operationID);
  s.value4b(v.shardGroup);
  s.value4b(v.topologyEpoch);
  s.value4b(v.workerCount);
  s.value1b(v.servingMode);
  s.value4b(v.sourceEpoch);
  s.value4b(v.targetEpoch);
  s.value1b(v.bridgeMode);
  s.value8b(v.sentinel);
}

struct CurrentBridgeWire {
  StatefulMeshRoles roles;
  StatefulTopology topology;
  uint64_t sentinel = 0;
};

template <typename S>
static void serialize(S&& s, CurrentBridgeWire& v)
{
  s.object(v.roles);
  s.object(v.topology);
  s.value8b(v.sentinel);
}

static void testBridgeWireAndSteadyNormalization()
{
  LegacyBridgeWire legacy;
  for (uint8_t mode = 0; mode <= 3; ++mode)
  {
    legacy.bridgeMode = mode;
    CurrentBridgeWire current;
    String before, after;
    check(BitseryEngine::serialize(before, legacy) && BitseryEngine::deserializeSafe(before, current),
          "legacy bridge frame decodes");
    check(current.roles.topologyBridge == legacy.roles[5] && uint8_t(current.topology.bridgeMode) == mode &&
          current.sentinel == legacy.sentinel, "both bridge slots retain values and following byte offsets");
    check(BitseryEngine::serialize(after, current) && before == after, "historical bridge bytes round trip exactly");
  }

  legacy.bridgeMode = 4;
  CurrentBridgeWire bad;
  String invalid;
  check(BitseryEngine::serialize(invalid, legacy) && !BitseryEngine::deserializeSafe(invalid, bad),
        "unknown bridge mode cannot be recovered as idle");

  auto states = cohort(StatefulWorkerTopologyUpgradePhase::none);
  const uint64_t bridge = MeshServices::constrainPrefixToGroup(
      prodigyDefaultStatefulTopologyBridgePrefix(states[0].plan.config.applicationID), states[0].plan.shardGroup);
  states[0].plan.statefulMeshRoles.topologyBridge = bridge;
  auto authority = authorityFor(states, StatefulWorkerTopologyUpgradePhase::none);
  const auto historical = authority;
  const auto historicalStates = states;
  check(prodigyValidateStatefulServingAuthority(historical, historicalStates, 10), "historical member digest validates");
  auto blockedAuthority = authority;
  auto blockedStates = states;
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(blockedAuthority, blockedStates, false, true, true) &&
        blockedStates[0].plan.statefulMeshRoles.topologyBridge == bridge,
        "historical validation is required before bridge normalization");
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(blockedAuthority, blockedStates, true, true, false) &&
        blockedStates[0].plan.statefulMeshRoles.topologyBridge == bridge,
        "replacement materialization is required before bridge normalization");
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(blockedAuthority, blockedStates, true, false, true) &&
        blockedStates[0].plan.statefulMeshRoles.topologyBridge == bridge,
        "a mixed-capability peer cohort cannot normalize bridge slots");

  ++authority.revision;
  check(prodigyNormalizeSteadyStatefulBridgeSlots(authority, states, true, true, true) &&
        states[0].plan.statefulMeshRoles.topologyBridge == 0 &&
        authority.members[0].planSHA256 != historical.members[0].planSHA256 &&
        prodigyValidateStatefulServingAuthority(authority, states, 11), "new revision seals canonical idle bridge slot");
  check(prodigyValidateStatefulServingAuthority(historical, historicalStates, 10) &&
        !prodigyValidateStatefulServingAuthority(historical, states, 11), "normalization preserves historical lineage");
  const auto canonical = authority;
  check(prodigyNormalizeSteadyStatefulBridgeSlots(authority, states, true, true, true) && authority == canonical,
        "steady normalization is idempotent");

  auto stale = historicalStates;
  stale[0].plan.subscriptionPairings.emplace(bridge, uint128_t(11), uint128_t(12), bridge, uint16_t(1234));
  auto staleAuthority = authorityFor(stale, StatefulWorkerTopologyUpgradePhase::none);
  check(!prodigyNormalizeSteadyStatefulBridgeSlots(staleAuthority, stale, true, true, true) &&
        stale[0].plan.statefulMeshRoles.topologyBridge == bridge, "live pairing must be reconciled before normalization");

  auto active = cohort(StatefulWorkerTopologyUpgradePhase::greenBootstrap);
  active[0].plan.statefulMeshRoles.topologyBridge = bridge;
  auto activeAuthority = authorityFor(active, StatefulWorkerTopologyUpgradePhase::greenBootstrap);
  check(prodigyNormalizeSteadyStatefulBridgeSlots(activeAuthority, active, false, false, false) &&
        active[0].plan.statefulMeshRoles.topologyBridge == bridge &&
        active[0].plan.statefulTopology.bridgeMode == StatefulTopologyBridgeMode::sourceToTarget,
        "active legacy operation retains bridge and direction for recovery");
}

static void testNativeSiblingServingPackage()
{
  for (const auto phase : {StatefulWorkerTopologyUpgradePhase::greenBootstrap,
                            StatefulWorkerTopologyUpgradePhase::blueDraining}) {
    auto states = cohort(phase);
    for (auto& state : states) {
      state.plan.config.applicationID = 4;
      state.plan.statefulTopology.bridgeMode = StatefulTopologyBridgeMode::none;
    }
    auto authority = authorityFor(states, phase);
    authority.applicationID = 4;
    Vector<ProdigyLocalTopologySiblingReplayMarker> markers = {
        {authority.deploymentID, authority.operationID, authority.sourceEpoch, authority.targetEpoch}};
    check(prodigyValidateStatefulServingAuthorities({authority}, states, 10, markers),
          "native cohort survives snapshot validation with exact operation marker");
    check(!prodigyValidateStatefulServingAuthorities({authority}, states, 10),
          "legacy authority cannot authorize a bridgeless active cohort");
    ++markers[0].operationID;
    check(!prodigyValidateStatefulServingAuthorities({authority}, states, 10, markers),
          "previous operation cannot authorize the next native cohort");
    --markers[0].operationID;
    ++markers[0].targetEpoch;
    check(!prodigyValidateStatefulServingAuthorities({authority}, states, 10, markers),
          "previous epoch cannot authorize the next native cohort");
    --markers[0].targetEpoch;
    states.back().plan.statefulTopology.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
    authority = authorityFor(states, phase);
    authority.applicationID = 4;
    check(!prodigyValidateStatefulServingAuthorities({authority}, states, 10, markers),
          "native cohort rejects a remaining legacy bridge member");
  }
}
static void testLocalTopologyHandoffLaunchPlanForwarding()
{
  StatefulLocalTopologyHandoffAuthority authority = {};
  authority.operationUUID = 77;
  authority.sourceTopologyEpoch = 11;
  authority.targetTopologyEpoch = 12;
  authority.phase = StatefulLocalTopologyHandoffPhase::sourceFenceRequested;

  StatefulTopology steadySource = {};
  steadySource.operationID = 0;
  steadySource.topologyEpoch = 11;
  steadySource.sourceEpoch = 11;
  steadySource.targetEpoch = 11;
  steadySource.servingMode = StatefulTopologyServingMode::serve;
  steadySource.bridgeMode = StatefulTopologyBridgeMode::none;
  check(prodigyStatefulLocalTopologyHandoffPlanMayForwardRequest(
            steadySource, authority, StatefulLocalTopologyHandoffMemberRole::source),
        "steady operation-zero source can reach HSE lineage admission");

  auto target = steadySource;
  target.topologyEpoch = target.sourceEpoch = target.targetEpoch = authority.targetTopologyEpoch;
  check(!prodigyStatefulLocalTopologyHandoffPlanMayForwardRequest(
            target, authority, StatefulLocalTopologyHandoffMemberRole::target),
        "target retains exact operation requirement");

  auto legacyBridge = steadySource;
  legacyBridge.bridgeMode = StatefulTopologyBridgeMode::sourceToTarget;
  check(!prodigyStatefulLocalTopologyHandoffPlanMayForwardRequest(
            legacyBridge, authority, StatefulLocalTopologyHandoffMemberRole::source),
        "legacy bridge cannot use operation-zero forwarding");

  authority.phase = StatefulLocalTopologyHandoffPhase::sourceFenced;
  check(!prodigyStatefulLocalTopologyHandoffPlanMayForwardRequest(
            steadySource, authority, StatefulLocalTopologyHandoffMemberRole::source),
        "non-request authority cannot use operation-zero forwarding");
  authority.phase = StatefulLocalTopologyHandoffPhase::sourceFenceRequested;

  auto conflictingOperation = steadySource;
  conflictingOperation.operationID = authority.operationUUID + 1;
  check(!prodigyStatefulLocalTopologyHandoffPlanMayForwardRequest(
            conflictingOperation, authority, StatefulLocalTopologyHandoffMemberRole::source),
        "conflicting operation cannot replace authorized fence");

  auto exactOperation = steadySource;
  exactOperation.operationID = authority.operationUUID;
  check(prodigyStatefulLocalTopologyHandoffPlanMayForwardRequest(
            exactOperation, authority, StatefulLocalTopologyHandoffMemberRole::source),
        "matching operation retains ordinary forwarding");
}


int main()
{
  testNativeSiblingServingPackage();
  testLocalTopologyHandoffLaunchPlanForwarding();
  testBridgeWireAndSteadyNormalization();
  {
    StatefulLocalTopologyHandoffAuthority request;
    request.operationUUID = 1;
    request.seedJobUUID = 2;
    request.deploymentID = (uint64_t(3) << 48) | 4;
    request.authorityRevision = 10;
    request.nShardGroups = 1;
    request.sourceTopologyEpoch = 7;
    request.targetTopologyEpoch = 8;
    const auto digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv;
    request.seedManifestSHA256.assign(digest);
    for (uint32_t i = 0; i < prodigyStatefulLocalTopologyHandoffMaxMembers; ++i)
    {
      const bool source = i < prodigyStatefulLocalTopologyHandoffCohortSize;
      request.members.push_back({source ? StatefulLocalTopologyHandoffMemberRole::source
                                        : StatefulLocalTopologyHandoffMemberRole::target,
                                 101 + i, 201 + i, 301 + i, source ? 7u : 8u});
    }
    ProdigyMasterAuthorityRuntimeState historical;
    historical.generation = 14;
    String historicalBytes;
    check(BitseryEngine::serialize(historicalBytes, historical), "legacy runtime authority encodes without a handoff");
    auto retained = historical;
    retained.statefulLocalTopologyHandoffs.push_back(request);
    String retainedBytes;
    ProdigyMasterAuthorityRuntimeState recovered;
    check(BitseryEngine::serialize(retainedBytes, retained) &&
          BitseryEngine::deserializeSafe(retainedBytes, recovered) && recovered == retained,
          "replicated authority restores exact handoff phase and member roster");
    check(BitseryEngine::deserializeSafe(historicalBytes, recovered) &&
          recovered == historical && recovered.statefulLocalTopologyHandoffs.empty(),
          "historical authority clears unused handoff storage");
    auto duplicateAuthority = retained;
    duplicateAuthority.statefulLocalTopologyHandoffs.push_back(request);
    String duplicateBytes;
    check(BitseryEngine::serialize(duplicateBytes, duplicateAuthority) &&
          !BitseryEngine::deserializeSafe(duplicateBytes, recovered),
          "one deployment shard cannot retain conflicting handoff authorities");

    Vector<StatefulLocalTopologyHandoffFrame> receipts;
    for (uint32_t i = 0; i < prodigyStatefulLocalTopologyHandoffCohortSize; ++i)
    {
      const auto& member = request.members[i];
      StatefulLocalTopologyHandoffFrame reply;
      reply.authority = request;
      reply.response = reply.accepted = true;
      reply.memberUUID = member.memberUUID;
      reply.containerUUID = member.containerUUID;
      reply.machineUUID = member.machineUUID;
      reply.appliedFrontierSHA256.assign(digest);
      reply.sourceFenceReceiptSHA256.assign(digest);
      receipts.push_back(std::move(reply));
    }
    StatefulLocalTopologyHandoffAuthority fenced;
    check(prodigyStatefulLocalTopologySourceFenceAuthority(request, receipts, fenced) &&
          fenced.previousAuthorityRevision == request.authorityRevision &&
          fenced.authorityRevision == request.authorityRevision + 1 &&
          fenced.terminalFrontierSHA256 == receipts.front().appliedFrontierSHA256,
          "three exact source receipts seal a successor");
    const auto digestInOrder = fenced.sourceFenceReceiptSHA256;
    std::reverse(receipts.begin(), receipts.end());
    check(prodigyStatefulLocalTopologySourceFenceAuthority(request, receipts, fenced) &&
          fenced.sourceFenceReceiptSHA256 == digestInOrder, "receipt arrival order does not change the seal");

    auto duplicate = receipts;
    duplicate[0] = duplicate[1];
    check(!prodigyStatefulLocalTopologySourceFenceAuthority(request, duplicate, fenced),
          "duplicate source cannot stand in for a missing member");
    auto divergent = receipts;
    divergent[0].appliedFrontierSHA256.assign("123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"_ctv);
    check(!prodigyStatefulLocalTopologySourceFenceAuthority(request, divergent, fenced),
          "one divergent source stops advancement");
    check(prodigyStatefulLocalTopologySourceFenceAuthority(request, receipts, fenced),
          "current source-fence receipts remain usable after rejected candidates");
    Vector<StatefulLocalTopologyHandoffFrame> targetReceipts;
    for (uint32_t index = prodigyStatefulLocalTopologyHandoffCohortSize; index < fenced.members.size(); ++index)
    {
      const auto& member = fenced.members[index];
      StatefulLocalTopologyHandoffFrame reply;
      reply.authority = fenced;
      reply.role = member.role;
      reply.response = reply.accepted = true;
      reply.memberUUID = member.memberUUID;
      reply.containerUUID = member.containerUUID;
      reply.machineUUID = member.machineUUID;
      reply.appliedFrontierSHA256 = fenced.terminalFrontierSHA256;
      reply.sourceFenceReceiptSHA256 = fenced.sourceFenceReceiptSHA256;
      reply.seedReceiptSHA256.assign(digest);
      reply.targetStagingReceiptSHA256.assign(digest);
      targetReceipts.push_back(std::move(reply));
    }
    StatefulLocalTopologyHandoffAuthority staged;
    check(prodigyStatefulLocalTopologyTargetAuthority(fenced, targetReceipts, staged) &&
          staged.phase == StatefulLocalTopologyHandoffPhase::targetStaged,
          "every target attests its own seed and staging before the next durable revision");
    auto missingSeed = targetReceipts;
    missingSeed[0].seedReceiptSHA256.clear();
    StatefulLocalTopologyHandoffAuthority rejected;
    check(!prodigyStatefulLocalTopologyTargetAuthority(fenced, missingSeed, rejected),
          "missing target seed proof prevents activation");
    for (auto& receipt : targetReceipts)
    {
      receipt.authority = staged;
      receipt.seedReceiptSHA256.clear();
      receipt.sourceFenceReceiptSHA256.clear();
      receipt.targetStagingReceiptSHA256 = staged.targetStagingReceiptSHA256;
    }
    StatefulLocalTopologyHandoffAuthority active;
    check(prodigyStatefulLocalTopologyTargetAuthority(staged, targetReceipts, active) &&
          active.phase == StatefulLocalTopologyHandoffPhase::targetActivated,
          "exact target-stage acknowledgements admit the activation revision");
    ProdigyStatefulServingAuthority steady;
    steady.phase = StatefulWorkerTopologyUpgradePhase::none;
    steady.deploymentID = active.deploymentID;
    steady.operationID = active.operationUUID;
    steady.sourceEpoch = active.sourceTopologyEpoch;
    steady.targetEpoch = active.targetTopologyEpoch;
    for (const auto& target : active.members) {
      if (target.role != StatefulLocalTopologyHandoffMemberRole::target) continue;
      auto& member = steady.members.emplace_back();
      member.containerUUID = target.containerUUID; member.machineUUID = target.machineUUID; member.shardGroup = active.shardGroup;
    }
    check(prodigyStatefulServingCompletesHandoff(steady, active),
          "terminal cohort retires the first completed handoff before the second upgrade");
    check(!prodigyStatefulServingCompletesHandoff(steady, staged), "incomplete handoff stays fenced");
    ++steady.operationID;
    check(!prodigyStatefulServingCompletesHandoff(steady, active), "unrelated operation cannot release an old handoff");
    --steady.operationID; ++steady.members.front().machineUUID;
    check(!prodigyStatefulServingCompletesHandoff(steady, active), "replacement incarnation cannot release a handoff");
    targetReceipts[0] = targetReceipts[1];
    check(!prodigyStatefulLocalTopologyTargetAuthority(staged, targetReceipts, rejected),
          "one duplicate target activation acknowledgement cannot replace a missing member");

    auto stale = receipts;
    --stale[0].authority.authorityRevision;
    check(!prodigyStatefulLocalTopologySourceFenceAuthority(request, stale, fenced),
          "receipt for a prior authority cannot seal the current fence");
  }

  testRetiredDataAuthorityFailsClosed();
  const auto steadyPhase = StatefulWorkerTopologyUpgradePhase::none;
  const auto bluePhase = StatefulWorkerTopologyUpgradePhase::blueDraining;
  const auto greenPhase = StatefulWorkerTopologyUpgradePhase::greenBootstrap;
  for (auto phase : {steadyPhase, bluePhase, greenPhase})
  {
    for (bool allMasters : {false, true})
    {
      auto states = cohort(phase, allMasters);
      auto authority = authorityFor(states, phase, allMasters);
      check(prodigyValidateStatefulServingAuthority(authority, states, 10), "valid phase and client cohort");
      auto missing = states; missing.pop_back();
      check(!prodigyValidateStatefulServingAuthority(authority, missing, 10), "missing payload rejects");
      auto duplicate = states; duplicate[1] = duplicate[0];
      check(!prodigyValidateStatefulServingAuthority(authority, duplicate, 10), "duplicate payload rejects");
      auto future = authority; future.revision = 11;
      check(!prodigyValidateStatefulServingAuthority(future, states, 10), "uncommitted revision rejects");
      auto reordered = authority; std::swap(reordered.members[0], reordered.members[1]);
      check(!prodigyValidateStatefulServingAuthority(reordered, states, 10), "noncanonical members reject");
      auto wrongMachine = states; wrongMachine[0].machineUUID += 1;
      check(!prodigyValidateStatefulServingAuthority(authority, wrongMachine, 10), "machine identity change rejects");
      auto wrongConfig = states; wrongConfig[0].plan.config.memoryMB += 1;
      auto wrongConfigAuthority = authorityFor(wrongConfig, phase, allMasters);
      wrongConfigAuthority.targetConfig = authority.targetConfig;
      check(!prodigyValidateStatefulServingAuthority(wrongConfigAuthority, wrongConfig, 10), "rehashing cannot rebind target config");
      auto wrongMode = states;
      wrongMode[0].plan.statefulTopology.servingMode = phase == greenPhase
          ? StatefulTopologyServingMode::serve : StatefulTopologyServingMode::catchupOnly;
      check(!prodigyValidateStatefulServingAuthority(authorityFor(wrongMode, phase, allMasters), wrongMode, 10),
            "rehashing cannot authorize contradictory serving mode");
      auto wrongBridge = states;
      wrongBridge[0].plan.statefulTopology.bridgeMode = phase == bluePhase
          ? StatefulTopologyBridgeMode::sourceToTarget : StatefulTopologyBridgeMode::targetToSource;
      check(!prodigyValidateStatefulServingAuthority(authorityFor(wrongBridge, phase, allMasters), wrongBridge, 10),
            "rehashing cannot authorize contradictory bridge mode");
    }
  }

  auto sourceOnly = cohort(greenPhase);
  sourceOnly.erase(sourceOnly.begin(), sourceOnly.begin() + 3);
  auto initialGreen = authorityFor(sourceOnly, greenPhase);
  initialGreen.targetConfig = cohort(greenPhase)[0].plan.config;
  check(prodigyValidateStatefulServingAuthority(initialGreen, sourceOnly, 10),
        "initial green binds all source plans before target creation");
  for (unsigned targetCount = 1; targetCount <= 3; ++targetCount)
  {
    auto admittedGreen = cohort(greenPhase);
    admittedGreen.erase(admittedGreen.begin() + targetCount, admittedGreen.begin() + 3);
    auto admittedAuthority = authorityFor(admittedGreen, greenPhase);
    check(prodigyValidateStatefulServingAuthority(admittedAuthority, admittedGreen, 10),
          "green admits each exact nonserving target before serial launch");
    auto earlyClient = admittedGreen;
    earlyClient[0].plan.advertisements.emplace(99,
        Advertisement(99, ContainerState::healthy, ContainerState::destroying, 1234));
    check(!prodigyValidateStatefulServingAuthority(authorityFor(earlyClient, greenPhase), earlyClient, 10),
          "partial green admission never grants target client authority");
    if (targetCount < 3)
    {
      auto incompleteBlue = cohort(bluePhase);
      incompleteBlue.erase(incompleteBlue.begin() + targetCount, incompleteBlue.begin() + 3);
      check(!prodigyValidateStatefulServingAuthority(authorityFor(incompleteBlue, bluePhase), incompleteBlue, 10),
            "blue cutover still requires the complete target cohort");
    }
  }

  auto states = cohort(steadyPhase);
  auto first = states[0];
  first.plan.config.capabilities.insert(3); first.plan.config.capabilities.insert(1);
  first.plan.subscriptions.emplace(2, Subscription(2, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  first.plan.subscriptions.emplace(1, Subscription(1, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  first.plan.hasCredentialBundle = true;
  first.plan.credentialBundle.apiCredentials.push_back({});
  first.plan.credentialBundle.apiCredentials[0].metadata.emplace("b"_ctv, "2"_ctv);
  first.plan.credentialBundle.apiCredentials[0].metadata.emplace("a"_ctv, "1"_ctv);
  first.plan.subscriptionPairings.emplace(2, uint128_t(200), uint128_t(300), uint64_t(2), uint16_t(400));
  first.plan.subscriptionPairings.emplace(1, uint128_t(201), uint128_t(301), uint64_t(1), uint16_t(401));
  auto second = first;
  second.plan.config.capabilities.clear(); second.plan.config.capabilities.insert(1); second.plan.config.capabilities.insert(3);
  second.plan.subscriptions.clear();
  second.plan.subscriptions.emplace(1, first.plan.subscriptions.at(1)); second.plan.subscriptions.emplace(2, first.plan.subscriptions.at(2));
  second.plan.credentialBundle.apiCredentials[0].metadata.clear();
  second.plan.credentialBundle.apiCredentials[0].metadata.emplace("a"_ctv, "1"_ctv);
  second.plan.credentialBundle.apiCredentials[0].metadata.emplace("b"_ctv, "2"_ctv);
  second.plan.subscriptionPairings.clear();
  second.plan.subscriptionPairings.emplace(1, uint128_t(201), uint128_t(301), uint64_t(1), uint16_t(401));
  second.plan.subscriptionPairings.emplace(2, uint128_t(200), uint128_t(300), uint64_t(2), uint16_t(400));
  String firstDigest, secondDigest;
  check(prodigyStatefulServingRuntimeDigest(first, firstDigest) && prodigyStatefulServingRuntimeDigest(second, secondDigest) &&
        firstDigest.equals(secondDigest), "hash insertion order cannot change plan identity");
  {
    auto source = first;
    source.plan.statefulMeshRoles.seeding = 12;
    auto beforePair = source;
    source.plan.advertisementPairings.emplace(12, uint128_t(330), uint128_t(430), uint64_t(12));
    source.plan.advertisementPairings.emplace(11, uint128_t(331), uint128_t(431), uint64_t(11));
    source.plan.subscriptionPairings.emplace(11, uint128_t(332), uint128_t(432), uint64_t(11), uint16_t(499));
    String initial, withSeedPeer;
    check(prodigyStatefulSourceCutIncarnationDigest(beforePair, initial) &&
          prodigyStatefulSourceCutIncarnationDigest(source, withSeedPeer) && initial == withSeedPeer,
          "live sibling and seed pairings preserve the source cut");
    ++source.machineUUID;
    check(prodigyStatefulSourceCutIncarnationDigest(source, withSeedPeer) && initial != withSeedPeer,
          "moving the donor changes the source cut incarnation");
  }
  second.plan.subscriptionPairings.clear();
  check(prodigyStatefulServingRuntimeDigest(second, secondDigest) && !firstDigest.equals(secondDigest), "pairing secrets are bound");
  String wire; BrainReplicatedContainerRuntimeState recovered = {};
  BitseryEngine::serialize(wire, first);
  check(BitseryEngine::deserializeSafe(wire, recovered) && prodigyStatefulServingRuntimeDigest(recovered, secondDigest) &&
        firstDigest.equals(secondDigest), "production codec roundtrip retains canonical digest");

  auto authority = authorityFor(states, steadyPhase);
  ProdigyMasterAuthorityRuntimeState runtime = {}, runtimeRoundtrip = {};
  runtime.generation = 10; runtime.statefulServingAuthorities.push_back(authority);
  BitseryEngine::serialize(wire, runtime);
  check(BitseryEngine::deserializeSafe(wire, runtimeRoundtrip) && runtimeRoundtrip == runtime, "v7 descriptor framing without placement policies");
  ProdigyPersistentMasterAuthorityPackage package = {}, packageRoundtrip = {};
  package.runtimeState = runtime; package.servingRuntimeStates = states;
  BitseryEngine::serialize(wire, package);
  check(BitseryEngine::deserializeSafe(wire, packageRoundtrip) &&
        prodigyValidateStatefulServingAuthorities(packageRoundtrip.runtimeState.statefulServingAuthorities,
            packageRoundtrip.servingRuntimeStates, 10), "v7 package retains complete private plans");
  ProdigyMasterAuthorityRuntimeState legacy = {}, legacyRoundtrip = {};
  BitseryEngine::serialize(wire, legacy);
  check(BitseryEngine::deserializeSafe(wire, legacyRoundtrip) && legacyRoundtrip == legacy, "empty legacy framing unchanged");
  std::fprintf(stderr, "%s: %u failures\n", failures ? "FAIL" : "PASS", failures);
  return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
