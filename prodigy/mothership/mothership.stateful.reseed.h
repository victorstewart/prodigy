#pragma once

#include <prodigy/types.h>

// The replacement is provisioned by the existing deployment owner. Member
// repair uses one same-cluster seeding donor and therefore carries no route,
// gateway, or cousin-pairing identity.
struct MothershipStatefulReseedIntent {
  ProdigyStatefulStoreReseed stale;
  ProdigyStatefulStoreSourceCut source;
  uint64_t replacementDeploymentID = 0;
  uint128_t replacementContainerUUID = 0;
  String replacementPlanSHA256;
  uint128_t seedRouteUUID = 0;
  uint128_t targetGatewayMachineUUID = 0;
  uint128_t sourceGatewayMachineUUID = 0;
  uint64_t seedGeneration = 0;
  bool operator==(const MothershipStatefulReseedIntent&) const = default;
};

// Mothership journals the current normalized plan before asking Brain to stage
// one member. Brain assigns the UUID and confirms the held runtime.
struct MothershipStatefulReseedStageIntent {
  ProdigyStatefulStoreReseed stale;
  ProdigyStatefulStoreSourceCut source;
  uint64_t replacementDeploymentID = 0;
  String replacementPlan, replacementPlanSHA256;
  uint128_t seedRouteUUID = 0, targetGatewayMachineUUID = 0, sourceGatewayMachineUUID = 0;
  uint64_t seedGeneration = 0;
  bool operator==(const MothershipStatefulReseedStageIntent&) const = default;
};

static inline bool mothershipStatefulReseedUsesLocalDonor(
    const ProdigyStatefulStoreReseed& stale,
    const ProdigyStatefulStoreSourceCut& source)
{
  return stale.targetClusterUUID != 0 && source.sourceClusterUUID == stale.targetClusterUUID;
}

static inline bool mothershipStatefulReseedLocalTransportBindingValid(
    uint128_t route, uint128_t targetGateway, uint128_t sourceGateway)
{
  return !route && !targetGateway && !sourceGateway;
}
template <typename S> static void serialize(S&& s, MothershipStatefulReseedStageIntent& value) {
  s.object(value.stale); s.object(value.source); s.value8b(value.replacementDeploymentID);
  s.text1b(value.replacementPlan, 1024 * 1024); s.text1b(value.replacementPlanSHA256, 64);
  s.value16b(value.seedRouteUUID);
  s.value16b(value.targetGatewayMachineUUID); s.value16b(value.sourceGatewayMachineUUID);
  s.value8b(value.seedGeneration);
}
static inline bool mothershipStatefulReseedStageIntentValid(const MothershipStatefulReseedStageIntent& value) {
  const bool local = mothershipStatefulReseedUsesLocalDonor(value.stale, value.source);
  if (!local || !prodigyStatefulStoreReseedValid(value.stale) || value.stale.response || value.stale.protocolVersion != ProdigyStatefulStoreReseed::version ||
      !prodigyStatefulStoreSourceCutValid(value.source) || value.source.response || value.source.memberRequestUUID ||
      value.source.action != ProdigyStatefulStoreSourceCutAction::prepare ||
      value.source.applicationID != value.stale.applicationID ||
      value.source.storeKind != value.stale.storeKind || value.source.shardGroup != value.stale.shardGroup ||
      value.source.nShardGroups != value.stale.nShardGroups ||
      value.source.sourceDeploymentID != value.stale.targetDeploymentID ||
      value.source.sourceContainerUUID == value.stale.targetContainerUUID ||
      value.replacementDeploymentID != value.stale.targetDeploymentID || value.replacementPlan.empty() ||
      !prodigyIsSHA256HexDigest(value.replacementPlanSHA256) ||
      !mothershipStatefulReseedLocalTransportBindingValid(value.seedRouteUUID,
          value.targetGatewayMachineUUID, value.sourceGatewayMachineUUID) || !value.seedGeneration) return false;
  DeploymentPlan plan; String digest;
  return BitseryEngine::deserializeSafe(value.replacementPlan, plan) &&
      prodigyComputeSHA256Hex(value.replacementPlan, digest) && digest == value.replacementPlanSHA256 &&
      plan.config.deploymentID() == value.replacementDeploymentID && plan.config.applicationID == value.stale.applicationID &&
      plan.isStateful && plan.config.type == ApplicationType::stateful && plan.stateful.writerMode == StatefulWriterMode::allMasters &&
      !plan.useHostNetworkNamespace;
}

struct MothershipStatefulReseedStageRecord {
  MothershipStatefulReseedStageIntent intent;
  uint128_t replacementContainerUUID = 0;
};
template <typename S> static void serialize(S&& s, MothershipStatefulReseedStageRecord& value) {
  s.object(value.intent); s.value16b(value.replacementContainerUUID);
}
static inline bool mothershipStatefulReseedStageRecordValid(const MothershipStatefulReseedStageRecord& value) {
  return value.replacementContainerUUID != value.intent.stale.targetContainerUUID &&
      mothershipStatefulReseedStageIntentValid(value.intent);
}

template <typename S> static void serialize(S&& s, MothershipStatefulReseedIntent& value) {
  s.object(value.stale); s.object(value.source);
  s.value8b(value.replacementDeploymentID); s.value16b(value.replacementContainerUUID);
  s.text1b(value.replacementPlanSHA256, 64); s.value16b(value.seedRouteUUID);
  s.value16b(value.targetGatewayMachineUUID); s.value16b(value.sourceGatewayMachineUUID);
  s.value8b(value.seedGeneration);
}

static inline bool mothershipStatefulReseedIntentValid(const MothershipStatefulReseedIntent& intent) {
  const auto& stale = intent.stale;
  const auto& source = intent.source;
  const bool local = mothershipStatefulReseedUsesLocalDonor(stale, source);
  return local && stale.protocolVersion == ProdigyStatefulStoreReseed::version &&
      prodigyStatefulStoreReseedValid(stale) && !stale.response && !stale.checksBootstrap() && !stale.stagesMember() && !stale.retiresMember() &&
      prodigyStatefulStoreSourceCutValid(source) && !source.response && !source.memberRequestUUID &&
      source.action == ProdigyStatefulStoreSourceCutAction::prepare &&
      source.applicationID == stale.applicationID &&
      source.storeKind == stale.storeKind && source.shardGroup == stale.shardGroup &&
      source.nShardGroups == stale.nShardGroups &&
      source.sourceDeploymentID == stale.targetDeploymentID &&
      source.sourceContainerUUID != stale.targetContainerUUID &&
      uint16_t(intent.replacementDeploymentID >> 48) == stale.applicationID &&
      intent.replacementContainerUUID && intent.replacementContainerUUID != stale.targetContainerUUID &&
      prodigyIsSHA256HexDigest(intent.replacementPlanSHA256) &&
      mothershipStatefulReseedLocalTransportBindingValid(intent.seedRouteUUID,
          intent.targetGatewayMachineUUID, intent.sourceGatewayMachineUUID) && intent.seedGeneration;
}

static inline ProdigyStatefulStoreReseed mothershipStatefulReseedStagingQuery(const MothershipStatefulReseedIntent& intent) {
  auto query = intent.stale;
  query.protocolVersion = query.bootstrapQueryVersion;
  query.targetDeploymentID = intent.replacementDeploymentID;
  query.targetContainerUUID = intent.replacementContainerUUID;
  query.bootstrapSourceClusterUUID = intent.source.sourceClusterUUID;
  query.bootstrapOperationUUID = intent.source.operationUUID;
  query.bootstrapSeedGeneration = intent.seedGeneration;
  return query;
}

// Mothership sends this only after it has durably recorded the exact native
// receipt. It reuses the staged tuple; Brain supplies the matching cached
// receipt and retains the repair authority until Neuron acknowledges the kill.
static inline ProdigyStatefulStoreReseed mothershipStatefulReseedRetirementQuery(
    const MothershipStatefulReseedIntent& intent)
{
  auto query = mothershipStatefulReseedStagingQuery(intent);
  query.protocolVersion = query.memberRetirementVersion;
  query.staged = false;
  query.completed = false;
  return query;
}

struct MothershipStatefulReseedRecord {
  MothershipStatefulReseedIntent intent;
  ProdigyStatefulStoreSourceCut cut = {.protocolVersion = 0};
  bool authorityDispatched = false;
  ProdigyStatefulStoreReceipt receipt = {.protocolVersion = 0};
  bool retirementConfirmed = false;
};

template <typename S> static void serialize(S&& s, MothershipStatefulReseedRecord& value) {
  s.object(value.intent);
  s.object(value.cut);
  s.value1b(value.authorityDispatched);
  s.object(value.receipt);
  s.value1b(value.retirementConfirmed);
}

static inline bool mothershipStatefulReseedAuthority(const MothershipStatefulReseedRecord& record,
                                                     ProdigyStatefulStoreSeedAuthority& authority) {
  const auto& intent = record.intent;
  const auto& cut = record.cut;
  auto request = intent.source;
  request.memberRequestUUID = cut.memberRequestUUID;
  if (!cut.ready || !prodigyStatefulStoreSourceCutResponseMatches(request, cut)) return false;
  authority = {};
  authority.protocolVersion = ProdigyStatefulStoreSeedAuthority::localSourceCutVersion;
  authority.authorityGeneration = authority.seedGeneration = intent.seedGeneration;
  authority.operationUUID = authority.sourceBaselineOperationUUID = request.operationUUID;
  authority.sourceRequestUUID = request.requestUUID;
  authority.sourceMemberRequestUUID = cut.memberRequestUUID;
  authority.targetClusterUUID = intent.stale.targetClusterUUID;
  authority.targetDeploymentID = intent.replacementDeploymentID;
  authority.targetContainerUUID = intent.replacementContainerUUID;
  authority.sourceClusterUUID = request.sourceClusterUUID;
  authority.sourceDeploymentID = request.sourceDeploymentID;
  authority.sourceContainerUUID = request.sourceContainerUUID;
  authority.applicationID = request.applicationID;
  authority.storeKind = request.storeKind;
  authority.shardGroup = request.shardGroup;
  authority.nShardGroups = request.nShardGroups;
  authority.seedRouteUUID = intent.seedRouteUUID;
  authority.cutUUID = cut.cutUUID;
  authority.cutGeneration = cut.cutGeneration;
  authority.sourceCutScope = cut.scope;
  authority.retainUntilMilliseconds = cut.retainUntilMilliseconds;
  authority.fixtureSHA256 = authority.sourceContentWatermarkSHA256 = cut.contentSHA256;
  authority.sourceCatchupWatermarkSHA256 = cut.headsSHA256;
  return prodigyStatefulStoreSeedAuthorityValid(authority);
}

static inline bool mothershipStatefulReseedRecordValid(const MothershipStatefulReseedRecord& value) {
  if (!mothershipStatefulReseedIntentValid(value.intent)) return false;
  if (!value.cut.protocolVersion) return !value.authorityDispatched && !value.receipt.protocolVersion && !value.retirementConfirmed;
  ProdigyStatefulStoreSeedAuthority authority;
  return mothershipStatefulReseedAuthority(value, authority) &&
      (!value.receipt.protocolVersion || (value.authorityDispatched &&
          prodigyStatefulStoreReceiptMatchesSourceCutAuthority(value.receipt, authority))) &&
      (!value.retirementConfirmed || (value.authorityDispatched && value.receipt.protocolVersion));
}
