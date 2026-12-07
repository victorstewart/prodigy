#pragma once

// Durable Mothership record for read-only Hot retained handoff preparation.
// Brains keep ownership of deployment, permission, and retirement state; this
// record binds the exact discovery Mothership observed from them.

#include <prodigy/hot.retained.control.h>
#include <prodigy/persistent.codec.h>
#include <prodigy/stateful.serving.authority.h>

// Operator input for read-only Hot preparation. Process and store observations
// are obtained separately from the authenticated Brain and Neuron streams.
class MothershipHotRetainedPreparationRequest {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t operationUUID = 0;
  uint128_t clusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  String successorDeploymentPlan;
  String successorPlanSHA256;
  String successorArtifactSHA256;
  uint64_t successorArtifactBytes = 0;
};

template <typename S>
static void serialize(S&& serializer, MothershipHotRetainedPreparationRequest& value)
{
  serializer.value4b(value.protocolVersion); serializer.value16b(value.operationUUID);
  serializer.value16b(value.clusterUUID); serializer.value8b(value.sourceDeploymentID);
  serializer.text1b(value.successorDeploymentPlan, 1024 * 1024);
  serializer.text1b(value.successorPlanSHA256, 64); serializer.text1b(value.successorArtifactSHA256, 64);
  serializer.value8b(value.successorArtifactBytes);
}

static inline bool mothershipHotRetainedPreparationRequestValid(const MothershipHotRetainedPreparationRequest& request)
{
  DeploymentPlan plan;
  return request.protocolVersion == MothershipHotRetainedPreparationRequest::version && request.operationUUID != 0 &&
      request.clusterUUID != 0 && (request.sourceDeploymentID >> 48) == 3 &&
      prodigyIsSHA256HexDigest(request.successorPlanSHA256) && prodigyIsSHA256HexDigest(request.successorArtifactSHA256) &&
      request.successorArtifactBytes && BitseryEngine::deserializeSafe(request.successorDeploymentPlan, plan) &&
      plan.config.deploymentID() != request.sourceDeploymentID &&
      prodigyHotRetainedDiscoveryPlanMatches(request.successorDeploymentPlan, plan.config.deploymentID(),
          request.successorPlanSHA256, request.successorArtifactSHA256, request.successorArtifactBytes);
}

class MothershipHotRetainedPreparationRecord {
public:
  static constexpr uint32_t requestOnlyVersion = 1;
  static constexpr uint32_t version = 2;
  uint32_t protocolVersion = version;
  String requestSHA256;
  MothershipHotRetainedPreparationRequest request;
  String sourceDeploymentPlan;
  ProdigyHotRetainedHandoffOperation discovery;
  String discoverySHA256;
};

template <typename S>
static void serialize(S&& serializer, MothershipHotRetainedPreparationRecord& value)
{
  serializer.value4b(value.protocolVersion); serializer.text1b(value.requestSHA256, 64); serializer.object(value.request);
  if (value.protocolVersion == MothershipHotRetainedPreparationRecord::version) {
    serializer.text1b(value.sourceDeploymentPlan, 1024 * 1024);
    serializer.object(value.discovery);
    serializer.text1b(value.discoverySHA256, 64);
  }
}

static inline bool mothershipHotRetainedPreparationDigest(const MothershipHotRetainedPreparationRecord& record, String& digest)
{
  auto copy = record;
  copy.discoverySHA256.clear();
  String bytes;
  return BitseryEngine::serialize(bytes, copy) && prodigyComputeSHA256Hex(bytes, digest);
}

static inline bool mothershipHotRetainedPreparationRecordValid(
    const MothershipHotRetainedPreparationRecord& record, bool allowRequestOnly = false)
{
  auto request = record.request;
  String bytes, digest;
  if (!mothershipHotRetainedPreparationRequestValid(request) || !BitseryEngine::serialize(bytes, request) ||
      !prodigyComputeSHA256Hex(bytes, digest) || digest != record.requestSHA256) return false;
  if (record.protocolVersion == MothershipHotRetainedPreparationRecord::requestOnlyVersion) return allowRequestOnly;
  if (record.protocolVersion != MothershipHotRetainedPreparationRecord::version) return false;
  const auto& discovery = record.discovery;
  const auto& scope = discovery.handoff;
  DeploymentPlan successor;
  return discovery.protocolVersion == ProdigyHotRetainedHandoffOperation::version && discovery.query &&
      discovery.response && discovery.accepted && discovery.failure.empty() && discovery.successorDeploymentPlan.empty() &&
      discovery.operationUUID == request.operationUUID && scope.operationUUID == request.operationUUID &&
      scope.clusterUUID == request.clusterUUID && scope.sourceDeploymentID == request.sourceDeploymentID &&
      scope.successorPlanSHA256 == request.successorPlanSHA256 && scope.successorArtifactSHA256 == request.successorArtifactSHA256 &&
      scope.successorArtifactBytes == request.successorArtifactBytes &&
      BitseryEngine::deserializeSafe(request.successorDeploymentPlan, successor) &&
      scope.successorDeploymentID == successor.config.deploymentID() &&
      discovery.discoveryAttempt && discovery.expectedAuthorityGeneration && discovery.expectedMasterUUID &&
      discovery.expectedMasterBootNs > 0 &&
      std::all_of(discovery.sourceStreamGenerations.begin(), discovery.sourceStreamGenerations.end(), [](auto value) { return value != 0; }) &&
      prodigyHotRetainedDiscoveryScopeValid(scope, true) &&
      prodigyHotRetainedDiscoveryPlanMatches(record.sourceDeploymentPlan, scope.sourceDeploymentID, scope.sourcePlanSHA256,
          scope.sourceArtifactSHA256, scope.sourceArtifactBytes) &&
      mothershipHotRetainedPreparationDigest(record, digest) && digest == record.discoverySHA256;
}

static inline bool mothershipProjectHotRetainedDiscovery(const MothershipHotRetainedPreparationRequest& request,
    const DeploymentIdentityReport& source, uint64_t attempt, ProdigyHotRetainedHandoffOperation& discovery)
{
  discovery = {};
  DeploymentPlan successor;
  if (!mothershipHotRetainedPreparationRequestValid(request) || !attempt ||
      !BitseryEngine::deserializeSafe(request.successorDeploymentPlan, successor) ||
      !prodigyDeploymentIdentityReportVersionSupported(source.version, 7) || !source.found || !source.live ||
      source.applicationID != 3 || !source.isStateful || source.useHostNetworkNamespace ||
      source.deploymentID != request.sourceDeploymentID || source.clusterUUID != request.clusterUUID ||
      !source.authorityGeneration || !source.masterUUID || source.masterBootNs <= 0 ||
      !source.statefulCohortReady || !source.statefulCohortFailure.empty() || source.selectedShardGroup != 0 ||
      source.nShardGroups != 1 || source.statefulCohort.size() != 3 || source.statefulCohortRuntimeStates.size() != 3 ||
      !prodigyHotRetainedDiscoveryPlanMatches(source.normalizedDeploymentPlan, source.deploymentID, source.canonicalPlanSHA256,
          source.containerBlobSHA256, source.containerBlobBytes)) return false;
  discovery.operationUUID = request.operationUUID;
  discovery.discoveryAttempt = attempt;
  discovery.expectedAuthorityGeneration = source.authorityGeneration;
  discovery.expectedMasterUUID = source.masterUUID;
  discovery.expectedMasterBootNs = source.masterBootNs;
  discovery.successorDeploymentPlan = request.successorDeploymentPlan;
  auto& scope = discovery.handoff;
  scope.operationUUID = request.operationUUID;
  scope.clusterUUID = source.clusterUUID;
  scope.sourceDeploymentID = source.deploymentID;
  scope.sourcePlanSHA256 = source.canonicalPlanSHA256;
  scope.sourceArtifactSHA256 = source.containerBlobSHA256;
  scope.sourceArtifactBytes = source.containerBlobBytes;
  scope.successorDeploymentID = successor.config.deploymentID();
  scope.successorPlanSHA256 = request.successorPlanSHA256;
  scope.successorArtifactSHA256 = request.successorArtifactSHA256;
  scope.successorArtifactBytes = request.successorArtifactBytes;
  uint32_t writers = 0;
  for (uint32_t i = 0; i < source.statefulCohort.size(); ++i) {
    const auto& member = source.statefulCohort[i];
    BrainReplicatedContainerRuntimeState runtime;
    String digest;
    if (member.shardGroup != 0 || !member.isSource ||
        !BitseryEngine::deserializeSafe(source.statefulCohortRuntimeStates[i], runtime) ||
        runtime.plan.uuid != member.containerUUID || runtime.machineUUID != member.machineUUID ||
        !runtime.plan.isStateful || runtime.plan.config.deploymentID() != source.deploymentID ||
        runtime.plan.shardGroup != 0 || runtime.plan.nShardGroups != 1 ||
        member.advertiseClient != (runtime.plan.statefulMeshRoles.client != 0 &&
            runtime.plan.advertisements.contains(runtime.plan.statefulMeshRoles.client)) ||
        !prodigyStatefulServingRuntimeDigest(runtime, digest) || digest != member.planSHA256) return false;
    writers += member.advertiseClient;
    ProdigyHotRetainedHandoffMember projected;
    projected.sourceContainerUUID = member.containerUUID;
    projected.machineUUID = member.machineUUID;
    projected.runtimePlanSHA256 = member.planSHA256;
    scope.members.push_back(std::move(projected));
  }
  return writers == 1 && prodigyHotRetainedDiscoveryScopeValid(scope, false);
}
