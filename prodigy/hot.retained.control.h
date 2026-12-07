#pragma once

#include <algorithm>
#include <array>

#include <prodigy/types.h>
#include <prodigy/container.retirement.h>

static constexpr uint64_t ProdigyHotRetainedHandoffCapability = uint64_t(1) << 24;
static constexpr uint64_t ProdigyHotRetainedCancellationCapability = uint64_t(1) << 25;

// Both directions use one typed frame on the authenticated Brain/Neuron stream.
enum class ProdigyHotRetainedMemberAction : uint8_t {
  inspect = 1,
  retainAndStop = 2,
  readback = 3,
  discover = 4,
  artifactReady = 5
};

struct ProdigyHotRetainedMemberControl {
  static constexpr uint32_t version = 0x48524302; // HRC v2
  uint32_t protocolVersion = version;
  ProdigyHotRetainedMemberAction action = ProdigyHotRetainedMemberAction::inspect;
  bool response = false;
  bool ready = false;
  uint64_t challenge = 0;
  uint32_t memberIndex = 0;
  ProdigyHotRetainedHandoff handoff;
  ApplicationConfig successorConfig;
  ProdigyHotRetainedHandoffMemberProof proof;
  String failure;
};

// An admitted Hot successor carries its exact journal proof on the ordinary
// durable spin topic. The magic keeps older NeuronContainerBootstrap frames
// unchanged and makes a missing handoff fail closed at the launch boundary.
struct ProdigyHotRetainedSuccessorBootstrap {
  static constexpr uint32_t version = 0x48524201; // HRB v1
  uint32_t protocolVersion = version;
  NeuronContainerBootstrap bootstrap;
  ProdigyHotRetainedHandoff handoff;
};

template <typename S>
static void serialize(S&& s, ProdigyHotRetainedSuccessorBootstrap& value)
{
  s.value4b(value.protocolVersion);
  if constexpr (requires { s.adapter().error(bitsery::ReaderError::InvalidData); })
  {
    if (value.protocolVersion != ProdigyHotRetainedSuccessorBootstrap::version)
    {
      s.adapter().error(bitsery::ReaderError::InvalidData);
      return;
    }
  }
  s.object(value.bootstrap);
  s.object(value.handoff);
}

template <typename S>
static void serialize(S&& s, ProdigyHotRetainedMemberControl& value)
{
  s.value4b(value.protocolVersion);
  s.value1b(value.action);
  s.value1b(value.response);
  s.value1b(value.ready);
  s.value8b(value.challenge);
  s.value4b(value.memberIndex);
  s.object(value.handoff);
  s.object(value.successorConfig);
  s.object(value.proof);
  s.text1b(value.failure, 1024);
}

struct ProdigyHotRetainedHandoffOperation {
  static constexpr uint32_t statusVersion = 0x48524f02; // HRO v2, status only
  static constexpr uint32_t version = 0x48524f03; // HRO v3, discovery
  static constexpr uint32_t reservationVersion = 0x48524f04;
  static constexpr uint32_t cancellationVersion = 0x48524f05;
  static constexpr uint32_t activationVersion = 0x48524f06;
  static constexpr uint32_t admissionVersion = 0x48524f07;
  static constexpr uint32_t artifactStageVersion = 0x48524f08;
  uint32_t protocolVersion = version;
  bool query = true;
  bool response = false;
  bool accepted = false;
  uint128_t operationUUID = 0;
  uint64_t expectedAuthorityGeneration = 0;
  uint128_t expectedMasterUUID = 0;
  int64_t expectedMasterBootNs = 0;
  ProdigyHotRetainedHandoff handoff;
  // HRO v3 discovers the running predecessor against an exact normalized
  // successor plan. V7 binds successor admission to that same plan. The
  // retirement journal continues to use its own versioned layout.
  String successorDeploymentPlan;
  uint64_t discoveryAttempt = 0;
  std::array<uint64_t, 3> sourceStreamGenerations = {};
  bool cancel = false;
  ProdigyHotRetainedCancellation cancellation;
  String failure;
};

template <typename S>
static void serialize(S&& s, ProdigyHotRetainedHandoffOperation& value)
{
  s.value4b(value.protocolVersion);
  s.value1b(value.query);
  s.value1b(value.response);
  s.value1b(value.accepted);
  s.value16b(value.operationUUID);
  s.value8b(value.expectedAuthorityGeneration);
  s.value16b(value.expectedMasterUUID);
  s.value8b(value.expectedMasterBootNs);
  s.object(value.handoff);
  if (value.protocolVersion == ProdigyHotRetainedHandoffOperation::version ||
      value.protocolVersion == ProdigyHotRetainedHandoffOperation::reservationVersion ||
      value.protocolVersion == ProdigyHotRetainedHandoffOperation::cancellationVersion ||
      value.protocolVersion == ProdigyHotRetainedHandoffOperation::activationVersion ||
      value.protocolVersion == ProdigyHotRetainedHandoffOperation::admissionVersion) {
    s.text1b(value.successorDeploymentPlan, 1024 * 1024);
    s.value8b(value.discoveryAttempt);
    for (auto& generation : value.sourceStreamGenerations) s.value8b(generation);
  }
  if (value.protocolVersion == ProdigyHotRetainedHandoffOperation::cancellationVersion) {
    s.value1b(value.cancel);
    s.object(value.cancellation);
  }
  s.text1b(value.failure, 1024);
}

static inline void prodigyHotRetainedClearSourceObservation(ProdigyHotRetainedHandoffMember& member)
{
  member.sourcePID = member.sourceStartTicks = member.sourceDevice = member.sourceInode = 0;
  member.sourceUID = member.sourceGID = 0;
  member.sourceBootID.clear();
}

static inline bool prodigyHotRetainedSourceObservationValid(const ProdigyHotRetainedHandoffMember& member)
{
  if (!member.sourcePID || !member.sourceStartTicks || !member.sourceDevice || !member.sourceInode ||
      !member.sourceUID || member.sourceUID != member.sourceGID || member.sourceBootID.size() != 36) return false;
  for (uint32_t i = 0; i < 36; ++i) {
    const char c = member.sourceBootID.data()[i];
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (c != '-') return false;
    } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

// The caller has authenticated the Neuron and matched its stream generation
// and challenge. A member may fill only its own observation in the echo.
static inline bool prodigyHotRetainedRecordSourceObservation(const ProdigyHotRetainedHandoff& scope,
    ProdigyHotRetainedMemberControl reply, ProdigyHotRetainedHandoffMember& recorded, String& failure)
{
  if (recorded.sourcePID) {
    failure.assign("Hot discovery received a duplicate Neuron observation"_ctv);
    return false;
  }
  const uint32_t index = reply.memberIndex;
  if (index >= scope.members.size() || reply.handoff.members.size() != scope.members.size()) {
    failure.assign("Hot discovery Neuron replied with the wrong cohort"_ctv);
    return false;
  }
  const auto measured = reply.handoff.members[index];
  prodigyHotRetainedClearSourceObservation(reply.handoff.members[index]);
  if (!scope.sameIdentity(reply.handoff) || !scope.receipt.sameValue(reply.handoff.receipt) ||
      !reply.handoff.memberProofs.empty() || !reply.proof.sameValue(ProdigyHotRetainedHandoffMemberProof{})) {
    failure.assign("Hot discovery Neuron replied with a changed source or target identity"_ctv);
    return false;
  }
  if (!reply.ready || !reply.failure.empty() || !prodigyHotRetainedSourceObservationValid(measured)) {
    failure = reply.failure;
    if (failure.empty()) failure.assign("Hot discovery Neuron could not observe the live process and direct store"_ctv);
    return false;
  }
  recorded = measured;
  return true;
}

static inline bool prodigyHotRetainedDiscoveryScopeValid(const ProdigyHotRetainedHandoff& handoff, bool observed)
{
  if (handoff.protocolVersion != ProdigyHotRetainedHandoff::version || !handoff.operationUUID ||
      !handoff.clusterUUID || (handoff.sourceDeploymentID >> 48) != 3 || (handoff.successorDeploymentID >> 48) != 3 ||
      handoff.sourceDeploymentID == handoff.successorDeploymentID || handoff.members.size() != 3 ||
      !prodigyIsSHA256HexDigest(handoff.sourcePlanSHA256) || !prodigyIsSHA256HexDigest(handoff.successorPlanSHA256) ||
      !prodigyIsSHA256HexDigest(handoff.sourceArtifactSHA256) || !prodigyIsSHA256HexDigest(handoff.successorArtifactSHA256) ||
      !handoff.sourceArtifactBytes || !handoff.successorArtifactBytes ||
      handoff.receipt.phase != ProdigyHotRetainedHandoffPhase::prepared || handoff.receipt.generation ||
      !handoff.receipt.proofSHA256.empty() || !handoff.memberProofs.empty()) return false;
  uint128_t previous = 0;
  for (const auto& member : handoff.members) {
    if (member.sourceContainerUUID <= previous || !member.machineUUID || member.successorContainerUUID ||
        member.successorFragment || !prodigyIsSHA256HexDigest(member.runtimePlanSHA256)) return false;
    for (const auto& prior : handoff.members) {
      if (prior.sourceContainerUUID >= member.sourceContainerUUID) break;
      if (prior.machineUUID == member.machineUUID) return false;
    }
    if (observed) {
      if (!member.runtimeIncarnation || member.runtimeIncarnation > uint64_t(UINT32_MAX) + 1 ||
          !prodigyHotRetainedSourceObservationValid(member)) return false;
    } else {
      auto empty = member;
      prodigyHotRetainedClearSourceObservation(empty);
      if (member.runtimeIncarnation || !empty.sameIdentity(member)) return false;
    }
    previous = member.sourceContainerUUID;
  }
  return true;
}

static inline bool prodigyHotRetainedDiscoveryPlanMatches(const String& bytes, uint64_t deploymentID,
    const String& planSHA256, const String& artifactSHA256, uint64_t artifactBytes)
{
  DeploymentPlan plan;
  String digest;
  return !bytes.empty() && bytes.size() <= 1024 * 1024 &&
      prodigyComputeSHA256Hex(bytes, digest) && digest == planSHA256 &&
      BitseryEngine::deserializeSafe(bytes, plan) && plan.isStateful && plan.config.type == ApplicationType::stateful &&
      plan.config.applicationID == 3 && plan.config.deploymentID() == deploymentID && !plan.useHostNetworkNamespace &&
      plan.stateful.writerMode == StatefulWriterMode::localSingleWriter &&
      plan.config.containerBlobSHA256 == artifactSHA256 && plan.config.containerBlobBytes == artifactBytes;
}

// A Hot plan that is not part of a retained handoff follows ordinary
// admission. Once a durable handoff names the deployment, however, only its
// exact admitted plan may enter the scheduler; an earlier phase, cancellation,
// duplicate target, or changed plan fails closed.
static inline bool prodigyHotRetainedSpinPlanAllowed(const ProdigyContainerRetirementJournal& journal,
    uint64_t deploymentID, const String& serializedPlan)
{
  bool matched = false;
  for (const auto& handoff : journal.hotRetainedHandoffs) {
    if (handoff.successorDeploymentID != deploymentID) continue;
    if (matched || prodigyHotRetainedCancellationFor(journal, handoff.operationUUID) ||
        handoff.receipt.phase != ProdigyHotRetainedHandoffPhase::successorAdmitted ||
        !prodigyHotRetainedHandoffValid(handoff) ||
        !prodigyHotRetainedDiscoveryPlanMatches(serializedPlan, deploymentID, handoff.successorPlanSHA256,
            handoff.successorArtifactSHA256, handoff.successorArtifactBytes)) return false;
    matched = true;
  }
  return true;
}

static inline bool prodigyHotRetainedSuccessorIdentityAllowed(const ProdigyContainerRetirementJournal& journal,
    const DeploymentPlan& plan, uint128_t machineUUID, uint128_t containerUUID, uint8_t fragment)
{
  if (!machineUUID || !containerUUID || !fragment) return false;
  auto planCopy = plan;
  String serializedPlan;
  if (!BitseryEngine::serialize(serializedPlan, planCopy) ||
      !prodigyHotRetainedSpinPlanAllowed(journal, plan.config.deploymentID(), serializedPlan)) return false;
  bool matched = false;
  for (const auto& handoff : journal.hotRetainedHandoffs) {
    if (handoff.successorDeploymentID != plan.config.deploymentID()) continue;
    if (matched || prodigyHotRetainedCancellationFor(journal, handoff.operationUUID) ||
        handoff.receipt.phase != ProdigyHotRetainedHandoffPhase::successorAdmitted ||
        !prodigyHotRetainedHandoffValid(handoff)) return false;
    const auto member = std::find_if(handoff.members.begin(), handoff.members.end(), [&](const auto& candidate) {
      return candidate.machineUUID == machineUUID && candidate.successorContainerUUID == containerUUID &&
          candidate.successorFragment == fragment;
    });
    if (member == handoff.members.end()) return false;
    matched = true;
  }
  return matched;
}

static inline bool prodigyHotRetainedAllocatedScopeMatchesDiscovery(const ProdigyHotRetainedHandoff& allocated,
    const ProdigyHotRetainedHandoff& observed)
{
  if (!prodigyHotRetainedHandoffValid(allocated) || !prodigyHotRetainedDiscoveryScopeValid(observed, true)) return false;
  auto unallocated = allocated;
  for (auto& member : unallocated.members) {
    member.successorContainerUUID = 0;
    member.successorFragment = 0;
  }
  return unallocated.sameIdentity(observed);
}

static inline bool prodigyHotRetainedReservationMatchesDiscovery(const ProdigyHotRetainedHandoff& reservation,
    const ProdigyHotRetainedHandoff& observed)
{
  return reservation.receipt.phase == ProdigyHotRetainedHandoffPhase::prepared &&
      prodigyHotRetainedAllocatedScopeMatchesDiscovery(reservation, observed);
}

static inline bool prodigyHotRetainedArtifactStageMatches(const ProdigyHotRetainedHandoffOperation& request,
    const ProdigyHotRetainedHandoff& current)
{
  return request.protocolVersion == ProdigyHotRetainedHandoffOperation::artifactStageVersion &&
      !request.response && !request.accepted && !request.cancel && request.operationUUID &&
      request.operationUUID == current.operationUUID && request.handoff.operationUUID == request.operationUUID &&
      request.handoff.sameIdentity(current) && prodigyHotRetainedHandoffValid(request.handoff) &&
      prodigyHotRetainedHandoffValid(current) &&
      request.handoff.receipt.phase >= ProdigyHotRetainedHandoffPhase::prepared &&
      request.handoff.receipt.phase <= current.receipt.phase &&
      current.receipt.phase >= ProdigyHotRetainedHandoffPhase::prepared &&
      current.receipt.phase < ProdigyHotRetainedHandoffPhase::successorAdmitted &&
      request.discoveryAttempt == 0 &&
      request.sourceStreamGenerations == std::array<uint64_t, 3>{} &&
      request.successorDeploymentPlan.empty() && request.cancellation.sameValue({}) &&
      request.failure.empty();
}

// Recovery after an artifact-bearing v8 request has an unknown outcome is
// deliberately status-only. This produces the sole follow-up frame shape:
// it cannot carry a second artifact, successor plan, cancellation, or other
// mutation fields.
static inline bool prodigyMakeHotRetainedArtifactStageRecoveryQuery(
    const ProdigyHotRetainedHandoff& handoff, uint64_t authorityGeneration,
    uint128_t masterUUID, int64_t masterBootNs, ProdigyHotRetainedHandoffOperation& query)
{
  query = {};
  query.protocolVersion = ProdigyHotRetainedHandoffOperation::artifactStageVersion;
  query.query = true;
  query.operationUUID = handoff.operationUUID;
  query.expectedAuthorityGeneration = authorityGeneration;
  query.expectedMasterUUID = masterUUID;
  query.expectedMasterBootNs = masterBootNs;
  query.handoff = handoff;
  return authorityGeneration && masterUUID && masterBootNs > 0 &&
      prodigyHotRetainedArtifactStageMatches(query, handoff);
}

static inline bool prodigyHotRetainedArtifactStageRecoveryReplyMatches(
    const ProdigyHotRetainedHandoffOperation& query, const ProdigyHotRetainedHandoffOperation& reply)
{
  return query.protocolVersion == ProdigyHotRetainedHandoffOperation::artifactStageVersion && query.query &&
      !query.response && !query.accepted && !query.cancel && reply.protocolVersion == query.protocolVersion &&
      reply.query && reply.response && reply.operationUUID == query.operationUUID && !reply.cancel &&
      reply.handoff.sameIdentity(query.handoff) && reply.handoff.receipt.sameValue(query.handoff.receipt) &&
      reply.expectedAuthorityGeneration == query.expectedAuthorityGeneration &&
      reply.expectedMasterUUID == query.expectedMasterUUID && reply.expectedMasterBootNs == query.expectedMasterBootNs;
}

// A later readback-verified record is stronger durable evidence than the
// volatile artifact-ready witnesses: every member could produce its exact
// successor readback only after adopting the bound artifact. This is the sole
// monotonic phase advance accepted by status-only stage recovery.
static inline bool prodigyHotRetainedArtifactStageDurablyComplete(
    const ProdigyHotRetainedHandoff& expected, const ProdigyHotRetainedHandoff& current)
{
  return prodigyHotRetainedHandoffValid(expected) && prodigyHotRetainedHandoffValid(current) &&
      current.sameIdentity(expected) && current.receipt.phase >= ProdigyHotRetainedHandoffPhase::readbacksVerified &&
      current.receipt.phase >= expected.receipt.phase &&
      current.receipt.generation >= expected.receipt.generation;
}

static inline bool prodigyHotRetainedDiscoveryReplyMatches(
    const ProdigyHotRetainedHandoffOperation& request, const ProdigyHotRetainedHandoffOperation& reply)
{
  if (request.protocolVersion != ProdigyHotRetainedHandoffOperation::version ||
      !request.query || request.response || request.accepted || !request.discoveryAttempt ||
      reply.protocolVersion != request.protocolVersion || !reply.query || !reply.response ||
      reply.operationUUID != request.operationUUID || reply.discoveryAttempt != request.discoveryAttempt ||
      reply.expectedAuthorityGeneration != request.expectedAuthorityGeneration ||
      reply.expectedMasterUUID != request.expectedMasterUUID || reply.expectedMasterBootNs != request.expectedMasterBootNs ||
      !reply.successorDeploymentPlan.empty() ||
      (reply.accepted && !reply.failure.empty()) ||
      !prodigyHotRetainedDiscoveryScopeValid(reply.handoff, reply.accepted)) return false;
  auto scope = reply.handoff;
  for (uint32_t i = 0; i < scope.members.size(); ++i) {
    if ((reply.sourceStreamGenerations[i] != 0) != reply.accepted) return false;
    scope.members[i].runtimeIncarnation = 0;
    prodigyHotRetainedClearSourceObservation(scope.members[i]);
  }
  return request.handoff.sameIdentity(scope);
}
