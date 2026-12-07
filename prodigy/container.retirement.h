#pragma once

#include <bitset>

#include <prodigy/bundle.artifact.h>
#include <prodigy/container.retirement.version.h>

// Included after prodigy/types.h.  This is a durable authority-side intent
// record, not a container-runtime replication format: existing runtime upserts
// have no generation fence and cannot safely express deletion.
// Zero is reserved by the machine-retirement carrier.  One cannot be an
// ApplicationConfig::deploymentID because its high application-ID bits are
// zero and application ID zero is rejected by Brain reservation.
constexpr static uint64_t prodigyContainerRetirementJournalExecutionID = 1;
constexpr static uint64_t prodigyContainerRetirementJournalVersionID = 0x4352544a0001ULL; // "CRTJ" v1
constexpr static uint32_t prodigyContainerRetirementJournalMaximumEntries = 4096;
constexpr static uint64_t prodigyContainerRetirementJournalMaximumBootstrapBytes = 1024ULL * 1024ULL;
// Includes the serialized framing and identity fields, not merely bootstraps.
constexpr static uint64_t prodigyContainerRetirementJournalMaximumPayloadBytes = 16ULL * 1024ULL * 1024ULL;

// Version two extends the established authority journal rather than adding a
// second destruction-receipt owner.  Version one remains a byte-for-byte
// compatible stateful-topology record so a mixed fleet can continue reading
// its existing authority until the v2 capability gate has completed.
enum class ProdigyContainerRetirementKind : uint8_t {
  statefulTopology = 1,
  statelessPairedMigration = 2,
  statefulPairedMigration = 3,
  qualificationStatefulCancellation = 4
};

// This record belongs to the existing Brain retirement journal: it fences a
// source-only Hot handoff before the successor can be made writable.  It is
// deliberately separate from paired-retirement intent because it binds both
// artifact identities and the three already-running source incarnations.
enum class ProdigyHotRetainedHandoffPhase : uint8_t {
  prepared = 1,
  writerFenced = 2,
  sourceStopped = 3,
  readbacksVerified = 4,
  successorAdmitted = 5,
  terminal = 6
};

class ProdigyHotRetainedHandoffMember {
public:
  uint128_t sourceContainerUUID = 0;
  uint128_t machineUUID = 0;
  uint128_t successorContainerUUID = 0;
  uint8_t successorFragment = 0;
  String runtimePlanSHA256;
  uint64_t runtimeIncarnation = 0;
  uint64_t sourcePID = 0;
  uint64_t sourceStartTicks = 0;
  uint64_t sourceDevice = 0;
  uint64_t sourceInode = 0;
  uint32_t sourceUID = 0;
  uint32_t sourceGID = 0;
  String sourceBootID;

  bool sameIdentity(const ProdigyHotRetainedHandoffMember& other) const
  {
    return sourceContainerUUID == other.sourceContainerUUID && machineUUID == other.machineUUID &&
        successorContainerUUID == other.successorContainerUUID && successorFragment == other.successorFragment &&
        runtimePlanSHA256 == other.runtimePlanSHA256 &&
        runtimeIncarnation == other.runtimeIncarnation && sourcePID == other.sourcePID &&
        sourceStartTicks == other.sourceStartTicks && sourceDevice == other.sourceDevice &&
        sourceInode == other.sourceInode && sourceUID == other.sourceUID && sourceGID == other.sourceGID &&
        sourceBootID == other.sourceBootID;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyHotRetainedHandoffMember& member)
{
  serializer.value16b(member.sourceContainerUUID); serializer.value16b(member.machineUUID);
  serializer.value16b(member.successorContainerUUID); serializer.value1b(member.successorFragment);
  serializer.text1b(member.runtimePlanSHA256, 64); serializer.value8b(member.runtimeIncarnation);
  serializer.value8b(member.sourcePID); serializer.value8b(member.sourceStartTicks);
  serializer.value8b(member.sourceDevice); serializer.value8b(member.sourceInode);
  serializer.value4b(member.sourceUID); serializer.value4b(member.sourceGID);
  serializer.text1b(member.sourceBootID, 64);
}

class ProdigyHotRetainedHandoffReceipt {
public:
  ProdigyHotRetainedHandoffPhase phase = ProdigyHotRetainedHandoffPhase::prepared;
  uint64_t generation = 0;
  String proofSHA256;

  bool sameValue(const ProdigyHotRetainedHandoffReceipt& other) const
  {
    return phase == other.phase && generation == other.generation && proofSHA256 == other.proofSHA256;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyHotRetainedHandoffReceipt& receipt)
{
  serializer.value1b(receipt.phase); serializer.value8b(receipt.generation);
  serializer.text1b(receipt.proofSHA256, 64);
}

class ProdigyHotRetainedHandoffMemberProof {
public:
  uint128_t sourceContainerUUID = 0;
  String sourceDataSHA256;
  String sourceReplaySHA256;
  String successorDataSHA256;
  String successorReplaySHA256;
  uint64_t successorDevice = 0;
  uint64_t successorInode = 0;
  uint32_t successorUID = 0;
  uint32_t successorGID = 0;
  String proofSHA256;

  bool sameValue(const ProdigyHotRetainedHandoffMemberProof& other) const
  {
    return sourceContainerUUID == other.sourceContainerUUID && sourceDataSHA256 == other.sourceDataSHA256 &&
        sourceReplaySHA256 == other.sourceReplaySHA256 && successorDataSHA256 == other.successorDataSHA256 &&
        successorReplaySHA256 == other.successorReplaySHA256 && successorDevice == other.successorDevice &&
        successorInode == other.successorInode && successorUID == other.successorUID &&
        successorGID == other.successorGID && proofSHA256 == other.proofSHA256;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyHotRetainedHandoffMemberProof& proof)
{
  serializer.value16b(proof.sourceContainerUUID); serializer.text1b(proof.sourceDataSHA256, 64);
  serializer.text1b(proof.sourceReplaySHA256, 64); serializer.text1b(proof.successorDataSHA256, 64);
  serializer.text1b(proof.successorReplaySHA256, 64); serializer.value8b(proof.successorDevice);
  serializer.value8b(proof.successorInode); serializer.value4b(proof.successorUID);
  serializer.value4b(proof.successorGID); serializer.text1b(proof.proofSHA256, 64);
}

class ProdigyHotRetainedHandoff {
public:
  // Version one was used only by the pre-admission development fixture.  The
  // durable v2 layout adds successor fragment and staged-store identities and
  // must never decode an earlier receipt as the current authority record.
  static constexpr uint8_t version = 2;
  uint8_t protocolVersion = version;
  uint128_t operationUUID = 0;
  uint128_t clusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  String sourcePlanSHA256;
  String sourceArtifactSHA256;
  uint64_t sourceArtifactBytes = 0;
  uint64_t successorDeploymentID = 0;
  String successorPlanSHA256;
  String successorArtifactSHA256;
  uint64_t successorArtifactBytes = 0;
  Vector<ProdigyHotRetainedHandoffMember> members;
  Vector<ProdigyHotRetainedHandoffMemberProof> memberProofs;
  ProdigyHotRetainedHandoffReceipt receipt;

  bool sameIdentity(const ProdigyHotRetainedHandoff& other) const
  {
    if (protocolVersion != other.protocolVersion || operationUUID != other.operationUUID ||
        clusterUUID != other.clusterUUID ||
        sourceDeploymentID != other.sourceDeploymentID || sourcePlanSHA256 != other.sourcePlanSHA256 ||
        sourceArtifactSHA256 != other.sourceArtifactSHA256 || sourceArtifactBytes != other.sourceArtifactBytes ||
        successorDeploymentID != other.successorDeploymentID || successorPlanSHA256 != other.successorPlanSHA256 ||
        successorArtifactSHA256 != other.successorArtifactSHA256 || successorArtifactBytes != other.successorArtifactBytes ||
        members.size() != other.members.size()) return false;
    for (uint32_t index = 0; index < members.size(); ++index)
      if (!members[index].sameIdentity(other.members[index])) return false;
    return true;
  }
};

// UUIDs remain historical after terminal handoff. The machine-local
// fragment remains reserved until terminal; ordinary live inventory then
// controls its availability.
static inline bool prodigyHotRetainedReservesFragment(const ProdigyHotRetainedHandoff& handoff)
{
  return handoff.receipt.phase < ProdigyHotRetainedHandoffPhase::terminal;
}

struct ProdigyHotRetainedCancellation {
  uint128_t operationUUID = 0;
  uint64_t preparedGeneration = 0;
  String preparedProofSHA256;
  uint64_t generation = 0;
  String proofSHA256;

  bool sameValue(const ProdigyHotRetainedCancellation& other) const
  {
    return operationUUID == other.operationUUID && preparedGeneration == other.preparedGeneration &&
        preparedProofSHA256 == other.preparedProofSHA256 && generation == other.generation && proofSHA256 == other.proofSHA256;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyHotRetainedCancellation& receipt)
{
  serializer.value16b(receipt.operationUUID);
  serializer.value8b(receipt.preparedGeneration);
  serializer.text1b(receipt.preparedProofSHA256, 64);
  serializer.value8b(receipt.generation);
  serializer.text1b(receipt.proofSHA256, 64);
}

template <typename S>
static void serialize(S&& serializer, ProdigyHotRetainedHandoff& record)
{
  serializer.value1b(record.protocolVersion); serializer.value16b(record.operationUUID);
  serializer.value16b(record.clusterUUID);
  serializer.value8b(record.sourceDeploymentID); serializer.text1b(record.sourcePlanSHA256, 64);
  serializer.text1b(record.sourceArtifactSHA256, 64); serializer.value8b(record.sourceArtifactBytes);
  serializer.value8b(record.successorDeploymentID); serializer.text1b(record.successorPlanSHA256, 64);
  serializer.text1b(record.successorArtifactSHA256, 64); serializer.value8b(record.successorArtifactBytes);
  serializer.container(record.members, 3,
      [](S& serializer, ProdigyHotRetainedHandoffMember& member) { serializer.object(member); });
  serializer.container(record.memberProofs, 3,
      [](S& serializer, ProdigyHotRetainedHandoffMemberProof& proof) { serializer.object(proof); });
  serializer.object(record.receipt);
}

static inline bool prodigyContainerRetirementIsPaired(ProdigyContainerRetirementKind kind)
{ return kind == ProdigyContainerRetirementKind::statelessPairedMigration ||
         kind == ProdigyContainerRetirementKind::statefulPairedMigration; }

class ProdigyContainerRetirementIntent {
public:
  uint128_t containerUUID = 0;
  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint128_t machineUUID = 0;
  uint64_t topologyOperationID = 0;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  uint64_t intentGeneration = 0;
  // Captured serialized NeuronContainerBootstrap while the source can still
  // survive a Brain restart.  A terminal ACK intentionally clears it.
  String bootstrap;
  bool killAcked = false;

  // V2 only.  These bind a source-cluster stateless cohort to the durable
  // independent-cluster operation and its already-admitted destination.
  ProdigyContainerRetirementKind kind = ProdigyContainerRetirementKind::statefulTopology;
  uint128_t pairedOperationID = 0;
  uint128_t pairedSourceClusterUUID = 0;
  uint128_t pairedTargetClusterUUID = 0;
  uint64_t pairedTargetDeploymentID = 0;
  uint128_t qualificationOperationUUID = 0;
  String qualificationPlacementSHA256;

  bool sameIdentity(const ProdigyContainerRetirementIntent& other) const
  {
    return containerUUID == other.containerUUID && deploymentID == other.deploymentID &&
           applicationID == other.applicationID && machineUUID == other.machineUUID &&
           topologyOperationID == other.topologyOperationID &&
           sourceEpoch == other.sourceEpoch && targetEpoch == other.targetEpoch &&
           intentGeneration == other.intentGeneration && kind == other.kind &&
           pairedOperationID == other.pairedOperationID &&
           pairedSourceClusterUUID == other.pairedSourceClusterUUID &&
           pairedTargetClusterUUID == other.pairedTargetClusterUUID &&
           pairedTargetDeploymentID == other.pairedTargetDeploymentID &&
           qualificationOperationUUID == other.qualificationOperationUUID &&
           qualificationPlacementSHA256 == other.qualificationPlacementSHA256;
  }
};

// A paired source fence is operation authority, not a second destruction
// receipt.  It binds the complete source deployment cohort without retaining
// plan bytes or bootstrap credentials in the journal's public descriptor.
class ProdigyPairedSourceRetirementCohortMember {
public:
  uint128_t containerUUID = 0;
  uint128_t machineUUID = 0;
  uint64_t intentGeneration = 0;

  bool sameIdentity(const ProdigyPairedSourceRetirementCohortMember& other) const
  {
    return containerUUID == other.containerUUID && machineUUID == other.machineUUID &&
           intentGeneration == other.intentGeneration;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPairedSourceRetirementCohortMember& member)
{
  serializer.value16b(member.containerUUID);
  serializer.value16b(member.machineUUID);
  serializer.value8b(member.intentGeneration);
}

class ProdigyPairedSourceRetirementFence {
public:
  uint128_t operationID = 0;
  uint128_t sourceClusterUUID = 0;
  uint128_t targetClusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  uint64_t targetDeploymentID = 0;
  String sourceNormalizedPlanSHA256;
  String sourceBlobSHA256;
  uint64_t sourceBlobBytes = 0;
  Vector<ProdigyPairedSourceRetirementCohortMember> cohort;
  bool hasStatefulScope = false; // journal v4 only; v3 descriptors remain byte-identical
  bool catchupTargetCompensation = false;
  uint32_t shardGroup = 0;
  String pairIntentSHA256;
  String dataAuthoritySHA256;

  bool sameIdentity(const ProdigyPairedSourceRetirementFence& other) const
  {
    if (operationID != other.operationID || sourceClusterUUID != other.sourceClusterUUID ||
        targetClusterUUID != other.targetClusterUUID || sourceDeploymentID != other.sourceDeploymentID ||
        targetDeploymentID != other.targetDeploymentID ||
        sourceNormalizedPlanSHA256.equals(other.sourceNormalizedPlanSHA256) == false ||
        sourceBlobSHA256.equals(other.sourceBlobSHA256) == false || sourceBlobBytes != other.sourceBlobBytes ||
        cohort.size() != other.cohort.size() || hasStatefulScope != other.hasStatefulScope ||
        catchupTargetCompensation != other.catchupTargetCompensation || shardGroup != other.shardGroup ||
        pairIntentSHA256 != other.pairIntentSHA256 || dataAuthoritySHA256 != other.dataAuthoritySHA256) return false;
    for (uint32_t index = 0; index < cohort.size(); ++index)
      if (cohort[index].sameIdentity(other.cohort[index]) == false) return false;
    return true;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyPairedSourceRetirementFence& fence)
{
  serializer.value16b(fence.operationID);
  serializer.value16b(fence.sourceClusterUUID);
  serializer.value16b(fence.targetClusterUUID);
  serializer.value8b(fence.sourceDeploymentID);
  serializer.value8b(fence.targetDeploymentID);
  serializer.text1b(fence.sourceNormalizedPlanSHA256, 64);
  serializer.text1b(fence.sourceBlobSHA256, 64);
  serializer.value8b(fence.sourceBlobBytes);
  serializer.container(fence.cohort, prodigyContainerRetirementJournalMaximumEntries,
                       [](S& serializer, ProdigyPairedSourceRetirementCohortMember& member) { serializer.object(member); });
}

template <typename S>
static void prodigySerializePairedSourceRetirementFenceV4(S&& serializer, ProdigyPairedSourceRetirementFence& fence)
{
  serializer.object(fence);
  serializer.value1b(fence.hasStatefulScope);
  if (fence.hasStatefulScope) {
    serializer.value1b(fence.catchupTargetCompensation); serializer.value4b(fence.shardGroup);
    serializer.text1b(fence.pairIntentSHA256, 64); serializer.text1b(fence.dataAuthoritySHA256, 64);
  }
}

class ProdigyScopedPairedSourceRetirementFence {
public:
  uint8_t version = 4;
  ProdigyPairedSourceRetirementFence fence;
};
template <typename S>
static void serialize(S&& serializer, ProdigyScopedPairedSourceRetirementFence& value)
{
  serializer.value1b(value.version);
  prodigySerializePairedSourceRetirementFenceV4(serializer, value.fence);
}

// Cross-cluster source-retirement authority is intentionally separate from a
// target admission. The request carries only immutable source identity and a
// currently-observed source authority tuple; bootstrap material stays in the
// existing private retirement sidecar after the source seals its journal.
class ProdigyPairedSourceRetirementRequest {
public:
  uint8_t version = 1;
  uint128_t operationID = 0;
  uint128_t sourceClusterUUID = 0;
  uint128_t targetClusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  uint64_t targetDeploymentID = 0;
  uint64_t expectedAuthorityGeneration = 0;
  uint128_t expectedMasterUUID = 0;
  int64_t expectedMasterBootNs = 0;
  String sourceNormalizedPlanSHA256;
  String sourceBlobSHA256;
  uint64_t sourceBlobBytes = 0;
  bool catchupTargetCompensation = false; // v2: retire only this operation's non-writer target shard
  uint32_t shardGroup = 0;
  String pairIntentSHA256;
  String dataAuthoritySHA256;
};

template <typename S>
static void serialize(S&& serializer, ProdigyPairedSourceRetirementRequest& request)
{
  serializer.value1b(request.version);
  serializer.value16b(request.operationID);
  serializer.value16b(request.sourceClusterUUID);
  serializer.value16b(request.targetClusterUUID);
  serializer.value8b(request.sourceDeploymentID);
  serializer.value8b(request.targetDeploymentID);
  serializer.value8b(request.expectedAuthorityGeneration);
  serializer.value16b(request.expectedMasterUUID);
  serializer.value8b(request.expectedMasterBootNs);
  serializer.text1b(request.sourceNormalizedPlanSHA256, 64);
  serializer.text1b(request.sourceBlobSHA256, 64);
  serializer.value8b(request.sourceBlobBytes);
  if (request.version == 2) {
    serializer.value1b(request.catchupTargetCompensation); serializer.value4b(request.shardGroup);
    serializer.text1b(request.pairIntentSHA256, 64); serializer.text1b(request.dataAuthoritySHA256, 64);
  }
}

static inline bool prodigyPairedSourceRetirementRequestValid(
    const ProdigyPairedSourceRetirementRequest& request)
{
  return ((request.version == 1 && !request.catchupTargetCompensation && request.shardGroup == 0 &&
           request.pairIntentSHA256.empty() && request.dataAuthoritySHA256.empty()) ||
          (request.version == 2 && request.catchupTargetCompensation &&
          prodigyIsSHA256HexDigest(request.pairIntentSHA256) && prodigyIsSHA256HexDigest(request.dataAuthoritySHA256))) &&
         request.operationID != 0 && request.sourceClusterUUID != 0 &&
         request.targetClusterUUID != 0 && request.sourceClusterUUID != request.targetClusterUUID &&
         request.sourceDeploymentID != 0 && request.targetDeploymentID != 0 &&
         request.expectedAuthorityGeneration != 0 && request.expectedMasterUUID != 0 &&
         request.expectedMasterBootNs > 0 && request.sourceNormalizedPlanSHA256.size() == 64 &&
         request.sourceBlobSHA256.size() == 64 && request.sourceBlobBytes != 0 &&
         prodigyIsSHA256HexDigest(request.sourceNormalizedPlanSHA256) &&
         prodigyIsSHA256HexDigest(request.sourceBlobSHA256);
}

class PairedSourceRetirementReceipt {
public:
  uint8_t version = 1;
  bool supported = true;
  bool peersCapable = false;
  bool sealed = false;
  bool terminal = false;
  String failure;
  // A serialized v3 fence remains secret-free and lets Mothership compare an
  // exact retry without obtaining bootstrap material.
  String sealedFence;
  String scopedFence; // v2 receipt; authenticated v4 scope, including an empty target cohort
  uint64_t currentAuthorityGeneration = 0;
  uint128_t currentMasterUUID = 0;
  int64_t currentMasterBootNs = 0;
};

template <typename S>
static void serialize(S&& serializer, PairedSourceRetirementReceipt& receipt)
{
  serializer.value1b(receipt.version);
  serializer.value1b(receipt.supported);
  serializer.value1b(receipt.peersCapable);
  serializer.value1b(receipt.sealed);
  serializer.value1b(receipt.terminal);
  serializer.text1b(receipt.failure, 4096);
  serializer.text1b(receipt.sealedFence, 1024 * 1024);
  serializer.value8b(receipt.currentAuthorityGeneration);
  serializer.value16b(receipt.currentMasterUUID);
  serializer.value8b(receipt.currentMasterBootNs);
  if (receipt.version == 2) serializer.text1b(receipt.scopedFence, 1024 * 1024);
}

template <typename S>
static void prodigySerializeContainerRetirementIntentV1(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  serializer.value16b(intent.containerUUID);
  serializer.value8b(intent.deploymentID);
  serializer.value2b(intent.applicationID);
  serializer.value16b(intent.machineUUID);
  serializer.value8b(intent.topologyOperationID);
  serializer.value4b(intent.sourceEpoch);
  serializer.value4b(intent.targetEpoch);
  serializer.value8b(intent.intentGeneration);
  serializer.text1b(intent.bootstrap, prodigyContainerRetirementJournalMaximumBootstrapBytes);
  serializer.value1b(intent.killAcked);
}

template <typename S>
static void prodigySerializeContainerRetirementIntentV2(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  prodigySerializeContainerRetirementIntentV1(serializer, intent);
  serializer.value1b(intent.kind);
  serializer.value16b(intent.pairedOperationID);
  serializer.value16b(intent.pairedSourceClusterUUID);
  serializer.value16b(intent.pairedTargetClusterUUID);
  serializer.value8b(intent.pairedTargetDeploymentID);
}

template <typename S>
static void prodigySerializeContainerRetirementIntentV5(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  prodigySerializeContainerRetirementIntentV2(serializer, intent);
  serializer.value16b(intent.qualificationOperationUUID);
  serializer.text1b(intent.qualificationPlacementSHA256, 64);
}

template <typename S>
static void serialize(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  // Direct intent serialization is retained only for source compatibility.
  // Journal framing selects the durable version explicitly.
  prodigySerializeContainerRetirementIntentV1(serializer, intent);
}

class ProdigyContainerRetirementJournal {
public:
  constexpr static uint8_t legacyVersion = 1;
  constexpr static uint8_t pairedIntentVersion = 2;
  constexpr static uint8_t currentVersion = 3;
  constexpr static uint8_t statefulVersion = 4;
  constexpr static uint8_t qualificationVersion = 5;
  // Six was an unpublished development encoding with a smaller nested Hot
  // record.  Reject it rather than decoding those bytes under the v2 layout.
  constexpr static uint8_t rejectedInterimHotRetainedVersion = 6;
  constexpr static uint8_t legacyHotRetainedVersion = 7;
  constexpr static uint8_t hotRetainedVersion = prodigyHotContainerRetirementJournalVersion;

  // Existing stateful callers value-initialize this journal.  They must keep
  // emitting the legacy framing until a dedicated v2 stateless admission has
  // established peer capability and deliberately promotes the record.
  uint8_t version = legacyVersion;
  Vector<ProdigyContainerRetirementIntent> intents;
  Vector<ProdigyPairedSourceRetirementFence> pairedSourceFences;
  Vector<ProdigyHotRetainedHandoff> hotRetainedHandoffs;
  Vector<ProdigyHotRetainedCancellation> hotRetainedCancellations;
};

template <typename S>
static void serialize(S&& serializer, ProdigyContainerRetirementJournal& journal)
{
  serializer.value1b(journal.version);
  if (journal.version == ProdigyContainerRetirementJournal::legacyVersion)
  {
    serializer.container(journal.intents, prodigyContainerRetirementJournalMaximumEntries,
                         [](S& serializer, ProdigyContainerRetirementIntent& intent) {
                           prodigySerializeContainerRetirementIntentV1(serializer, intent);
                         });
  }
  else if (journal.version == ProdigyContainerRetirementJournal::pairedIntentVersion)
  {
    serializer.container(journal.intents, prodigyContainerRetirementJournalMaximumEntries,
                         [](S& serializer, ProdigyContainerRetirementIntent& intent) {
                           prodigySerializeContainerRetirementIntentV2(serializer, intent);
                         });
  }
  else if (journal.version == ProdigyContainerRetirementJournal::currentVersion ||
           journal.version == ProdigyContainerRetirementJournal::statefulVersion ||
           journal.version == ProdigyContainerRetirementJournal::qualificationVersion ||
           journal.version == ProdigyContainerRetirementJournal::legacyHotRetainedVersion ||
           journal.version == ProdigyContainerRetirementJournal::hotRetainedVersion)
  {
    serializer.container(journal.intents, prodigyContainerRetirementJournalMaximumEntries,
                         [&](S& serializer, ProdigyContainerRetirementIntent& intent) {
                           if (journal.version >= ProdigyContainerRetirementJournal::qualificationVersion)
                             prodigySerializeContainerRetirementIntentV5(serializer, intent);
                           else prodigySerializeContainerRetirementIntentV2(serializer, intent);
                         });
    if (journal.version >= ProdigyContainerRetirementJournal::legacyHotRetainedVersion)
      serializer.container(journal.hotRetainedHandoffs, prodigyContainerRetirementJournalMaximumEntries,
                           [](S& serializer, ProdigyHotRetainedHandoff& handoff) { serializer.object(handoff); });
    serializer.container(journal.pairedSourceFences, prodigyContainerRetirementJournalMaximumEntries,
                         [&](S& serializer, ProdigyPairedSourceRetirementFence& fence) {
                           if (journal.version >= ProdigyContainerRetirementJournal::statefulVersion)
                             prodigySerializePairedSourceRetirementFenceV4(serializer, fence);
                           else serializer.object(fence);
                         });
    if (journal.version == ProdigyContainerRetirementJournal::hotRetainedVersion)
      serializer.container(journal.hotRetainedCancellations, prodigyContainerRetirementJournalMaximumEntries,
                           [](S& serializer, ProdigyHotRetainedCancellation& receipt) { serializer.object(receipt); });
  }
}

static bool prodigyContainerRetirementJournalVersionSupported(uint8_t version, uint32_t readerVersion)
{
  return ((version >= ProdigyContainerRetirementJournal::legacyVersion &&
           version <= ProdigyContainerRetirementJournal::qualificationVersion) ||
          version == ProdigyContainerRetirementJournal::legacyHotRetainedVersion ||
          version == ProdigyContainerRetirementJournal::hotRetainedVersion) &&
         readerVersion >= version;
}

static bool prodigyContainerRetirementIntentValid(const ProdigyContainerRetirementIntent& intent)
{
  if (intent.containerUUID == 0 || intent.deploymentID == 0 || intent.applicationID == 0 ||
      intent.machineUUID == 0 || intent.intentGeneration == 0 ||
      intent.intentGeneration == UINT64_MAX ||
      uint16_t(intent.deploymentID >> 48) != intent.applicationID ||
      intent.bootstrap.size() > prodigyContainerRetirementJournalMaximumBootstrapBytes)
  {
    return false;
  }
  const bool statefulTopology = intent.kind == ProdigyContainerRetirementKind::statefulTopology;
  const bool statelessPaired = intent.kind == ProdigyContainerRetirementKind::statelessPairedMigration;
  const bool statefulPaired = intent.kind == ProdigyContainerRetirementKind::statefulPairedMigration;
  const bool qualification = intent.kind == ProdigyContainerRetirementKind::qualificationStatefulCancellation;
  if (!statefulTopology && !statelessPaired && !statefulPaired && !qualification) return false;
  if (qualification ? (!intent.qualificationOperationUUID || !prodigyIsSHA256HexDigest(intent.qualificationPlacementSHA256) ||
      intent.topologyOperationID || intent.sourceEpoch || intent.targetEpoch || intent.pairedOperationID ||
      intent.pairedSourceClusterUUID || intent.pairedTargetClusterUUID || intent.pairedTargetDeploymentID) :
      (intent.qualificationOperationUUID || !intent.qualificationPlacementSHA256.empty())) return false;
  if (statefulPaired && intent.applicationID != 3 && intent.applicationID != 4) return false;
  if (statefulTopology &&
      (intent.topologyOperationID == 0 || intent.sourceEpoch == 0 || intent.targetEpoch == 0 ||
       intent.sourceEpoch == intent.targetEpoch || intent.pairedOperationID != 0 ||
       intent.pairedSourceClusterUUID != 0 || intent.pairedTargetClusterUUID != 0 ||
       intent.pairedTargetDeploymentID != 0)) return false;
  if ((statelessPaired || statefulPaired) &&
      (intent.topologyOperationID != 0 || intent.sourceEpoch != 0 || intent.targetEpoch != 0 ||
       intent.pairedOperationID == 0 || intent.pairedSourceClusterUUID == 0 ||
       intent.pairedTargetClusterUUID == 0 || intent.pairedSourceClusterUUID == intent.pairedTargetClusterUUID ||
       intent.pairedTargetDeploymentID == 0)) return false;
  if (intent.killAcked) return intent.bootstrap.empty();

  NeuronContainerBootstrap bootstrap = {};
  if (intent.bootstrap.empty() ||
      BitseryEngine::deserializeSafe(intent.bootstrap, bootstrap) == false ||
      bootstrap.plan.uuid != intent.containerUUID ||
      bootstrap.plan.config.deploymentID() != intent.deploymentID ||
      bootstrap.plan.config.applicationID != intent.applicationID ||
      bootstrap.plan.isStateful != (statefulTopology || statefulPaired || qualification) ||
      bootstrap.plan.config.type != ((statefulTopology || statefulPaired || qualification) ? ApplicationType::stateful : ApplicationType::stateless) ||
      (statefulPaired &&
       ((intent.applicationID != 3 && intent.applicationID != 4) ||
        bootstrap.plan.statefulTopology.servingMode != StatefulTopologyServingMode::applicationDataAuthority ||
        (!prodigyStatefulDataAuthoritySourceNonwriter(bootstrap.plan.statefulTopology.dataAuthority) &&
         bootstrap.plan.statefulTopology.dataAuthority.mode != StatefulDataAuthorityMode::catchupOnly) ||
        bootstrap.plan.statefulTopology.dataAuthority.operationUUID != intent.pairedOperationID ||
        !prodigyStatefulDataAuthorityValid(bootstrap.plan.statefulTopology.dataAuthority))) ||
      bootstrap.plan.restartOnFailure)
  {
    return false;
  }
  // deserializeSafe requires complete input consumption. ContainerPlan owns
  // unordered routing maps, so re-encoding a valid decoded plan can produce
  // a different iteration order. Keep the captured bytes immutable in the
  // journal merge; byte-for-byte re-encoding is not a validity requirement.
  return true;
}

static bool prodigyPairedSourceRetirementFenceValid(const ProdigyPairedSourceRetirementFence& fence)
{
  if (fence.operationID == 0 || fence.sourceClusterUUID == 0 || fence.targetClusterUUID == 0 ||
      fence.sourceClusterUUID == fence.targetClusterUUID || fence.sourceDeploymentID == 0 ||
      fence.targetDeploymentID == 0 || fence.sourceNormalizedPlanSHA256.size() != 64 ||
      fence.sourceBlobSHA256.size() != 64 || fence.sourceBlobBytes == 0 ||
      (fence.cohort.empty() && !(fence.hasStatefulScope && fence.catchupTargetCompensation)) ||
      fence.cohort.size() > prodigyContainerRetirementJournalMaximumEntries ||
      prodigyIsSHA256HexDigest(fence.sourceNormalizedPlanSHA256) == false ||
      prodigyIsSHA256HexDigest(fence.sourceBlobSHA256) == false)
  {
    return false;
  }
  if (fence.hasStatefulScope ?
      ((!prodigyIsSHA256HexDigest(fence.pairIntentSHA256) || !prodigyIsSHA256HexDigest(fence.dataAuthoritySHA256)) ||
       fence.cohort.size() > 3 ||
       (uint16_t(fence.sourceDeploymentID >> 48) != 3 && uint16_t(fence.sourceDeploymentID >> 48) != 4)) :
      (fence.catchupTargetCompensation || fence.shardGroup != 0 || !fence.pairIntentSHA256.empty() || !fence.dataAuthoritySHA256.empty()))
    return false;
  uint128_t previousUUID = 0;
  for (const auto& member : fence.cohort)
  {
    if (member.containerUUID == 0 || member.machineUUID == 0 || member.intentGeneration == 0 ||
        member.intentGeneration == UINT64_MAX || (previousUUID != 0 && member.containerUUID <= previousUUID))
      return false;
    previousUUID = member.containerUUID;
  }
  return true;
}

static bool prodigyHotRetainedHandoffMemberProofValid(const ProdigyHotRetainedHandoffMemberProof& proof)
{
  return proof.sourceContainerUUID != 0 && prodigyIsSHA256HexDigest(proof.sourceDataSHA256) &&
      prodigyIsSHA256HexDigest(proof.sourceReplaySHA256) && prodigyIsSHA256HexDigest(proof.successorDataSHA256) &&
      prodigyIsSHA256HexDigest(proof.successorReplaySHA256) && prodigyIsSHA256HexDigest(proof.proofSHA256) &&
      proof.successorDevice != 0 && proof.successorInode != 0 && proof.successorUID != 0 &&
      proof.successorUID == proof.successorGID &&
      proof.sourceDataSHA256 == proof.successorDataSHA256 && proof.sourceReplaySHA256 == proof.successorReplaySHA256;
}

static bool prodigyHotRetainedHandoffFieldsValid(const ProdigyHotRetainedHandoff& handoff)
{
  if (handoff.protocolVersion != ProdigyHotRetainedHandoff::version || handoff.operationUUID == 0 ||
      handoff.clusterUUID == 0 ||
      handoff.sourceDeploymentID == 0 || handoff.successorDeploymentID == 0 ||
      handoff.sourceDeploymentID == handoff.successorDeploymentID ||
      uint16_t(handoff.sourceDeploymentID >> 48) != 3 || uint16_t(handoff.successorDeploymentID >> 48) != 3 ||
      !prodigyIsSHA256HexDigest(handoff.sourcePlanSHA256) || !prodigyIsSHA256HexDigest(handoff.successorPlanSHA256) ||
      !prodigyIsSHA256HexDigest(handoff.sourceArtifactSHA256) || !prodigyIsSHA256HexDigest(handoff.successorArtifactSHA256) ||
      handoff.sourceArtifactBytes == 0 || handoff.successorArtifactBytes == 0 || handoff.members.size() != 3 ||
      handoff.memberProofs.size() > handoff.members.size() || handoff.receipt.generation == 0 ||
      handoff.receipt.generation == UINT64_MAX ||
      handoff.receipt.phase < ProdigyHotRetainedHandoffPhase::prepared ||
      handoff.receipt.phase > ProdigyHotRetainedHandoffPhase::terminal)
    return false;

  uint128_t previousMember = 0;
  for (const auto& member : handoff.members) {
    if (member.sourceContainerUUID == 0 || member.machineUUID == 0 || member.successorContainerUUID == 0 ||
        member.successorContainerUUID == member.sourceContainerUUID || member.successorFragment == 0 ||
        prodigyCrossClusterMasqueGatewayRuntimeFragmentValid(member.successorFragment) ||
        member.successorFragment == prodigyMothershipTunnelProviderRuntimeFragment ||
        member.runtimeIncarnation == 0 || member.runtimeIncarnation == UINT64_MAX || member.sourcePID == 0 ||
        member.sourceStartTicks == 0 || member.sourceDevice == 0 || member.sourceInode == 0 ||
        member.sourceBootID.empty() || member.sourceBootID.size() > 64 || !prodigyIsSHA256HexDigest(member.runtimePlanSHA256) ||
        (previousMember != 0 && member.sourceContainerUUID <= previousMember)) return false;
    for (const auto& prior : handoff.members) {
      if (prior.sourceContainerUUID >= member.sourceContainerUUID) break;
      if (prior.machineUUID == member.machineUUID || prior.successorContainerUUID == member.successorContainerUUID ||
          prior.sourceContainerUUID == member.successorContainerUUID ||
          prior.successorContainerUUID == member.sourceContainerUUID) return false;
    }
    previousMember = member.sourceContainerUUID;
  }

  uint128_t previousProof = 0;
  for (const auto& proof : handoff.memberProofs) {
    if (!prodigyHotRetainedHandoffMemberProofValid(proof) ||
        (previousProof != 0 && proof.sourceContainerUUID <= previousProof)) return false;
    bool memberFound = false;
    for (const auto& member : handoff.members)
      memberFound |= member.sourceContainerUUID == proof.sourceContainerUUID;
    if (!memberFound) return false;
    previousProof = proof.sourceContainerUUID;
  }
  if (handoff.receipt.phase >= ProdigyHotRetainedHandoffPhase::readbacksVerified &&
      handoff.memberProofs.size() != handoff.members.size()) return false;
  if (handoff.receipt.phase < ProdigyHotRetainedHandoffPhase::readbacksVerified && !handoff.memberProofs.empty()) return false;
  return true;
}

// The operation scope is immutable across phase changes and excludes all
// readback witnesses. Neuron and Brain use it to independently derive each
// staged-import proof.
static bool prodigyComputeHotRetainedHandoffScopeSHA256(const ProdigyHotRetainedHandoff& handoff, String& digest)
{
  if (!prodigyHotRetainedHandoffFieldsValid(handoff)) return false;
  ProdigyHotRetainedHandoff identity = handoff;
  identity.memberProofs.clear();
  identity.receipt = {};
  String bytes;
  return BitseryEngine::serialize(bytes, identity) && prodigyComputeSHA256Hex(bytes, digest);
}

static bool prodigyComputeHotRetainedHandoffMemberProofSHA256(
    const String& scope, const ProdigyHotRetainedHandoffMemberProof& proof, String& digest)
{
  if (!prodigyIsSHA256HexDigest(scope) || proof.sourceContainerUUID == 0 ||
      !prodigyIsSHA256HexDigest(proof.sourceDataSHA256) ||
      !prodigyIsSHA256HexDigest(proof.sourceReplaySHA256) ||
      !prodigyIsSHA256HexDigest(proof.successorDataSHA256) ||
      !prodigyIsSHA256HexDigest(proof.successorReplaySHA256) ||
      proof.successorDevice == 0 || proof.successorInode == 0 ||
      proof.successorUID == 0 || proof.successorUID != proof.successorGID) return false;
  String bytes;
  bytes.snprintf<"{}\n{itoa}\n{}\n{}\n{}\n{}\n{itoa}\n{itoa}\n{itoa}\n{itoa}\n"_ctv>(
      scope, proof.sourceContainerUUID, proof.sourceDataSHA256, proof.sourceReplaySHA256,
      proof.successorDataSHA256, proof.successorReplaySHA256, proof.successorDevice,
      proof.successorInode, uint64_t(proof.successorUID), uint64_t(proof.successorGID));
  return prodigyComputeSHA256Hex(bytes, digest);
}

static bool prodigyHotRetainedHandoffMemberProofsMatchScope(const ProdigyHotRetainedHandoff& handoff)
{
  String scope;
  if (!prodigyComputeHotRetainedHandoffScopeSHA256(handoff, scope)) return false;
  for (const auto& proof : handoff.memberProofs) {
    String expected;
    if (!prodigyComputeHotRetainedHandoffMemberProofSHA256(scope, proof, expected) ||
        expected != proof.proofSHA256) return false;
  }
  return true;
}

static bool prodigyHotRetainedHandoffValid(const ProdigyHotRetainedHandoff& handoff)
{
  if (!prodigyHotRetainedHandoffFieldsValid(handoff) ||
      !prodigyIsSHA256HexDigest(handoff.receipt.proofSHA256) ||
      !prodigyHotRetainedHandoffMemberProofsMatchScope(handoff))
    return false;
  auto unsealed = handoff;
  unsealed.receipt.proofSHA256.clear();
  String bytes, expected;
  return BitseryEngine::serialize(bytes, unsealed) && prodigyComputeSHA256Hex(bytes, expected) &&
      expected == handoff.receipt.proofSHA256;
}

// Computes the durable phase proof after the controller has populated all
// witnesses.  A caller may construct an unsealed request with generation zero
// and an empty proof, but only this helper produces a valid journal record.
static bool prodigyHotRetainedHandoffSetPhase(ProdigyHotRetainedHandoff& handoff,
    ProdigyHotRetainedHandoffPhase phase, uint64_t generation)
{
  if (phase < ProdigyHotRetainedHandoffPhase::prepared || phase > ProdigyHotRetainedHandoffPhase::terminal ||
      generation == 0 || generation == UINT64_MAX) return false;
  handoff.receipt.phase = phase;
  handoff.receipt.generation = generation;
  handoff.receipt.proofSHA256.clear();
  String bytes;
  return prodigyHotRetainedHandoffFieldsValid(handoff) &&
      prodigyHotRetainedHandoffMemberProofsMatchScope(handoff) &&
      BitseryEngine::serialize(bytes, handoff) &&
      prodigyComputeSHA256Hex(bytes, handoff.receipt.proofSHA256);
}

static inline const ProdigyHotRetainedCancellation *prodigyHotRetainedCancellationFor(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID)
{
  const auto entry = std::lower_bound(journal.hotRetainedCancellations.begin(), journal.hotRetainedCancellations.end(),
      operationUUID, [](const auto& receipt, uint128_t id) { return receipt.operationUUID < id; });
  return entry != journal.hotRetainedCancellations.end() && entry->operationUUID == operationUUID ? &*entry : nullptr;
}

static inline bool prodigyMakeHotRetainedCancellation(const ProdigyHotRetainedHandoff& prepared, uint64_t generation,
    ProdigyHotRetainedCancellation& receipt)
{
  if (prepared.receipt.phase != ProdigyHotRetainedHandoffPhase::prepared || !prodigyHotRetainedHandoffValid(prepared) ||
      generation <= prepared.receipt.generation || generation == UINT64_MAX) return false;
  ProdigyHotRetainedCancellation candidate;
  candidate.operationUUID = prepared.operationUUID;
  candidate.preparedGeneration = prepared.receipt.generation;
  candidate.preparedProofSHA256 = prepared.receipt.proofSHA256;
  candidate.generation = generation;
  String encoded;
  if (!BitseryEngine::serialize(encoded, candidate) || !prodigyComputeSHA256Hex(encoded, candidate.proofSHA256)) return false;
  receipt = std::move(candidate);
  return true;
}

static inline bool prodigyHotRetainedCancellationMatches(const ProdigyHotRetainedHandoff& prepared,
    const ProdigyHotRetainedCancellation& receipt)
{
  ProdigyHotRetainedCancellation expected;
  return prodigyMakeHotRetainedCancellation(prepared, receipt.generation, expected) && receipt.sameValue(expected);
}

static bool prodigyValidateContainerRetirementJournal(const ProdigyContainerRetirementJournal& journal);
static const ProdigyContainerRetirementIntent *prodigyFindContainerRetirementIntentInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t containerUUID);
static const ProdigyHotRetainedHandoff *prodigyFindHotRetainedHandoffInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID);

static inline bool prodigyPairedSourceRetirementFenceMatchesRequest(const ProdigyPairedSourceRetirementFence& fence,
    const ProdigyPairedSourceRetirementRequest& request)
{
  return prodigyPairedSourceRetirementRequestValid(request) && fence.operationID == request.operationID &&
      fence.sourceClusterUUID == request.sourceClusterUUID && fence.targetClusterUUID == request.targetClusterUUID &&
      fence.sourceDeploymentID == request.sourceDeploymentID && fence.targetDeploymentID == request.targetDeploymentID &&
      fence.sourceNormalizedPlanSHA256 == request.sourceNormalizedPlanSHA256 && fence.sourceBlobSHA256 == request.sourceBlobSHA256 &&
      fence.sourceBlobBytes == request.sourceBlobBytes && fence.catchupTargetCompensation == request.catchupTargetCompensation &&
      (request.version != 2 || (fence.hasStatefulScope && fence.shardGroup == request.shardGroup &&
       fence.pairIntentSHA256 == request.pairIntentSHA256 && fence.dataAuthoritySHA256 == request.dataAuthoritySHA256));
}

// Call only after journal validation.  Fences are sorted by operation ID;
// source-deployment lookup is a bounded linear scan because deployment IDs
// deliberately have no ordering relationship to random operation IDs.
static const ProdigyPairedSourceRetirementFence *prodigyFindPairedSourceRetirementFenceByOperationInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationID)
{
  if (operationID == 0) return nullptr;
  uint32_t low = 0, high = uint32_t(journal.pairedSourceFences.size());
  while (low < high)
  {
    const uint32_t middle = low + (high - low) / 2;
    if (journal.pairedSourceFences[middle].operationID < operationID) low = middle + 1;
    else high = middle;
  }
  return low < journal.pairedSourceFences.size() && journal.pairedSourceFences[low].operationID == operationID
             ? &journal.pairedSourceFences[low] : nullptr;
}

static const ProdigyPairedSourceRetirementFence *prodigyFindPairedSourceRetirementFenceByDeploymentInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint64_t sourceDeploymentID)
{
  if (sourceDeploymentID == 0) return nullptr;
  for (const auto& fence : journal.pairedSourceFences)
    if (fence.sourceDeploymentID == sourceDeploymentID) return &fence;
  return nullptr;
}

static inline bool prodigyPairedCatchupCompensationFencedInValidatedJournal(const ProdigyContainerRetirementJournal& journal,
    uint64_t deploymentID, uint32_t shardGroup, uint128_t operationID)
{
  const auto *fence = prodigyFindPairedSourceRetirementFenceByOperationInValidatedJournal(journal, operationID);
  return fence && fence->hasStatefulScope && fence->catchupTargetCompensation &&
      fence->sourceDeploymentID == deploymentID && fence->shardGroup == shardGroup;
}

static inline bool prodigyPairedSourceRetirementFenceTerminalInValidatedJournal(const ProdigyContainerRetirementJournal& journal,
    const ProdigyPairedSourceRetirementFence& fence)
{
  return std::all_of(fence.cohort.begin(), fence.cohort.end(), [&](const auto& member) {
    const auto *intent = prodigyFindContainerRetirementIntentInValidatedJournal(journal, member.containerUUID);
    return intent && intent->pairedOperationID == fence.operationID && intent->killAcked;
  });
}

static const ProdigyPairedSourceRetirementFence *prodigyFindPairedSourceRetirementFenceByOperation(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationID)
{
  return prodigyValidateContainerRetirementJournal(journal)
             ? prodigyFindPairedSourceRetirementFenceByOperationInValidatedJournal(journal, operationID) : nullptr;
}

static const ProdigyPairedSourceRetirementFence *prodigyFindPairedSourceRetirementFenceByDeployment(
    const ProdigyContainerRetirementJournal& journal, uint64_t sourceDeploymentID)
{
  return prodigyValidateContainerRetirementJournal(journal)
             ? prodigyFindPairedSourceRetirementFenceByDeploymentInValidatedJournal(journal, sourceDeploymentID) : nullptr;
}

static bool prodigyValidateContainerRetirementJournal(const ProdigyContainerRetirementJournal& journal)
{
  if (!prodigyContainerRetirementJournalVersionSupported(
          journal.version, ProdigyContainerRetirementJournal::hotRetainedVersion) ||
      (journal.intents.empty() && journal.pairedSourceFences.empty() && journal.hotRetainedHandoffs.empty()) ||
      journal.intents.size() > prodigyContainerRetirementJournalMaximumEntries)
  {
    return false;
  }

  uint128_t previousUUID = 0;
  uint64_t totalBootstrapBytes = 0;
  uint32_t pairedIntentCount = 0;
  for (const ProdigyContainerRetirementIntent& intent : journal.intents)
  {
    if ((journal.version < ProdigyContainerRetirementJournal::qualificationVersion &&
         (intent.kind == ProdigyContainerRetirementKind::qualificationStatefulCancellation || intent.qualificationOperationUUID || !intent.qualificationPlacementSHA256.empty())) ||
        (journal.version == ProdigyContainerRetirementJournal::legacyVersion &&
         (intent.kind != ProdigyContainerRetirementKind::statefulTopology || intent.pairedOperationID != 0 ||
          intent.pairedSourceClusterUUID != 0 || intent.pairedTargetClusterUUID != 0 ||
          intent.pairedTargetDeploymentID != 0)) ||
        (journal.version < ProdigyContainerRetirementJournal::statefulVersion &&
         intent.kind == ProdigyContainerRetirementKind::statefulPairedMigration) ||
        prodigyContainerRetirementIntentValid(intent) == false ||
        (previousUUID != 0 && intent.containerUUID <= previousUUID) ||
        intent.bootstrap.size() > prodigyContainerRetirementJournalMaximumPayloadBytes - totalBootstrapBytes)
    {
      return false;
    }
    totalBootstrapBytes += intent.bootstrap.size();
    previousUUID = intent.containerUUID;
    pairedIntentCount += prodigyContainerRetirementIsPaired(intent.kind);
  }
  if (journal.version < ProdigyContainerRetirementJournal::currentVersion)
    return journal.pairedSourceFences.empty() && journal.hotRetainedHandoffs.empty() && journal.hotRetainedCancellations.empty();
  if ((journal.version < ProdigyContainerRetirementJournal::legacyHotRetainedVersion && !journal.hotRetainedHandoffs.empty()) ||
      ((journal.version == ProdigyContainerRetirementJournal::hotRetainedVersion) != !journal.hotRetainedCancellations.empty()) ||
      journal.hotRetainedCancellations.size() > journal.hotRetainedHandoffs.size()) return false;
  if (journal.pairedSourceFences.size() > prodigyContainerRetirementJournalMaximumEntries ||
      (pairedIntentCount != 0 && journal.pairedSourceFences.empty())) return false;
  uint128_t previousOperationID = 0;
  uint32_t cohortCount = 0;
  for (const auto& fence : journal.pairedSourceFences)
  {
    if (!prodigyPairedSourceRetirementFenceValid(fence) ||
        (journal.version < ProdigyContainerRetirementJournal::statefulVersion && fence.hasStatefulScope) ||
        (previousOperationID != 0 && fence.operationID <= previousOperationID) ||
        fence.cohort.size() > prodigyContainerRetirementJournalMaximumEntries - cohortCount) return false;
    // Legacy stateless fences own a whole deployment. Only explicit stateful
    // scopes may coexist for disjoint shards (or later ownership operations).
    for (const auto& prior : journal.pairedSourceFences) {
      if (prior.operationID >= fence.operationID) break;
      if (prior.sourceDeploymentID == fence.sourceDeploymentID &&
          (!prior.hasStatefulScope || !fence.hasStatefulScope)) return false;
    }
    for (const auto& member : fence.cohort)
    {
      const auto *intent = prodigyFindContainerRetirementIntentInValidatedJournal(journal, member.containerUUID);
      if (intent == nullptr || !prodigyContainerRetirementIsPaired(intent->kind) ||
          intent->machineUUID != member.machineUUID || intent->intentGeneration != member.intentGeneration ||
          intent->deploymentID != fence.sourceDeploymentID || intent->pairedOperationID != fence.operationID ||
          intent->pairedSourceClusterUUID != fence.sourceClusterUUID ||
          intent->pairedTargetClusterUUID != fence.targetClusterUUID ||
          intent->pairedTargetDeploymentID != fence.targetDeploymentID ||
          (fence.hasStatefulScope && intent->kind != ProdigyContainerRetirementKind::statefulPairedMigration)) return false;
      if (fence.hasStatefulScope && !intent->killAcked) {
        NeuronContainerBootstrap bootstrap; String bytes, digest;
        if (!BitseryEngine::deserializeSafe(intent->bootstrap, bootstrap) ||
            bootstrap.plan.shardGroup != fence.shardGroup ||
            bootstrap.plan.config.containerBlobSHA256 != fence.sourceBlobSHA256 ||
            bootstrap.plan.config.containerBlobBytes != fence.sourceBlobBytes ||
            !BitseryEngine::serialize(bytes, bootstrap.plan.statefulTopology.dataAuthority) ||
            !prodigyComputeSHA256Hex(bytes, digest) || digest != fence.dataAuthoritySHA256 ||
            (fence.catchupTargetCompensation &&
             (bootstrap.plan.statefulTopology.dataAuthority.mode != StatefulDataAuthorityMode::catchupOnly ||
              bootstrap.plan.statefulTopology.dataAuthority.localClusterUUID != fence.sourceClusterUUID ||
              bootstrap.plan.statefulTopology.dataAuthority.targetClusterUUID != fence.sourceClusterUUID))) return false;
      }
    }
    cohortCount += uint32_t(fence.cohort.size());
    previousOperationID = fence.operationID;
  }
  if (cohortCount != pairedIntentCount) return false;
  for (const auto& intent : journal.intents)
  {
    if (!prodigyContainerRetirementIsPaired(intent.kind)) continue;
    const auto *fence = prodigyFindPairedSourceRetirementFenceByOperationInValidatedJournal(journal, intent.pairedOperationID);
    if (fence == nullptr || fence->sourceDeploymentID != intent.deploymentID) return false;
  }
  uint128_t previousCancellation = 0;
  for (const auto& release : journal.hotRetainedCancellations) {
    if (!release.operationUUID || release.operationUUID <= previousCancellation) return false;
    const auto prepared = std::find_if(journal.hotRetainedHandoffs.begin(), journal.hotRetainedHandoffs.end(),
        [&](const auto& handoff) { return handoff.operationUUID == release.operationUUID; });
    if (prepared == journal.hotRetainedHandoffs.end() || !prodigyHotRetainedCancellationMatches(*prepared, release)) return false;
    previousCancellation = release.operationUUID;
  }
  uint128_t previousHotOperation = 0;
  for (const auto& handoff : journal.hotRetainedHandoffs) {
    if (!prodigyHotRetainedHandoffValid(handoff) ||
        (previousHotOperation != 0 && handoff.operationUUID <= previousHotOperation)) return false;
    for (const auto& prior : journal.hotRetainedHandoffs) {
      if (prior.operationUUID >= handoff.operationUUID) break;
      const bool bothActive = !prodigyHotRetainedCancellationFor(journal, prior.operationUUID) &&
          !prodigyHotRetainedCancellationFor(journal, handoff.operationUUID);
      if (bothActive && (prior.sourceDeploymentID == handoff.sourceDeploymentID ||
          prior.sourceDeploymentID == handoff.successorDeploymentID ||
          prior.successorDeploymentID == handoff.sourceDeploymentID ||
          prior.successorDeploymentID == handoff.successorDeploymentID)) return false;
      for (const auto& old : prior.members) for (const auto& member : handoff.members) {
        if (old.successorContainerUUID == member.successorContainerUUID ||
            old.successorContainerUUID == member.sourceContainerUUID ||
            old.sourceContainerUUID == member.successorContainerUUID ||
            (old.machineUUID == member.machineUUID && old.successorFragment == member.successorFragment &&
             bothActive && prodigyHotRetainedReservesFragment(prior) && prodigyHotRetainedReservesFragment(handoff))) return false;
      }
    }
    previousHotOperation = handoff.operationUUID;
  }
  return true;
}

static inline bool prodigyHotRetainedSuccessorUUIDReserved(const ProdigyContainerRetirementJournal& journal, uint128_t uuid)
{
  for (const auto& handoff : journal.hotRetainedHandoffs) for (const auto& member : handoff.members)
    if (member.successorContainerUUID == uuid) return true;
  return false;
}

static inline std::bitset<256> prodigyHotRetainedFragmentReservations(
    const ProdigyContainerRetirementJournal& journal, uint128_t machineUUID, bool releaseSettled = true)
{
  std::bitset<256> reserved;
  for (const auto& handoff : journal.hotRetainedHandoffs) {
    const bool cancelled = prodigyHotRetainedCancellationFor(journal, handoff.operationUUID) != nullptr;
    // Cancellation and terminal reconciliation both release a physical
    // fragment.  The in-memory authority changes before its persistence and
    // peer acknowledgements do, so retain the slot until that shared release
    // barrier is settled. UUIDs remain historical independently.
    if (releaseSettled && (cancelled || !prodigyHotRetainedReservesFragment(handoff))) continue;
    for (const auto& member : handoff.members)
      if (member.machineUUID == machineUUID) reserved.set(member.successorFragment);
  }
  return reserved;
}

static inline bool prodigyHotRetainedRuntimeConflicts(const ProdigyContainerRetirementJournal& journal,
    uint128_t machineUUID, const ContainerPlan& plan)
{
  const uint64_t deploymentID = plan.config.deploymentID();
  bool cancelledTarget = false, currentTarget = false;
  for (const auto& handoff : journal.hotRetainedHandoffs) {
    const bool successor = deploymentID == handoff.successorDeploymentID;
    const bool cancelled = prodigyHotRetainedCancellationFor(journal, handoff.operationUUID) != nullptr;
    const bool holdsFragments = prodigyHotRetainedReservesFragment(handoff) && !cancelled;
    cancelledTarget |= successor && cancelled;
    currentTarget |= successor && !cancelled;
    bool exactMember = false;
    for (const auto& member : handoff.members) {
      if (plan.uuid != member.successorContainerUUID &&
          !(holdsFragments && machineUUID == member.machineUUID && plan.fragment == member.successorFragment)) continue;
      exactMember = successor && plan.uuid == member.successorContainerUUID && machineUUID == member.machineUUID &&
          plan.fragment == member.successorFragment;
      if (!exactMember || handoff.receipt.phase < ProdigyHotRetainedHandoffPhase::successorAdmitted) return true;
    }
    if (successor && holdsFragments && !exactMember) return true;
  }
  // An abandoned target never owned a live runtime. Only a later independent
  // handoff can establish admission for the same deployment identity.
  return cancelledTarget && !currentTarget;
}

// This performs no validation or bootstrap decoding. Call it only after the
// journal entered through prodigyParse..., prodigyMerge..., or an equivalent
// one-time validation boundary.
static const ProdigyContainerRetirementIntent *prodigyFindContainerRetirementIntentInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t containerUUID)
{
  if (containerUUID == 0)
  {
    return nullptr;
  }
  uint32_t low = 0;
  uint32_t high = uint32_t(journal.intents.size());
  while (low < high)
  {
    const uint32_t middle = low + (high - low) / 2;
    const uint128_t candidate = journal.intents[middle].containerUUID;
    if (candidate < containerUUID)
    {
      low = middle + 1;
    }
    else
    {
      high = middle;
    }
  }
  return low < journal.intents.size() && journal.intents[low].containerUUID == containerUUID
             ? &journal.intents[low]
             : nullptr;
}

static const ProdigyHotRetainedHandoff *prodigyFindHotRetainedHandoffInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID)
{
  if (operationUUID == 0) return nullptr;
  uint32_t low = 0, high = uint32_t(journal.hotRetainedHandoffs.size());
  while (low < high) {
    const uint32_t middle = low + (high - low) / 2;
    if (journal.hotRetainedHandoffs[middle].operationUUID < operationUUID) low = middle + 1;
    else high = middle;
  }
  return low < journal.hotRetainedHandoffs.size() && journal.hotRetainedHandoffs[low].operationUUID == operationUUID
      ? &journal.hotRetainedHandoffs[low] : nullptr;
}

static const ProdigyHotRetainedHandoff *prodigyFindHotRetainedHandoff(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID)
{
  return prodigyValidateContainerRetirementJournal(journal)
      ? prodigyFindHotRetainedHandoffInValidatedJournal(journal, operationUUID) : nullptr;
}

static bool prodigyHotRetainedHandoffWriterFencedInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID)
{
  const auto *handoff = prodigyFindHotRetainedHandoffInValidatedJournal(journal, operationUUID);
  return handoff && handoff->receipt.phase >= ProdigyHotRetainedHandoffPhase::writerFenced;
}

static bool prodigyHotRetainedHandoffReadbacksVerifiedInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID)
{
  const auto *handoff = prodigyFindHotRetainedHandoffInValidatedJournal(journal, operationUUID);
  return handoff && handoff->receipt.phase >= ProdigyHotRetainedHandoffPhase::readbacksVerified &&
      handoff->memberProofs.size() == handoff->members.size();
}

static bool prodigyHotRetainedHandoffSuccessorAdmittedInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t operationUUID)
{
  const auto *handoff = prodigyFindHotRetainedHandoffInValidatedJournal(journal, operationUUID);
  return handoff && handoff->receipt.phase >= ProdigyHotRetainedHandoffPhase::successorAdmitted;
}

static const ProdigyContainerRetirementIntent *prodigyFindContainerRetirementIntent(
    const ProdigyContainerRetirementJournal& journal, uint128_t containerUUID)
{
  return prodigyValidateContainerRetirementJournal(journal)
             ? prodigyFindContainerRetirementIntentInValidatedJournal(journal, containerUUID)
             : nullptr;
}

static bool prodigyContainerRetirementJournalContainsExact(
    const ProdigyContainerRetirementJournal& journal,
    const ProdigyContainerRetirementIntent& expected)
{
  const ProdigyContainerRetirementIntent *actual =
      prodigyFindContainerRetirementIntent(journal, expected.containerUUID);
  return actual != nullptr && actual->sameIdentity(expected) &&
         (expected.killAcked ? actual->killAcked :
                              (actual->killAcked == false && actual->bootstrap.equals(expected.bootstrap)));
}

static bool prodigyHotRetainedHandoffProgresses(const ProdigyHotRetainedHandoff& oldHandoff,
    const ProdigyHotRetainedHandoff& newHandoff)
{
  if (!oldHandoff.sameIdentity(newHandoff) ||
      newHandoff.receipt.phase < oldHandoff.receipt.phase ||
      newHandoff.receipt.generation < oldHandoff.receipt.generation ||
      (newHandoff.receipt.phase == oldHandoff.receipt.phase &&
       !oldHandoff.receipt.sameValue(newHandoff.receipt)) ||
      (newHandoff.receipt.phase > oldHandoff.receipt.phase &&
       (uint8_t(newHandoff.receipt.phase) != uint8_t(oldHandoff.receipt.phase) + 1 ||
        newHandoff.receipt.generation <= oldHandoff.receipt.generation))) return false;
  for (const auto& oldProof : oldHandoff.memberProofs) {
    const auto found = std::find_if(newHandoff.memberProofs.begin(), newHandoff.memberProofs.end(),
        [&](const auto& candidate) { return candidate.sourceContainerUUID == oldProof.sourceContainerUUID; });
    if (found == newHandoff.memberProofs.end() || !oldProof.sameValue(*found)) return false;
  }
  return true;
}

// Incoming records are a complete replacement only when they retain every
// durable intent.  Acknowledgment is monotonic; its bootstrap may be cleared
// only on that transition. There is deliberately no GC path until runtime
// replication gains a generation-bound tombstone fence.
static bool prodigyMergeContainerRetirementJournal(
    const ProdigyContainerRetirementJournal& current,
    const ProdigyContainerRetirementJournal& incoming,
    ProdigyContainerRetirementJournal& merged)
{
  if (prodigyValidateContainerRetirementJournal(current) == false ||
      prodigyValidateContainerRetirementJournal(incoming) == false)
  {
    return false;
  }

  for (const ProdigyContainerRetirementIntent& oldIntent : current.intents)
  {
    const ProdigyContainerRetirementIntent *newIntent =
        prodigyFindContainerRetirementIntentInValidatedJournal(incoming, oldIntent.containerUUID);
    if (newIntent == nullptr || oldIntent.sameIdentity(*newIntent) == false ||
        (oldIntent.killAcked && newIntent->killAcked == false) ||
        // Bootstrap is immutable while unacknowledged. The one legal
        // transition is a kill ACK, which clears it to shrink the terminal
        // fence without altering the source identity.
        (oldIntent.killAcked == false && newIntent->killAcked == false &&
         oldIntent.bootstrap.equals(newIntent->bootstrap) == false))
    {
      return false;
    }
  }

  for (const auto& oldFence : current.pairedSourceFences)
  {
    const auto *newFence = prodigyFindPairedSourceRetirementFenceByOperationInValidatedJournal(
        incoming, oldFence.operationID);
    if (newFence == nullptr || oldFence.sameIdentity(*newFence) == false) return false;
  }

  for (const auto& oldHandoff : current.hotRetainedHandoffs)
  {
    const auto *newHandoff = prodigyFindHotRetainedHandoffInValidatedJournal(incoming, oldHandoff.operationUUID);
    if (newHandoff == nullptr || !prodigyHotRetainedHandoffProgresses(oldHandoff, *newHandoff)) return false;
  }

  for (const auto& oldRelease : current.hotRetainedCancellations) {
    const auto *newRelease = prodigyHotRetainedCancellationFor(incoming, oldRelease.operationUUID);
    if (!newRelease || !oldRelease.sameValue(*newRelease)) return false;
  }
  merged = incoming;
  return true;
}

// Promotes a validated legacy journal to v7, then atomically retains or
// advances one sorted Hot handoff.  There is no erase path: restart recovery
// must continue seeing every sealed predecessor fence.
static bool prodigyUpsertHotRetainedHandoff(ProdigyContainerRetirementJournal& journal,
    const ProdigyHotRetainedHandoff& handoff)
{
  const bool emptyJournal = journal.intents.empty() && journal.pairedSourceFences.empty() && journal.hotRetainedHandoffs.empty();
  if ((!emptyJournal && !prodigyValidateContainerRetirementJournal(journal)) || !prodigyHotRetainedHandoffValid(handoff)) return false;
  const ProdigyContainerRetirementJournal current = journal;
  ProdigyContainerRetirementJournal candidate = journal;
  candidate.version = std::max(candidate.version, ProdigyContainerRetirementJournal::legacyHotRetainedVersion);
  auto existing = std::find_if(candidate.hotRetainedHandoffs.begin(), candidate.hotRetainedHandoffs.end(),
      [&](const auto& entry) { return entry.operationUUID == handoff.operationUUID; });
  if (existing == candidate.hotRetainedHandoffs.end()) candidate.hotRetainedHandoffs.push_back(handoff);
  else {
    if (!prodigyHotRetainedHandoffProgresses(*existing, handoff)) return false;
    *existing = handoff;
  }
  std::sort(candidate.hotRetainedHandoffs.begin(), candidate.hotRetainedHandoffs.end(),
      [](const auto& left, const auto& right) { return left.operationUUID < right.operationUUID; });
  ProdigyContainerRetirementJournal merged;
  if (!prodigyValidateContainerRetirementJournal(candidate)) return false;
  if (emptyJournal) journal = candidate;
  else {
    if (!prodigyMergeContainerRetirementJournal(current, candidate, merged)) return false;
    journal = merged;
  }
  return true;
}

static bool prodigyCancelHotRetainedReservation(ProdigyContainerRetirementJournal& journal,
    const ProdigyHotRetainedHandoff& expected, uint64_t generation, ProdigyHotRetainedCancellation& receipt)
{
  const auto *prepared = prodigyFindHotRetainedHandoffInValidatedJournal(journal, expected.operationUUID);
  if (!prepared || !prepared->sameIdentity(expected) || !prepared->receipt.sameValue(expected.receipt) ||
      prodigyHotRetainedCancellationFor(journal, expected.operationUUID)) return false;
  ProdigyHotRetainedCancellation release;
  if (!prodigyMakeHotRetainedCancellation(*prepared, generation, release)) return false;
  auto candidate = journal;
  candidate.version = ProdigyContainerRetirementJournal::hotRetainedVersion;
  candidate.hotRetainedCancellations.push_back(release);
  std::sort(candidate.hotRetainedCancellations.begin(), candidate.hotRetainedCancellations.end(),
      [](const auto& lhs, const auto& rhs) { return lhs.operationUUID < rhs.operationUUID; });
  ProdigyContainerRetirementJournal merged;
  if (!prodigyMergeContainerRetirementJournal(journal, candidate, merged)) return false;
  journal = std::move(merged);
  receipt = std::move(release);
  return true;
}

static bool prodigyContainerRetirementJournalCarrier(const TaskExecutionRecord& carrier)
{
  return carrier.executionID == prodigyContainerRetirementJournalExecutionID &&
         carrier.applicationID == 0 &&
         carrier.versionID == prodigyContainerRetirementJournalVersionID &&
         carrier.policy == TaskExecutionPolicy::runOnce && carrier.terminal() &&
         carrier.expiresAtMs == 0;
}

static bool prodigyParseContainerRetirementJournalCarrier(
    const TaskExecutionRecord& carrier, ProdigyContainerRetirementJournal& journal)
{
  journal = {};
  return prodigyContainerRetirementJournalCarrier(carrier) &&
         carrier.fingerprint.size() <= prodigyContainerRetirementJournalMaximumPayloadBytes &&
         BitseryEngine::deserializeSafe(carrier.fingerprint, journal) &&
         prodigyValidateContainerRetirementJournal(journal);
}

static bool prodigyWriteContainerRetirementJournalCarrier(
    TaskExecutionRecord& carrier,
    const ProdigyContainerRetirementJournal& journal,
    int64_t nowMs)
{
  if (prodigyValidateContainerRetirementJournal(journal) == false || nowMs < 0)
  {
    return false;
  }

  ProdigyContainerRetirementJournal serializable = journal;
  String fingerprint = {};
  BitseryEngine::serialize(fingerprint, serializable);
  // Preserve room for every outstanding preparation to abandon its hold,
  // including when an unrelated retirement later fills the same carrier.
  const size_t prepared = std::count_if(journal.hotRetainedHandoffs.begin(), journal.hotRetainedHandoffs.end(),
      [&](const auto& handoff) {
        return handoff.receipt.phase == ProdigyHotRetainedHandoffPhase::prepared &&
            !prodigyHotRetainedCancellationFor(journal, handoff.operationUUID);
      });
  constexpr size_t maxLengthPrefix = 4;
  constexpr size_t maxReleaseBytes = 16 + 8 + maxLengthPrefix + 64 + 8 + maxLengthPrefix + 64;
  const size_t releaseBudget = prepared ? maxLengthPrefix + prepared * maxReleaseBytes : 0;
  if (fingerprint.size() + releaseBudget > prodigyContainerRetirementJournalMaximumPayloadBytes)
  {
    return false;
  }
  ProdigyContainerRetirementJournal checked = {};
  if (BitseryEngine::deserializeSafe(fingerprint, checked) == false ||
      prodigyValidateContainerRetirementJournal(checked) == false)
  {
    return false;
  }

  carrier = {};
  carrier.executionID = prodigyContainerRetirementJournalExecutionID;
  carrier.applicationID = 0;
  carrier.versionID = prodigyContainerRetirementJournalVersionID;
  carrier.policy = TaskExecutionPolicy::runOnce;
  carrier.state = TaskExecutionState::cancelled;
  carrier.fingerprint = std::move(fingerprint);
  carrier.acceptedAtMs = nowMs;
  carrier.updatedAtMs = nowMs;
  carrier.completedAtMs = nowMs;
  carrier.expiresAtMs = 0;
  return prodigyContainerRetirementJournalCarrier(carrier) &&
         prodigyParseContainerRetirementJournalCarrier(carrier, checked);
}

static inline bool prodigyStatefulRetirementTombstonesWitnessed(const ProdigyMasterAuthorityRuntimeState& state)
{
  ProdigyContainerRetirementJournal journal;
  auto carrier = state.taskExecutions.find(prodigyContainerRetirementJournalExecutionID);
  if (carrier != state.taskExecutions.end() && !prodigyParseContainerRetirementJournalCarrier(carrier->second, journal)) return false;
  for (const auto& authority : state.statefulServingAuthorities) {
    if (!authority.sourceRetired) continue;
    const auto *fence = prodigyFindPairedSourceRetirementFenceByOperationInValidatedJournal(journal, authority.dataAuthority.operationUUID);
    if (!fence || fence->sourceDeploymentID != authority.deploymentID ||
        (fence->hasStatefulScope && (fence->shardGroup != authority.dataAuthority.shardGroup ||
         fence->pairIntentSHA256 != authority.pairIntentSHA256 ||
         (fence->catchupTargetCompensation != (authority.dataAuthority.mode == StatefulDataAuthorityMode::catchupOnly)))) ||
        !std::all_of(fence->cohort.begin(), fence->cohort.end(), [&](const auto& member) {
          const auto *intent = prodigyFindContainerRetirementIntentInValidatedJournal(journal, member.containerUUID);
          return intent && intent->kind == ProdigyContainerRetirementKind::statefulPairedMigration && intent->killAcked;
        })) return false;
    if (fence->hasStatefulScope) {
      String bytes, digest; auto data = authority.dataAuthority;
      if (!BitseryEngine::serialize(bytes, data) || !prodigyComputeSHA256Hex(bytes, digest) || digest != fence->dataAuthoritySHA256) return false;
    }
  }
  return true;
}

static bool prodigyStoreContainerRetirementJournalCarrier(
    bytell_hash_map<uint64_t, TaskExecutionRecord>& taskExecutions,
    const ProdigyContainerRetirementJournal& journal,
    int64_t nowMs)
{
  auto existing = taskExecutions.find(prodigyContainerRetirementJournalExecutionID);
  if (existing != taskExecutions.end() &&
      prodigyContainerRetirementJournalCarrier(existing->second) == false)
  {
    return false;
  }

  if (existing != taskExecutions.end())
  {
    ProdigyContainerRetirementJournal previous = {};
    if (prodigyParseContainerRetirementJournalCarrier(existing->second, previous) == false)
    {
      return false;
    }
    ProdigyContainerRetirementJournal merged = {};
    if (prodigyMergeContainerRetirementJournal(previous, journal, merged) == false)
    {
      return false;
    }
  }

  TaskExecutionRecord carrier = {};
  if (prodigyWriteContainerRetirementJournalCarrier(carrier, journal, nowMs) == false)
  {
    return false;
  }
  taskExecutions.insert_or_assign(prodigyContainerRetirementJournalExecutionID, std::move(carrier));
  return true;
}
