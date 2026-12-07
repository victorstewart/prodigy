#include <networking/includes.h>
#include <services/prodigy.h>
#include <prodigy/cousin.session.h>
#include <prodigy/types.h>
#include <prodigy/wire.h>
#include <prodigy/sha256.digest.h>

#pragma once

namespace ProdigyIngressValidation {
constexpr static uint32_t maxMetricPairsPerFrame = 1024;
constexpr static uint32_t maxContainerMessagePayloadBytes = 1U << 20;

template <typename T>
static bool extractFixed(uint8_t *& cursor, uint8_t *terminal, T& value)
{
  static_assert(std::is_trivially_copyable_v<T>);

  constexpr uintptr_t alignmentMask = uintptr_t(alignof(T) - 1);
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if ((terminal - alignedCursor) < ptrdiff_t(sizeof(T)))
  {
    return false;
  }

  memcpy(&value, alignedCursor, sizeof(T));
  cursor = alignedCursor + sizeof(T);
  return true;
}

template <typename LengthType = uint32_t>
static bool consumeVariable(uint8_t *& cursor, uint8_t *terminal)
{
  LengthType rawLength = 0;
  if (extractFixed(cursor, terminal, rawLength) == false)
  {
    return false;
  }

  if constexpr (std::is_signed_v<LengthType>)
  {
    if (rawLength < 0)
    {
      return false;
    }
  }

  uint64_t payloadLength = uint64_t(rawLength);
  constexpr uintptr_t alignmentMask = uintptr_t(Alignment::eight) - 1;
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if (payloadLength > uint64_t(terminal - alignedCursor))
  {
    return false;
  }

  cursor = alignedCursor + payloadLength;
  return true;
}

template <typename LengthType = uint32_t>
static bool extractVariableStringView(uint8_t *& cursor, uint8_t *terminal, String& value)
{
  LengthType rawLength = 0;
  if (extractFixed(cursor, terminal, rawLength) == false)
  {
    return false;
  }

  if constexpr (std::is_signed_v<LengthType>)
  {
    if (rawLength < 0)
    {
      return false;
    }
  }

  uint64_t payloadLength = uint64_t(rawLength);
  constexpr uintptr_t alignmentMask = uintptr_t(Alignment::eight) - 1;
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if (payloadLength > uint64_t(terminal - alignedCursor))
  {
    return false;
  }

  value.setInvariant(alignedCursor, payloadLength);
  cursor = alignedCursor + payloadLength;
  return true;
}

template <typename LengthType = uint32_t>
static bool consumeVariableBounded(uint8_t *& cursor, uint8_t *terminal, uint64_t maxPayloadLength)
{
  LengthType rawLength = 0;
  if (extractFixed(cursor, terminal, rawLength) == false)
  {
    return false;
  }

  if constexpr (std::is_signed_v<LengthType>)
  {
    if (rawLength < 0)
    {
      return false;
    }
  }

  uint64_t payloadLength = uint64_t(rawLength);
  if (payloadLength > maxPayloadLength)
  {
    return false;
  }

  constexpr uintptr_t alignmentMask = uintptr_t(Alignment::eight) - 1;
  uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
  uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

  if (alignedCursor > terminal)
  {
    return false;
  }

  if (payloadLength > uint64_t(terminal - alignedCursor))
  {
    return false;
  }

  cursor = alignedCursor + payloadLength;
  return true;
}

static bool consumeMetricPairs(uint8_t *& cursor, uint8_t *terminal, uint32_t maxPairs = maxMetricPairsPerFrame)
{
  uint32_t nPairs = 0;
  while (cursor < terminal)
  {
    uint64_t metricKey = 0;
    uint64_t metricValue = 0;

    if (nPairs >= maxPairs)
    {
      return false;
    }

    if (extractFixed(cursor, terminal, metricKey) == false)
    {
      return false;
    }

    if (extractFixed(cursor, terminal, metricValue) == false)
    {
      return false;
    }

    nPairs += 1;
  }

  return (cursor == terminal);
}

static bool consumeBytes(uint8_t *& cursor, uint8_t *terminal, uint64_t length)
{
  if (length > uint64_t(terminal - cursor))
  {
    return false;
  }

  cursor += length;
  return true;
}

static bool consumeContainerPairingPayload(uint8_t *& cursor, uint8_t *terminal, bool includesPort)
{
  if (cursor == nullptr || terminal == nullptr || cursor > terminal)
  {
    return false;
  }

  uint128_t secret = 0;
  uint128_t address = 0;
  uint64_t service = 0;
  uint16_t applicationID = 0;
  bool activate = false;
  bool ok = false;

  if (includesPort)
  {
    uint16_t port = 0;
    ok = ProdigyWire::deserializeSubscriptionPairingPayload(
        cursor,
        uint64_t(terminal - cursor),
        secret,
        address,
        service,
        port,
        applicationID,
        activate);
  }
  else
  {
    ok = ProdigyWire::deserializeAdvertisementPairingPayload(
        cursor,
        uint64_t(terminal - cursor),
        secret,
        address,
        service,
        applicationID,
        activate);
  }

  if (ok == false)
  {
    return false;
  }

  cursor = terminal;
  return true;
}

static bool consumeNeuronPairingControlPayload(uint8_t *& cursor, uint8_t *terminal, bool includesPort)
{
  uint128_t secret = 0;
  uint128_t address = 0;
  uint64_t service = 0;
  uint16_t applicationID = 0;
  bool activate = false;
  bool replayRuntime = false;
  bool ok = false;

  if (includesPort)
  {
    uint16_t port = 0;
    ok = ProdigyWire::deserializeSubscriptionPairingControlPayload(
        cursor, uint64_t(terminal - cursor), secret, address, service, port, applicationID, activate, replayRuntime);
  }
  else
  {
    ok = ProdigyWire::deserializeAdvertisementPairingControlPayload(
        cursor, uint64_t(terminal - cursor), secret, address, service, applicationID, activate, replayRuntime);
  }

  if (ok)
  {
    cursor = terminal;
  }
  return ok;
}

static bool validateMothershipPayload(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (MothershipTopic(rawTopic))
  {
    case MothershipTopic::commitGlobalSingleWriterMembership:
    case MothershipTopic::globalSingleWriterPlacement:
    case MothershipTopic::globalSingleWriterControl:
      return consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
    case MothershipTopic::statefulDataAuthority:
      return consumeVariableBounded(cursor, terminal, 2 * 1024 * 1024) &&
             (cursor == terminal || consumeVariable(cursor, terminal)) && cursor == terminal;
    case MothershipTopic::statefulStoreProofRecovery:
    case MothershipTopic::statefulStoreSourceCut:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case MothershipTopic::statefulStoreReseed:
      return consumeVariableBounded(cursor, terminal, 128) && cursor == terminal;
    case MothershipTopic::statefulStoreSeedPairingPreflight:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case MothershipTopic::applyNametagAllMastersSeedAuthority:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case MothershipTopic::nametagQualification:
    case MothershipTopic::crossClusterPathFault:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case MothershipTopic::configure:
    case MothershipTopic::upsertMachineSchemas:
    case MothershipTopic::deltaMachineBudget:
    case MothershipTopic::deleteMachineSchema:
    case MothershipTopic::measureApplication:
    case MothershipTopic::addMachines:
    case MothershipTopic::reserveApplicationID:
    case MothershipTopic::reserveServiceID:
    case MothershipTopic::upsertTlsVaultFactory:
    case MothershipTopic::upsertApiCredentialSet:
    case MothershipTopic::credentialExpiryNotices:
    case MothershipTopic::mintClientTlsIdentity:
    case MothershipTopic::registerRoutableSubnet:
    case MothershipTopic::unregisterRoutableSubnet:
    case MothershipTopic::upsertDNSBinding:
    case MothershipTopic::deleteDNSBinding:
    case MothershipTopic::presentACMEDNS01Challenge:
    case MothershipTopic::cleanupACMEDNS01Challenge:
    case MothershipTopic::importACMELineage:
    case MothershipTopic::configureMothershipTunnelProvider:
    case MothershipTopic::pullContainerLogs:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::updateProdigy:
      {
        String first = {};
        if (!extractVariableStringView(cursor, terminal, first)) return false;
        // Preserve the legacy single-bundle shape. A tagged request has an
        // exact trailing layout, which legacy ingress rejects before staging.
        if (!first.equals(String(ProdigyUpdateSelfConcurrencyRequestTag))) return cursor == terminal;
        uint8_t concurrency = 0;
        return extractFixed(cursor, terminal, concurrency) &&
               concurrency >= ProdigyUpdateSelfMinimumConcurrency &&
               concurrency <= ProdigyUpdateSelfMaximumConcurrency &&
               consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::spinApplication:
      {
        uint16_t applicationID = 0;
        if (extractFixed(cursor, terminal, applicationID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case MothershipTopic::destroyApplication:
    case MothershipTopic::pullApplicationReport:
      {
        uint16_t applicationID = 0;
        if (extractFixed(cursor, terminal, applicationID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case MothershipTopic::cancelDeployment:
    case MothershipTopic::recoverMaterializedStatefulDeployment:
    case MothershipTopic::rearmRetainedStatefulDeployment:
    case MothershipTopic::repairLocalBundleRecoveryWitness:
    case MothershipTopic::commitDeploymentPlacementPolicy:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::updateProdigyAdmitted:
      {
        return consumeVariable(cursor, terminal) && consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::pullTaskReport:
      {
        uint64_t deploymentID = 0;
        return extractFixed(cursor, terminal, deploymentID) && cursor == terminal;
      }
    case MothershipTopic::pullDeploymentIdentity:
      {
        uint64_t deploymentID = 0;
        if (!extractFixed(cursor, terminal, deploymentID) || deploymentID == 0) return false;
        if (cursor == terminal) return true;
        uint32_t requestedVersion = 0;
        return extractFixed(cursor, terminal, requestedVersion) && cursor == terminal &&
            (requestedVersion == 6 || requestedVersion == 7);
      }
    // Retired cross-cluster stateless admission and paired source-retirement
    // frames. Their slots stay reserved; every payload is rejected.
    case MothershipTopic::reserved37:
    case MothershipTopic::reserved38:
    case MothershipTopic::reserved39:
    case MothershipTopic::reserved40:
      {
        return false;
      }
    case MothershipTopic::enrollClusterPair:
    case MothershipTopic::pullClusterPairEnrollment:
    case MothershipTopic::revokeClusterPair:
    case MothershipTopic::pullClusterPairRevocation:
    case MothershipTopic::rotateClusterPairEpoch:
    case MothershipTopic::pullClusterPairEpochRotation:
    case MothershipTopic::commitLocalCousinServicePermission:
    case MothershipTopic::pullLocalCousinServicePermission:
    case MothershipTopic::pullCousinCounterparts:
    case MothershipTopic::requestTransportCredentialLifecycle:
    case MothershipTopic::pullTransportCredentialLifecycle:
    case MothershipTopic::commitCousinRoute:
    case MothershipTopic::pullCousinRoute:
    case MothershipTopic::pullCrossClusterMasqueGatewayAuthority:
    case MothershipTopic::pullCrossClusterMasqueGatewayReadiness:
    case MothershipTopic::pullCrossClusterPrivateBGPWithdrawalReceipt:
      {
        String encoded;
        return extractVariableStringView(cursor, terminal, encoded) && encoded.size() <= 4096 && cursor == terminal;
      }
    case MothershipTopic::commitCrossClusterMasqueGatewayAuthority:
      {
        String encoded;
        // The first argument remains the small typed authority request.  The
        // second is the verified Discombobulator artifact bound to that same
        // commit.  The enclosing control-frame limit is the artifact bound.
        return extractVariableStringView(cursor, terminal, encoded) &&
            encoded.size() <= 4096 && consumeVariable(cursor, terminal) &&
            cursor == terminal;
      }
    case MothershipTopic::pullUpgradeAdmissionReport:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case MothershipTopic::pullClusterReport:
    case MothershipTopic::pullUpgradeRolloutReport:
    case MothershipTopic::pullRoutableSubnets:
    case MothershipTopic::pullRoutableResourceLeases:
    case MothershipTopic::pullDNSBindings:
    case MothershipTopic::teardownDNSBindings:
      {
        return (cursor == terminal);
      }
    default:
      {
        return false;
      }
  }
}

static bool validateBrainPayload(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (BrainTopic(rawTopic))
  {
    case BrainTopic::replicateMetricsAppend:
      {
        uint64_t deploymentID = 0;
        uint128_t containerUUID = 0;
        int64_t sampleTimeMs = 0;
        uint64_t metricKey = 0;
        uint64_t metricValue = 0;

        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, sampleTimeMs) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, metricKey) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, metricValue) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateContainerHealthy:
    case BrainTopic::replicateContainerRuntimeReady:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateContainerRuntimeState:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateDeployment:
      {
        if ((terminal - args) == ptrdiff_t(sizeof(uint64_t)))
        {
          uint64_t deploymentID = 0;
          if (extractFixed(cursor, terminal, deploymentID) == false)
          {
            return false;
          }
          return (cursor == terminal);
        }

        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateSystemContainerArtifact:
      {
        uint8_t rawKind = 0;
        uint64_t bytes = 0;
        if (extractFixed(cursor, terminal, rawKind) == false ||
            (rawKind != uint8_t(SystemContainerKind::mothershipTunnelProvider) &&
             rawKind != uint8_t(SystemContainerKind::crossClusterMasqueGateway)))
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, bytes) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::cullDeployment:
      {
        uint64_t deploymentID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::reconcileState:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case BrainTopic::registration:
      {
        uint128_t uuid = 0;
        int64_t boottimens = 0;
        uint64_t version = 0;
        uint128_t existingMasterUUID = 0;

        if (extractFixed(cursor, terminal, uuid) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, boottimens) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, version) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, existingMasterUUID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::advertiseCapabilities:
    case BrainTopic::acknowledgeCapabilities:
      {
        uint64_t capabilities = 0;
        return extractFixed(cursor, terminal, capabilities) && cursor == terminal;
      }
    case BrainTopic::peerAddressCandidates:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::masterMissing:
      {
        if (cursor == terminal)
        {
          return true;
        }

        bool isMissing = false;
        if (extractFixed(cursor, terminal, isMissing) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::observeAuthorityElection:
      {
        uint8_t response = 0;
        uint64_t nonce = 0, generation = 0;
        String digest;
        if (!extractFixed(cursor, terminal, response) || response > 1 ||
            !extractFixed(cursor, terminal, nonce) || nonce == 0 ||
            !extractFixed(cursor, terminal, generation) ||
            !extractVariableStringView(cursor, terminal, digest) || cursor != terminal) return false;
        return response ? generation != 0 && prodigyIsSHA256HexDigest(digest) :
                          generation == 0 && digest.empty();
      }
    case BrainTopic::peerHeartbeat:
      {
        bool isResponse = false;
        uint64_t heartbeatNonce = 0;
        if (extractFixed(cursor, terminal, isResponse) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, heartbeatNonce) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::updateBundle:
      {
        if (cursor == terminal)
        {
          return true;
        }

        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::transitionToNewBundle:
      {
        if (cursor == terminal)
        {
          return true;
        }

        uint8_t marker = 0;
        if (extractFixed(cursor, terminal, marker) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::relinquishMasterStatus:
      {
        if (cursor == terminal)
        {
          return true;
        }

        uint8_t marker = 0;
        if (extractFixed(cursor, terminal, marker) == false)
        {
          return false;
        }

        if (cursor == terminal)
        {
          return true;
        }

        uint128_t designatedMasterUUID = 0;
        if (extractFixed(cursor, terminal, designatedMasterUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::observeUpgradeAdmission:
    case BrainTopic::observeUpgradeAdmissionResponse:
    case BrainTopic::replicateBrainConfig:
    case BrainTopic::replicateClusterTopology:
    case BrainTopic::replicateMasterAuthorityState:
    case BrainTopic::replicateMetricsSnapshot:
    case BrainTopic::replicateApplicationServiceReservation:
    case BrainTopic::replicateTlsVaultFactory:
    case BrainTopic::replicateApiCredentialSet:
    case BrainTopic::replicateDeploymentCancellation:
    case BrainTopic::acknowledgeDeploymentCancellation:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::replicateApplicationIDReservation:
      {
        uint16_t applicationID = 0;
        if (extractFixed(cursor, terminal, applicationID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case BrainTopic::reconcileMetrics:
    case BrainTopic::reconcileTd:
    case BrainTopic::replicateTdAppend:
      {
        return true;
      }
    default:
      {
        return false;
      }
  }
}

static bool extractContainerResourceObservation(uint8_t *& cursor, uint8_t *terminal,
    uint128_t& uuid, uint16_t& cores, uint32_t& memoryMB, uint32_t& storageMB, uint8_t& applied)
{
  uint8_t version = 0;
  return extractFixed(cursor, terminal, version) && version == 1 &&
      extractFixed(cursor, terminal, uuid) && uuid != 0 &&
      extractFixed(cursor, terminal, cores) && cores != 0 &&
      extractFixed(cursor, terminal, memoryMB) && memoryMB != 0 &&
      extractFixed(cursor, terminal, storageMB) &&
      extractFixed(cursor, terminal, applied) && applied <= 1 && cursor == terminal;
}

constexpr inline uint8_t solicitWorkerBundleResetReceipt = 3;
constexpr inline uint8_t workerBundleResetResult = 4;
// A retaining reset deliberately keeps the inherited exec carrier alive until
// Brain has replayed its authoritative routes and inventory.  This separate,
// directional round trip is the only way a worker may subsequently discard
// that carrier.
constexpr inline uint8_t retireWorkerBundleResetCarrier = 5;
constexpr inline uint8_t workerBundleResetRetirementResult = 6;

static bool decodeWorkerBundleBinding(uint8_t *& args, uint8_t *terminal,
    ProdigyWorkerBundleTransitionBinding& binding)
{
  String encoded;
  constexpr uint32_t bindingBytes = 3 * 16 + 2 * (1 + 64) + 2 * 8;
  return extractVariableStringView(args, terminal, encoded) && encoded.size() == bindingBytes &&
      BitseryEngine::deserializeSafe(encoded, binding) && prodigyWorkerBundleTransitionBindingValid(binding);
}

struct WorkerBundleResetReceipt {
  uint8_t marker = 0;
  ProdigyWorkerBundleTransitionBinding binding;
  uint64_t sequence = 0;
  uint8_t applied = 0;
};

static bool decodeWorkerBundleResetReceipt(uint8_t *args, uint8_t *terminal, WorkerBundleResetReceipt& receipt)
{
  receipt = {};
  if (!args || !terminal || args >= terminal ||
      !extractFixed(args, terminal, receipt.marker) ||
      (receipt.marker != solicitWorkerBundleResetReceipt && receipt.marker != workerBundleResetResult &&
       receipt.marker != workerBundleResetRetirementResult) ||
      !decodeWorkerBundleBinding(args, terminal, receipt.binding)) return false;
  if (receipt.marker == solicitWorkerBundleResetReceipt) return args == terminal;
  return extractFixed(args, terminal, receipt.sequence) && receipt.sequence != 0 &&
      extractFixed(args, terminal, receipt.applied) && receipt.applied <= 1 && args == terminal;
}

static bool validateNeuronPayloadForBrain(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (NeuronTopic(rawTopic))
  {
    case NeuronTopic::hotRetainedHandoff:
      return consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
    case NeuronTopic::globalSingleWriterControl:
      return consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
    case NeuronTopic::nametagQualificationMachineBoot:
      return consumeVariableBounded(cursor, terminal, 1024) && cursor == terminal;
    case NeuronTopic::crossClusterPathFault:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case NeuronTopic::crossClusterMasqueGatewayReadinessReceipt:
      { String encoded = {}; return extractVariableStringView(cursor, terminal, encoded) && encoded.size() <= 512 && cursor == terminal; }
    case NeuronTopic::crossClusterPrivateBGPReadinessReceipt:
      { String encoded = {}; return extractVariableStringView(cursor, terminal, encoded) && encoded.size() <= 1024 && cursor == terminal; }
    // Retired cross-cluster stateful data authority. The slot stays
    // reserved; every payload is rejected.
    case NeuronTopic::reserved54:
      return false;
    case NeuronTopic::nametagQualificationWriterIsolation:
    case NeuronTopic::nametagQualificationCousinTransport:
    case NeuronTopic::nametagQualificationReplay:
    case NeuronTopic::nametagQualificationSeedFault:
    case NeuronTopic::statefulStoreSourceCut:
    case NeuronTopic::statefulLocalTopologyHandoff:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreReseed:
      return consumeVariableBounded(cursor, terminal, 128) && cursor == terminal;
    case NeuronTopic::cousinSessionRequest:
    case NeuronTopic::cousinSessionAck:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
      }
    case NeuronTopic::cousinSessionControlReceipt:
    case NeuronTopic::cousinAdmissionAck:
    case NeuronTopic::app6TruthMeshReceipt:
    case NeuronTopic::statefulStoreReceipt:
    case NeuronTopic::statefulStoreProofRecovery:
    case NeuronTopic::nametagQualificationApplicationReceipt:
    case NeuronTopic::nametagHandoffBarrier:
    case NeuronTopic::nametagSourceBaseline:
      return consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
    case NeuronTopic::registration:
      {
        int64_t bootTimeMs = 0;
        bool haveData = false;

        if (extractFixed(cursor, terminal, bootTimeMs) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, haveData) == false)
        {
          return false;
        }
        // New Neurons attest the installed bundle on registration. Accept the
        // legacy frame without an attestation so mixed-version recovery can
        // still establish control before an upgrade is requested.
        if (cursor == terminal) return true;
        if (!consumeVariable(cursor, terminal)) return false;
        if (cursor == terminal) return true;
        uint8_t projectionVersion = 0;
        if (!extractFixed(cursor, terminal, projectionVersion) || projectionVersion != 1) return false;
        if (cursor == terminal) return true;
        uint8_t pairProjectionVersion = 0;
        if (!extractFixed(cursor, terminal, pairProjectionVersion) ||
            (pairProjectionVersion != 1 && pairProjectionVersion != 2 && pairProjectionVersion != 3)) return false;
        if (cursor == terminal) return true;
        uint8_t cousinDiscoveryVersion = 0;
        if (!extractFixed(cursor, terminal, cousinDiscoveryVersion) || cousinDiscoveryVersion != 1) return false;
        if (cursor == terminal) return true;
        uint8_t lifecycleVersion = 0;
        if (!extractFixed(cursor, terminal, lifecycleVersion) || lifecycleVersion != 1) return false;
        if (cursor == terminal) return true;
        uint8_t cousinPurposeVersion = 0;
        return extractFixed(cursor, terminal, cousinPurposeVersion) &&
            (cousinPurposeVersion == 2 || cousinPurposeVersion == 3) && cursor == terminal;
      }
    case NeuronTopic::transportCredentialPeersAck:
    case NeuronTopic::transportCredentialLifecycleAck:
    case NeuronTopic::clusterPairControlCredentialsAck:
      {
        uint128_t nonce = 0;
        uint64_t generation = 0;
        uint8_t accepted = 0;
        return extractFixed(cursor, terminal, nonce) && nonce != 0 &&
            extractFixed(cursor, terminal, generation) && generation != 0 &&
            extractFixed(cursor, terminal, accepted) && accepted <= 1 && cursor == terminal;
      }
    case NeuronTopic::crossClusterPrivateBGPSecretRevocationAck:
      {
        uint128_t pair = 0, operation = 0, cluster = 0, machine = 0;
        uint64_t epoch = 0, authorityGeneration = 0, gatewayGeneration = 0;
        uint8_t slot = 0, accepted = 0;
        return extractFixed(cursor, terminal, pair) && pair != 0 && extractFixed(cursor, terminal, operation) && operation != 0 &&
            extractFixed(cursor, terminal, epoch) && epoch != 0 && extractFixed(cursor, terminal, slot) && slot < 3 &&
            extractFixed(cursor, terminal, cluster) && cluster != 0 && extractFixed(cursor, terminal, machine) && machine != 0 &&
            extractFixed(cursor, terminal, authorityGeneration) && authorityGeneration != 0 && extractFixed(cursor, terminal, gatewayGeneration) && gatewayGeneration != 0 &&
            extractFixed(cursor, terminal, accepted) && accepted <= 1 && cursor == terminal;
      }
    case NeuronTopic::clusterPairEpochStatus:
      {
        String encoded;
        return extractVariableStringView(cursor, terminal, encoded) && encoded.size() <= 2048 && cursor == terminal;
      }
    case NeuronTopic::cousinDiscoveryReceipt:
      {
        String encoded;
        return extractVariableStringView(cursor, terminal, encoded) &&
            encoded.size() <= ProdigyCousinDiscoveryMaximumBytes && cursor == terminal;
      }
    case NeuronTopic::machineHardwareProfile:
    case NeuronTopic::pullContainerLogs:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::stateUpload:
      {
        uint32_t fragment = 0;
        if (extractFixed(cursor, terminal, fragment) == false)
        {
          return false;
        }

        while (cursor < terminal)
        {
          if (consumeVariable(cursor, terminal) == false)
          {
            return false;
          }
        }

        return (cursor == terminal);
      }
    case NeuronTopic::hardwareFailure:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::containerHealthy:
    case NeuronTopic::containerRuntimeReady:
    case NeuronTopic::killContainer:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::stopDrainedReplacement:
      {
        uint128_t containerUUID = 0;
        uint64_t deploymentID = 0;
        uint32_t containerID = 0;
        uint64_t successorID = 0;
        uint8_t applied = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               extractFixed(cursor, terminal, deploymentID) && deploymentID != 0 &&
               extractFixed(cursor, terminal, containerID) && containerID != 0 &&
               extractFixed(cursor, terminal, successorID) && successorID != 0 &&
               extractFixed(cursor, terminal, applied) && applied <= 1 && cursor == terminal;
      }
    case NeuronTopic::openSwitchboardWormholes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::adjustContainerResources:
      {
        uint128_t uuid = 0;
        uint16_t cores = 0;
        uint32_t memoryMB = 0, storageMB = 0;
        uint8_t applied = 0;
        return extractContainerResourceObservation(cursor, terminal, uuid, cores, memoryMB, storageMB, applied);
      }
    case NeuronTopic::containerStatistics:
      {
        uint64_t deploymentID = 0;
        uint128_t containerUUID = 0;
        int64_t sampleTimeMs = 0;

        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, sampleTimeMs) == false)
        {
          return false;
        }
        return consumeMetricPairs(cursor, terminal);
      }
    case NeuronTopic::containerFailed:
      {
        uint128_t containerUUID = 0;
        int64_t approxTimeMs = 0;
        int signal = 0;
        bool restarted = false;

        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, approxTimeMs) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, signal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, restarted) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::taskAttemptTerminal:
      {
        uint64_t deploymentID = 0;
        uint32_t attemptNumber = 0;
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, attemptNumber) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::requestContainerBlob:
      {
        uint64_t deploymentID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::refreshContainerCredentials:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (cursor == terminal)
        {
          return true;
        }

        String serializedAck = {};
        if (extractVariableStringView(cursor, terminal, serializedAck) == false || cursor != terminal)
        {
          return false;
        }

        CredentialApplyAck credentialAck;
        TlsResumptionApplyAck resumptionAck;
        return ProdigyWire::deserializeCredentialApplyAck(serializedAck, credentialAck) ||
               ProdigyWire::deserializeTlsResumptionApplyAck(serializedAck, resumptionAck);
      }
    case NeuronTopic::spotTerminationImminent:
    case NeuronTopic::ping:
    case NeuronTopic::pong:
      {
        return (cursor == terminal);
      }
    case NeuronTopic::updateBundle:
      {
        bool success = false;
        return extractFixed(cursor, terminal, success) &&
               consumeVariable(cursor, terminal) &&
               consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::transitionToNewBundle:
      {
        WorkerBundleResetReceipt receipt;
        return decodeWorkerBundleResetReceipt(cursor, terminal, receipt);
      }
    default:
      {
        return false;
      }
  }
}

constexpr inline uint8_t legacyWorkerBundleTransition = 1;
constexpr inline uint8_t boundWorkerBundleTransition = 2;
// The legacy updateBundle decoder accepts a variable status field on
// success, and the legacy Brain only reads its contents on failure.
constexpr inline auto workerBundleTransitionStageCapabilityV1 = "worker-bundle-transition/1"_ctv;
// Version 2 adds the authenticated post-replay carrier-retirement exchange.
// Keep v1 named for mixed-cohort admission, while fixed workers advertise v2.
constexpr inline auto workerBundleTransitionStageCapability = "worker-bundle-transition/2"_ctv;

// A refusal before quiescence is a negative acknowledgment on the existing
// updateBundle reply, which older Brains already understand as a failure.
constexpr inline char workerBundlePreparationRefusalPrefix[] = "worker refused bundle preparation before quiescence for ";
static inline String workerBundlePreparationRefusal(uint128_t operation)
{
  String status(workerBundlePreparationRefusalPrefix);
  status.append(String::toHex(operation));
  return status;
}

static bool decodeWorkerBundleTransitionPayload(uint8_t *args, uint8_t *terminal,
    ProdigyWorkerBundleTransitionBinding& binding, uint8_t *decodedMarker = nullptr,
    uint64_t *decodedSequence = nullptr)
{
  binding = {};
  if (decodedSequence) *decodedSequence = 0;
  if (!args || !terminal || args >= terminal) return false;
  uint8_t marker = 0;
  if (!extractFixed(args, terminal, marker)) return false;
  if (decodedMarker) *decodedMarker = marker;
  if (marker == legacyWorkerBundleTransition || marker == solicitWorkerBundleResetReceipt) return args == terminal;
  if (marker == boundWorkerBundleTransition)
    return decodeWorkerBundleBinding(args, terminal, binding) && args == terminal;
  if (marker == retireWorkerBundleResetCarrier)
  {
    uint64_t sequence = 0;
    if (!decodeWorkerBundleBinding(args, terminal, binding) || !extractFixed(args, terminal, sequence) ||
        sequence == 0 || args != terminal) return false;
    if (decodedSequence) *decodedSequence = sequence;
    return true;
  }
  return false;
}

static bool validateNeuronPayloadForNeuron(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (NeuronTopic(rawTopic))
  {
    case NeuronTopic::hotRetainedHandoff:
      return consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
    case NeuronTopic::globalSingleWriterControl:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
      }
    case NeuronTopic::nametagQualificationMachineBoot:
      return consumeVariableBounded(cursor, terminal, 1024) && cursor == terminal;
    case NeuronTopic::crossClusterPathFault:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case NeuronTopic::crossClusterMasqueGatewayAuthoritySnapshot:
      return consumeVariableBounded(cursor, terminal, 262144) && cursor == terminal;
    case NeuronTopic::nametagQualificationApplicationCommand:
    case NeuronTopic::nametagHandoffBarrier:
    case NeuronTopic::nametagSourceBaseline:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreProofRecovery:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
      }
    case NeuronTopic::statefulStoreSeedAuthority:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
      }
    case NeuronTopic::crossClusterPrivateBGPSecretDelivery:
      {
        // Scope (pair/op/epoch/slot/cluster/machine/generations), followed by
        // the 32-byte credential and four TLS fields. Native IPv6 leaves all
        // four empty. The receiver authenticates the carrier and key against
        // this machine's installed authority before starting the private peer.
        uint128_t pair = 0, operation = 0, cluster = 0, machine = 0;
        uint64_t epoch = 0, authorityGeneration = 0, gatewayGeneration = 0;
        uint8_t slot = 0; String credential = {}, rootCert = {}, localCert = {}, localKey = {}, peerCertDERHex = {};
        return extractFixed(cursor, terminal, pair) && pair != 0 && extractFixed(cursor, terminal, operation) && operation != 0 &&
            extractFixed(cursor, terminal, epoch) && epoch != 0 && extractFixed(cursor, terminal, slot) && slot < 3 &&
            extractFixed(cursor, terminal, cluster) && cluster != 0 && extractFixed(cursor, terminal, machine) && machine != 0 &&
            extractFixed(cursor, terminal, authorityGeneration) && authorityGeneration != 0 && extractFixed(cursor, terminal, gatewayGeneration) && gatewayGeneration != 0 &&
            extractVariableStringView(cursor, terminal, credential) && credential.size() == 32 &&
            extractVariableStringView(cursor, terminal, rootCert) && rootCert.size() <= 4096 &&
            extractVariableStringView(cursor, terminal, localCert) && localCert.size() <= 4096 &&
            extractVariableStringView(cursor, terminal, localKey) && localKey.size() <= 4096 &&
            extractVariableStringView(cursor, terminal, peerCertDERHex) && peerCertDERHex.size() <= 4096 &&
            cursor == terminal && rootCert.empty() == localCert.empty() &&
            rootCert.empty() == localKey.empty() && rootCert.empty() == peerCertDERHex.empty();
      }
    case NeuronTopic::withdrawCrossClusterPrivateBGPSecret:
      {
        uint128_t pair = 0, operation = 0, cluster = 0, machine = 0;
        uint64_t epoch = 0, authorityGeneration = 0, gatewayGeneration = 0; uint8_t slot = 0;
        return extractFixed(cursor, terminal, pair) && pair != 0 && extractFixed(cursor, terminal, operation) && operation != 0 &&
            extractFixed(cursor, terminal, epoch) && epoch != 0 && extractFixed(cursor, terminal, slot) && slot < 3 &&
            extractFixed(cursor, terminal, cluster) && cluster != 0 && extractFixed(cursor, terminal, machine) && machine != 0 &&
            extractFixed(cursor, terminal, authorityGeneration) && authorityGeneration != 0 && extractFixed(cursor, terminal, gatewayGeneration) && gatewayGeneration != 0 && cursor == terminal;
      }
    // Retired cross-cluster stateful data authority. The slot stays
    // reserved; every payload is rejected.
    case NeuronTopic::reserved54:
      return false;
    case NeuronTopic::nametagQualificationWriterIsolation:
    case NeuronTopic::nametagQualificationCousinTransport:
    case NeuronTopic::nametagQualificationReplay:
    case NeuronTopic::nametagQualificationSeedFault:
    case NeuronTopic::statefulStoreSourceCut:
    case NeuronTopic::statefulLocalTopologyHandoff:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
      }
    case NeuronTopic::cousinSessionCommand:
      {
        uint128_t containerUUID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
            consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
      }
    case NeuronTopic::cousinSessionControlSend:
    case NeuronTopic::cousinAdmissionCommand:
      return consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
    case NeuronTopic::transportCredentialPeers:
    case NeuronTopic::transportCredentialLifecycle:
      {
        uint128_t nonce = 0;
        return extractFixed(cursor, terminal, nonce) && nonce != 0 &&
            consumeVariableBounded(cursor, terminal, 1048576) && cursor == terminal;
      }
    case NeuronTopic::clusterPairControlCredentials:
      {
        uint128_t nonce = 0;
        String encoded;
        return extractFixed(cursor, terminal, nonce) && nonce != 0 &&
            extractVariableStringView(cursor, terminal, encoded) && encoded.size() <= 1048576 && cursor == terminal;
      }
    case NeuronTopic::cousinDiscoverySnapshot:
      {
        String encoded;
        return extractVariableStringView(cursor, terminal, encoded) &&
            encoded.size() <= ProdigyCousinDiscoveryMaximumBytes && cursor == terminal;
      }
    case NeuronTopic::registration:
      {
        bool requiresState = false;
        if (extractFixed(cursor, terminal, requiresState) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::stateUpload:
      {
        uint32_t fragment = 0;
        if (extractFixed(cursor, terminal, fragment) == false)
        {
          return false;
        }

        while (cursor < terminal)
        {
          if (consumeVariable(cursor, terminal) == false)
          {
            return false;
          }
        }

        return (cursor == terminal);
      }
    case NeuronTopic::assignFragment:
      {
        uint32_t fragment = 0;
        if (extractFixed(cursor, terminal, fragment) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::requestContainerBlob:
      {
        uint64_t deploymentID = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::spinContainer:
      {
        uint128_t replaceContainerUUID = 0;
        if (extractFixed(cursor, terminal, replaceContainerUUID) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (cursor != terminal && consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::adjustContainerResources:
      {
        uint128_t containerUUID = 0;
        uint16_t nLogicalCores = 0;
        uint32_t memoryMB = 0;
        uint32_t storageMB = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, nLogicalCores) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, memoryMB) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, storageMB) == false)
        {
          return false;
        }

        if (cursor == terminal)
        {
          return true;
        }

        bool isDownscale = false;
        if (extractFixed(cursor, terminal, isDownscale) == false)
        {
          return false;
        }

        if (cursor == terminal)
        {
          return true;
        }

        uint32_t graceSeconds = 0;
        if (extractFixed(cursor, terminal, graceSeconds) == false)
        {
          return false;
        }
        if (cursor == terminal) return true;
        uint8_t observationVersion = 0;
        return extractFixed(cursor, terminal, observationVersion) && observationVersion == 1 && cursor == terminal;
      }
    case NeuronTopic::changeContainerLifetime:
      {
        uint128_t containerUUID = 0;
        ApplicationLifetime lifetime = ApplicationLifetime::base;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, lifetime) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::killContainer:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::stopDrainedReplacement:
      {
        uint128_t containerUUID = 0;
        uint64_t deploymentID = 0;
        uint32_t containerID = 0;
        uint64_t successorID = 0;
        return extractFixed(cursor, terminal, containerUUID) && containerUUID != 0 &&
               extractFixed(cursor, terminal, deploymentID) && deploymentID != 0 &&
               extractFixed(cursor, terminal, containerID) && containerID != 0 &&
               extractFixed(cursor, terminal, successorID) && successorID != 0 && cursor == terminal;
      }
    case NeuronTopic::taskAttemptTerminalAck:
      {
        uint64_t deploymentID = 0;
        uint32_t attemptNumber = 0;
        if (extractFixed(cursor, terminal, deploymentID) == false)
        {
          return false;
        }
        if (extractFixed(cursor, terminal, attemptNumber) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::updateOS:
      {
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        if (consumeVariable(cursor, terminal) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::updateBundle:
      {
        if (cursor == terminal)
        {
          return true; // staging acknowledgement
        }
        return consumeVariable(cursor, terminal) && consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::transitionToNewBundle:
      {
        ProdigyWorkerBundleTransitionBinding binding;
        return decodeWorkerBundleTransitionPayload(cursor, terminal, binding);
      }
    case NeuronTopic::advertisementPairing:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return consumeNeuronPairingControlPayload(cursor, terminal, false);
      }
    case NeuronTopic::subscriptionPairing:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return consumeNeuronPairingControlPayload(cursor, terminal, true);
      }
    case NeuronTopic::resetSwitchboardState:
      {
        return cursor == terminal || (consumeVariable(cursor, terminal) && cursor == terminal);
      }
    case NeuronTopic::configureRuntimeEnvironment:
    case NeuronTopic::pullContainerLogs:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::configureSwitchboardRoutableSubnets:
    case NeuronTopic::configureSwitchboardHostedIngressPrefixes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::configureSwitchboardOverlayRoutes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::openSwitchboardWormholes:
      {
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::refreshContainerWormholes:
    case NeuronTopic::refreshContainerCredentials:
      {
        uint128_t containerUUID = 0;
        if (extractFixed(cursor, terminal, containerUUID) == false)
        {
          return false;
        }
        return consumeVariable(cursor, terminal) && cursor == terminal;
      }
    case NeuronTopic::closeSwitchboardWormholesToContainer:
      {
        uint32_t containerID = 0;
        if (extractFixed(cursor, terminal, containerID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case NeuronTopic::openSwitchboardWhiteholes:
      {
        uint32_t containerID = 0;
        if (extractFixed(cursor, terminal, containerID) == false)
        {
          return false;
        }

        while (cursor < terminal)
        {
          uint16_t sourcePort = 0;
          bool isIPv6 = false;
          ExternalAddressTransport transport = ExternalAddressTransport::tcp;
          uint64_t bindingNonce = 0;

          if (extractFixed(cursor, terminal, sourcePort) == false)
          {
            return false;
          }
          if (consumeBytes(cursor, terminal, 16) == false)
          {
            return false;
          }
          if (extractFixed(cursor, terminal, isIPv6) == false)
          {
            return false;
          }
          if (extractFixed(cursor, terminal, transport) == false)
          {
            return false;
          }
          if (extractFixed(cursor, terminal, bindingNonce) == false)
          {
            return false;
          }
        }

        return (cursor == terminal);
      }
    case NeuronTopic::closeSwitchboardWhiteholesToContainer:
      {
        uint32_t containerID = 0;
        if (extractFixed(cursor, terminal, containerID) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    default:
      {
        return false;
      }
  }
}

static bool validateContainerPayloadForNeuron(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (ContainerTopic(rawTopic))
  {
    case ContainerTopic::statefulStoreReseed:
      return consumeVariableBounded(cursor, terminal, 128) && cursor == terminal;
    case ContainerTopic::globalSingleWriterControl:
      return consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
    // Retired cross-cluster stateful data authority. The slot stays
    // reserved; every payload is rejected.
    case ContainerTopic::reserved19:
      return false;
    case ContainerTopic::nametagQualificationCousinTransport:
    case ContainerTopic::nametagQualificationReplay:
    case ContainerTopic::nametagQualificationSeedFault:
    case ContainerTopic::statefulStoreSourceCut:
    case ContainerTopic::statefulLocalTopologyHandoff:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case ContainerTopic::statefulStoreReceipt:
    case ContainerTopic::statefulStoreProofRecovery:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case ContainerTopic::statefulStoreSeedAuthority:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case ContainerTopic::cousinSessionRequest:
    case ContainerTopic::cousinSessionAck:
    case ContainerTopic::nametagSourceBaseline:
    case ContainerTopic::nametagQualificationApplicationReceipt:
    case ContainerTopic::nametagHandoffBarrier:
      return consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
    case ContainerTopic::cousinCarrierFrame:
      return consumeVariableBounded(cursor, terminal, ProdigyCousinCarrierMaximumPayloadBytes + 128) && cursor == terminal;
    case ContainerTopic::ping:
    case ContainerTopic::pong:
    case ContainerTopic::healthy:
    case ContainerTopic::runtimeReady:
      {
        return (cursor == terminal);
      }
    case ContainerTopic::app6GracefulDrain:
      {
        uint8_t version = 0;
        uint8_t phase = 0;
        return extractFixed(cursor, terminal, version) && version == 1 &&
               extractFixed(cursor, terminal, phase) && (phase == 1 || phase == 2) && cursor == terminal;
      }
    case ContainerTopic::statistics:
      {
        return consumeMetricPairs(cursor, terminal);
      }
    case ContainerTopic::taskResult:
      {
        return uint64_t(terminal - cursor) <= prodigyTaskResultMaxBytes;
      }
    case ContainerTopic::resourceDeltaAck:
      {
        bool accepted = false;
        if (extractFixed(cursor, terminal, accepted) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case ContainerTopic::credentialsRefresh:
      {
        if (cursor == terminal)
        {
          return true;
        }

        CredentialApplyAck credentialAck;
        TlsResumptionApplyAck resumptionAck;
        return ProdigyWire::deserializeCredentialApplyAckFramePayload(args, uint64_t(terminal - args), credentialAck) ||
               ProdigyWire::deserializeTlsResumptionApplyAckFramePayload(args, uint64_t(terminal - args), resumptionAck);
      }
    default:
      {
        return false;
      }
  }
}

static bool validateContainerPayloadForHub(uint16_t rawTopic, uint8_t *args, uint8_t *terminal)
{
  if (args == nullptr || terminal == nullptr || args > terminal)
  {
    return false;
  }

  uint8_t *cursor = args;

  switch (ContainerTopic(rawTopic))
  {
    case ContainerTopic::globalSingleWriterControl:
      return consumeVariableBounded(cursor, terminal, 16 * 1024) && cursor == terminal;
    // Retired cross-cluster stateful data authority. The slot stays
    // reserved; every payload is rejected.
    case ContainerTopic::reserved19:
      return false;
    case ContainerTopic::nametagQualificationCousinTransport:
    case ContainerTopic::nametagQualificationReplay:
    case ContainerTopic::nametagQualificationSeedFault:
    case ContainerTopic::statefulStoreSourceCut:
    case ContainerTopic::statefulLocalTopologyHandoff:
      return consumeVariableBounded(cursor, terminal, 4096) && cursor == terminal;
    case ContainerTopic::statefulStoreSeedAuthority:
      return consumeVariableBounded(cursor, terminal, 16384) && cursor == terminal;
    case ContainerTopic::cousinSessionCommand:
    case ContainerTopic::app6TruthMeshReceipt:
    case ContainerTopic::statefulStoreReceipt:
    case ContainerTopic::statefulStoreProofRecovery:
    case ContainerTopic::nametagQualificationApplicationReceipt:
    case ContainerTopic::nametagQualificationApplicationCommand:
    case ContainerTopic::nametagHandoffBarrier:
    case ContainerTopic::nametagSourceBaseline:
      return consumeVariableBounded(cursor, terminal, ProdigyCousinSessionMaximumBytes) && cursor == terminal;
    case ContainerTopic::cousinCarrierFrame:
      return consumeVariableBounded(cursor, terminal, ProdigyCousinCarrierMaximumPayloadBytes + 128) && cursor == terminal;
    case ContainerTopic::app6GracefulDrain:
      return terminal - cursor == 2 && cursor[0] == 1 && (cursor[1] == 2 || cursor[1] == 3);
    case ContainerTopic::none:
    case ContainerTopic::ping:
    case ContainerTopic::pong:
    case ContainerTopic::healthy:
    case ContainerTopic::stop:
      {
        return (cursor == terminal);
      }
    case ContainerTopic::resourceDelta:
      {
        uint16_t nLogicalCores = 0;
        uint32_t memoryMB = 0;
        uint32_t storageMB = 0;
        bool isDownscale = false;
        uint32_t graceSeconds = 0;
        return ProdigyWire::deserializeResourceDeltaPayload(
            args,
            uint64_t(terminal - args),
            nLogicalCores,
            memoryMB,
            storageMB,
            isDownscale,
            graceSeconds);
      }
    case ContainerTopic::advertisementPairing:
      {
        uint128_t secret = 0;
        uint128_t address = 0;
        uint64_t service = 0;
        uint16_t applicationID = 0;
        bool activate = false;
        return ProdigyWire::deserializeAdvertisementPairingPayload(
            args,
            uint64_t(terminal - args),
            secret,
            address,
            service,
            applicationID,
            activate);
      }
    case ContainerTopic::subscriptionPairing:
      {
        uint128_t secret = 0;
        uint128_t address = 0;
        uint64_t service = 0;
        uint16_t port = 0;
        uint16_t applicationID = 0;
        bool activate = false;
        return ProdigyWire::deserializeSubscriptionPairingPayload(
            args,
            uint64_t(terminal - args),
            secret,
            address,
            service,
            port,
            applicationID,
            activate);
      }
    case ContainerTopic::datacenterUniqueTag:
      {
        uint8_t datacenterUniqueTag = 0;
        if (extractFixed(cursor, terminal, datacenterUniqueTag) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case ContainerTopic::statistics:
      {
        return consumeMetricPairs(cursor, terminal);
      }
    case ContainerTopic::taskResult:
      {
        return uint64_t(terminal - cursor) <= prodigyTaskResultMaxBytes;
      }
    case ContainerTopic::resourceDeltaAck:
      {
        bool accepted = false;
        if (extractFixed(cursor, terminal, accepted) == false)
        {
          return false;
        }
        return (cursor == terminal);
      }
    case ContainerTopic::credentialsRefresh:
      {
        if (cursor == terminal)
        {
          return true;
        }

        CredentialDelta delta;
        return ProdigyWire::deserializeCredentialDeltaFramePayload(args, uint64_t(terminal - args), delta);
      }
    case ContainerTopic::message:
      {
        return (uint32_t(terminal - args) <= maxContainerMessagePayloadBytes);
      }
    case ContainerTopic::wormholesRefresh:
      {
        return consumeVariableBounded(cursor, terminal, maxContainerMessagePayloadBytes);
      }
    default:
      {
        return false;
      }
  }
}
} // namespace ProdigyIngressValidation
