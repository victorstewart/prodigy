#pragma once

#include <cstdint>

#include <services/bitsery.h>
#include <networking/ip.h>
#include <services/prodigy.h>

#include <prodigy/cluster.pair.endpoint.h>
#include <prodigy/cousin.route.h>
#include <prodigy/cousin.service.permission.h>

constexpr inline uint32_t ProdigyCousinDiscoveryMaximumRecords = 64;
constexpr inline uint32_t ProdigyCousinDiscoveryMaximumFederatedWorkloads = 16;
constexpr inline uint32_t ProdigyCousinDiscoveryMaximumRouteOffers = 64;
constexpr inline uint32_t ProdigyCousinDiscoveryMaximumPairs = 64;
constexpr inline uint32_t ProdigyCousinDiscoveryMaximumBytes = 65536;
constexpr inline int64_t ProdigyCousinDiscoveryMaximumAgeMs = 6000;

class ProdigyCousinCounterpart {
public:
  ProdigyLocalCousinServicePermission permission = {};
  uint128_t containerUUID = 0;
  uint128_t nodeUUID = 0;
  uint32_t containerID = 0;
  uint16_t shardGroup = 0;
  uint16_t shardGroups = 0;
  uint64_t service = 0;
  uint16_t servicePort = 0;
  CousinRouteSlotBitmap ownedSlots = {};
  uint128_t routablePrefixUUID = 0;
  IPAddress publicAddress = {};
  uint16_t publicTCPPort = 0;
  String wormholeRevision = {};
};

// This is an observation, not an admission.  Consumers must derive and
// authenticate their own local permissions and routes before granting use.
class ProdigyFederatedWorkloadAdvertisement {
public:
  uint128_t workloadUUID = 0;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  String canonicalPlanSHA256 = {};
  String artifactSHA256 = {};
  uint64_t artifactBytes = 0;
  uint16_t shardGroups = 0;
  uint64_t seedingPrefix = 0;
  uint64_t siblingPrefix = 0;
  uint64_t cousinPrefix = 0;
  bool neverShard = false;
};

class ProdigyCousinDiscoverySnapshot {
public:
  static constexpr uint32_t version = 1;
  static constexpr uint32_t privateContainerVersion = 2;
  static constexpr uint32_t federationVersion = 3;
  uint32_t protocolVersion = version;
  uint128_t pairUUID = 0;
  uint128_t sourceClusterUUID = 0;
  uint128_t peerClusterUUID = 0;
  uint64_t rootGeneration = 0;
  uint64_t keyEpoch = 0;
  uint64_t authorityGeneration = 0;
  Vector<ProdigyCousinCounterpart> records = {};
  Vector<ProdigyFederatedWorkloadAdvertisement> workloads = {};
  // Offers are read-only evidence of the source Brain's already durable
  // routes. They never grant a receiver permission to install or widen one.
  Vector<CousinRouteRecord> routeOffers = {};
};

class ProdigyCousinDiscoveryPublication {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t nodeUUID = 0;
  uint64_t projectionGeneration = 0;
  ProdigyCousinDiscoverySnapshot snapshot = {};
};

class ProdigyCousinDiscoveryReceipt {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  ClusterPairControlEndpoint localEndpoint = {};
  ClusterPairControlEndpoint remoteEndpoint = {};
  uint64_t wireEpoch = 0;
  uint64_t projectionGeneration = 0;
  uint64_t connectionID = 0;
  uint64_t sequence = 0;
  bool withdrawn = false;
  ProdigyCousinDiscoverySnapshot snapshot = {};
};

class ProdigyCousinDiscoveryQuery {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t permissionUUID = 0;
  uint16_t slot = 0;
};

class ProdigyCousinDiscoveryResponse {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  bool success = false;
  Vector<ProdigyCousinCounterpart> records = {};
  String failure = {};
};

// Read-only operator observation.  This deliberately reports only bounded
// counters and current gates; it never serializes a carrier credential,
// endpoint claim, or cached discovery payload.
class ProdigyCousinDiscoveryDiagnosticQuery {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t permissionUUID = 0;
  uint16_t slot = 0;
};

class ProdigyCousinDiscoveryDiagnosticResponse {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  bool success = false, found = false, active = false, destination = false;
  bool pairQualified = false, permissionAuthorityAcknowledged = false, livePlan = false;
  bool enrollmentActive = false, operationCurrent = false, deploymentStateful = false;
  uint16_t shardGroups = 0;
  uint16_t containers = 0, runtimeReady = 0, pairingReady = 0, healthyServing = 0;
  uint16_t serviceMatched = 0, advertised = 0, slotOwned = 0, eligibleRecords = 0, publicEligible = 0, privateEligible = 0;
  uint16_t receiptCaches = 0, currentReceipts = 0, matchingReceipts = 0;
  String failure = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigyCousinCounterpart& value)
{
  serializer.object(value.permission);
  serializer.value16b(value.containerUUID);
  serializer.value16b(value.nodeUUID);
  serializer.value4b(value.containerID);
  serializer.value2b(value.shardGroup);
  serializer.value2b(value.shardGroups);
  serializer.value8b(value.service);
  serializer.value2b(value.servicePort);
  serializer.object(value.ownedSlots);
  serializer.value16b(value.routablePrefixUUID);
  serializer.object(value.publicAddress);
  serializer.value2b(value.publicTCPPort);
  serializer.text1b(value.wormholeRevision, 64);
}

template <typename S>
static void serialize(S&& serializer, ProdigyFederatedWorkloadAdvertisement& value)
{
  serializer.value16b(value.workloadUUID);
  serializer.value2b(value.applicationID);
  serializer.value8b(value.deploymentID);
  serializer.text1b(value.canonicalPlanSHA256, 64);
  serializer.text1b(value.artifactSHA256, 64);
  serializer.value8b(value.artifactBytes);
  serializer.value2b(value.shardGroups);
  serializer.value8b(value.seedingPrefix);
  serializer.value8b(value.siblingPrefix);
  serializer.value8b(value.cousinPrefix);
  serializer.value1b(value.neverShard);
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoverySnapshot& value)
{
  serializer.value4b(value.protocolVersion);
  serializer.value16b(value.pairUUID);
  serializer.value16b(value.sourceClusterUUID);
  serializer.value16b(value.peerClusterUUID);
  serializer.value8b(value.rootGeneration);
  serializer.value8b(value.keyEpoch);
  serializer.value8b(value.authorityGeneration);
  serializer.container(value.records, ProdigyCousinDiscoveryMaximumRecords,
      [](auto& nested, ProdigyCousinCounterpart& record) { nested.object(record); });
  // Do not append fields to legacy v1/v2 records: their bytes are a deployed
  // authenticated carrier contract.
  if (value.protocolVersion >= ProdigyCousinDiscoverySnapshot::federationVersion) {
    serializer.container(value.workloads, ProdigyCousinDiscoveryMaximumFederatedWorkloads,
        [](auto& nested, ProdigyFederatedWorkloadAdvertisement& workload) { nested.object(workload); });
    serializer.container(value.routeOffers, ProdigyCousinDiscoveryMaximumRouteOffers,
        [](auto& nested, CousinRouteRecord& route) { nested.object(route); });
  }
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoveryPublication& value)
{
  serializer.value4b(value.protocolVersion);
  serializer.value16b(value.nodeUUID);
  serializer.value8b(value.projectionGeneration);
  serializer.object(value.snapshot);
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoveryReceipt& value)
{
  serializer.value4b(value.protocolVersion);
  serializer.object(value.localEndpoint);
  serializer.object(value.remoteEndpoint);
  serializer.value8b(value.wireEpoch);
  serializer.value8b(value.projectionGeneration);
  serializer.value8b(value.connectionID);
  serializer.value8b(value.sequence);
  serializer.value1b(value.withdrawn);
  serializer.object(value.snapshot);
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoveryQuery& value)
{
  serializer.value4b(value.protocolVersion);
  serializer.value16b(value.permissionUUID);
  serializer.value2b(value.slot);
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoveryResponse& value)
{
  serializer.value4b(value.protocolVersion);
  serializer.value1b(value.success);
  serializer.container(value.records, ProdigyCousinDiscoveryMaximumRecords,
      [](auto& nested, ProdigyCousinCounterpart& record) { nested.object(record); });
  serializer.text1b(value.failure, 1024);
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoveryDiagnosticQuery& value)
{
  serializer.value4b(value.protocolVersion); serializer.value16b(value.permissionUUID); serializer.value2b(value.slot);
}

template <typename S>
static void serialize(S&& serializer, ProdigyCousinDiscoveryDiagnosticResponse& value)
{
  serializer.value4b(value.protocolVersion); serializer.value1b(value.success); serializer.value1b(value.found);
  serializer.value1b(value.active); serializer.value1b(value.destination); serializer.value1b(value.pairQualified);
  serializer.value1b(value.permissionAuthorityAcknowledged); serializer.value1b(value.livePlan);
  serializer.value1b(value.enrollmentActive); serializer.value1b(value.operationCurrent); serializer.value1b(value.deploymentStateful);
  serializer.value2b(value.shardGroups); serializer.value2b(value.containers); serializer.value2b(value.runtimeReady);
  serializer.value2b(value.pairingReady); serializer.value2b(value.healthyServing); serializer.value2b(value.serviceMatched);
  serializer.value2b(value.advertised); serializer.value2b(value.slotOwned); serializer.value2b(value.eligibleRecords); serializer.value2b(value.publicEligible);
  serializer.value2b(value.privateEligible); serializer.value2b(value.receiptCaches); serializer.value2b(value.currentReceipts);
  serializer.value2b(value.matchingReceipts); serializer.text1b(value.failure, 1024);
}

static inline bool prodigyCousinDirectIPv6AddressValid(const IPAddress& value)
{
  if (!value.is6 || value.isNull()) return false;
  const uint8_t *address = value.v6;
  const bool loopback = address[15] == 1 && [] (const uint8_t *bytes) {
    for (uint32_t index = 0; index < 15; ++index) if (bytes[index] != 0) return false;
    return true;
  }(address);
  const bool mappedV4 = address[0] == 0 && address[1] == 0 && address[2] == 0 && address[3] == 0 &&
      address[4] == 0 && address[5] == 0 && address[6] == 0 && address[7] == 0 && address[8] == 0 &&
      address[9] == 0 && address[10] == 0xff && address[11] == 0xff;
  const bool linkLocal = address[0] == 0xfe && (address[1] & 0xc0u) == 0x80u;
  return !loopback && !mappedV4 && !linkLocal && address[0] != 0xff;
}

static inline bool prodigyCousinCounterpartValid(const ProdigyCousinCounterpart& value, bool allowPrivateContainer = false)
{
  if (!prodigyLocalCousinServicePermissionValid(value.permission) ||
      value.permission.localHalf != CousinRouteHalf::destination ||
      value.permission.state != ProdigyLocalCousinServicePermissionState::active || value.containerUUID == 0 ||
      value.nodeUUID == 0 || value.containerID == 0 || value.shardGroups == 0 ||
      value.shardGroups >= nStatefulServiceGroupSlots - 1 || value.shardGroup >= value.shardGroups ||
      !prodigyCousinServicePermissionGroupValid(value.permission, value.shardGroup, value.shardGroups) ||
      !MeshServices::isShard(value.service) ||
      value.service != MeshServices::constrainPrefixToGroup(value.permission.localCousinServicePrefix, value.shardGroup) ||
      (value.permission.protocolVersion >= ProdigyLocalCousinServicePermission::purposeVersion && value.service != value.permission.authorizedService) ||
      value.servicePort == 0 || value.ownedSlots.empty() ||
      !prodigyCousinDirectIPv6AddressValid(value.publicAddress) || value.publicTCPPort == 0 ||
      (value.routablePrefixUUID == 0 ?
       (!allowPrivateContainer || !value.wormholeRevision.empty() || value.publicTCPPort != value.servicePort) :
       !prodigyIsSHA256HexDigest(value.wormholeRevision))) return false;
  return value.ownedSlots == cousinRouteSlotsOwnedByGroup(value.permission.slots,
      value.shardGroup, value.shardGroups);
}

static inline bool prodigyFederatedWorkloadAdvertisementValid(
    const ProdigyFederatedWorkloadAdvertisement& value)
{
  if (value.workloadUUID == 0 || value.applicationID == 0 || value.deploymentID == 0 ||
      cousinRouteServiceApplicationID(value.deploymentID) != value.applicationID ||
      !prodigyIsSHA256HexDigest(value.canonicalPlanSHA256) ||
      !prodigyIsSHA256HexDigest(value.artifactSHA256) || value.artifactBytes == 0 ||
      value.shardGroups == 0 || value.shardGroups >= nStatefulServiceGroupSlots - 1 ||
      (value.neverShard && value.shardGroups != 1)) return false;
  return MeshServices::isPrefix(value.seedingPrefix) && MeshServices::isPrefix(value.siblingPrefix) &&
      MeshServices::isPrefix(value.cousinPrefix) &&
      cousinRouteServiceApplicationID(value.seedingPrefix) == value.applicationID &&
      cousinRouteServiceApplicationID(value.siblingPrefix) == value.applicationID &&
      cousinRouteServiceApplicationID(value.cousinPrefix) == value.applicationID;
}

static inline bool prodigyCousinDiscoveryRouteOfferPairBound(const ProdigyCousinDiscoverySnapshot& snapshot,
                                                              const CousinRouteRecord& route)
{
  if (!cousinRouteStructurallyValid(route) || !cousinRouteCurrentContract(route) ||
      route.version != 3 ||
      route.endpointKind != CousinRouteEndpointKind::privateContainer ||
      !prodigyCousinDirectIPv6AddressValid(route.destinationPublicAddress) ||
      route.pairUUID != snapshot.pairUUID || route.rootGeneration != snapshot.rootGeneration ||
      route.keyEpoch != snapshot.keyEpoch || route.sourceClusterUUID != snapshot.sourceClusterUUID ||
      route.destinationClusterUUID != snapshot.peerClusterUUID) return false;
  return true;
}

static inline bool prodigyCousinDiscoveryRouteOfferValid(const ProdigyCousinDiscoverySnapshot& snapshot,
                                                          const CousinRouteRecord& route)
{
  if (!prodigyCousinDiscoveryRouteOfferPairBound(snapshot, route)) return false;
  // A terminal record does not need a still-live workload advertisement. Its
  // recipient may only apply it as a native transition of its exact durable
  // route, so it removes authority and cannot create replacement authority.
  if (cousinRouteTerminal(route)) return true;
  // Restrict the advertised route to the source's exact declared workload
  // namespace. A receiver must still authenticate its matching counterpart;
  // this carrier cannot enlarge route authority.
  return std::any_of(snapshot.workloads.begin(), snapshot.workloads.end(), [&](const auto& workload) {
    return route.logicalWorkloadUUID == workload.workloadUUID &&
        route.sourceApplicationID == workload.applicationID &&
        route.destinationApplicationID == workload.applicationID &&
        (route.sourceCousinServicePrefix == workload.seedingPrefix ||
         route.sourceCousinServicePrefix == workload.siblingPrefix ||
         route.sourceCousinServicePrefix == workload.cousinPrefix) &&
        route.destinationCousinServicePrefix == route.sourceCousinServicePrefix;
  });
}

// A receiver invokes this only against its locally persisted offer for the
// same route.  The wire record itself remains an observation; this prevents a
// delayed terminal offer from replacing a newer local generation.
static inline bool prodigyCousinDiscoveryRouteOfferTransitionValid(
    const ProdigyCousinDiscoverySnapshot& snapshot, const CousinRouteRecord& prior,
    const CousinRouteRecord& next)
{
  return prodigyCousinDiscoveryRouteOfferPairBound(snapshot, prior) &&
      prodigyCousinDiscoveryRouteOfferValid(snapshot, next) && prior.routeUUID == next.routeUUID &&
      cousinRouteTransitionAllowed(prior, next);
}

static inline bool prodigyCousinDiscoverySnapshotValid(const ProdigyCousinDiscoverySnapshot& snapshot)
{
  if ((snapshot.protocolVersion != ProdigyCousinDiscoverySnapshot::version &&
       snapshot.protocolVersion != ProdigyCousinDiscoverySnapshot::privateContainerVersion &&
       snapshot.protocolVersion != ProdigyCousinDiscoverySnapshot::federationVersion) || snapshot.pairUUID == 0 ||
      snapshot.sourceClusterUUID == 0 || snapshot.peerClusterUUID == 0 ||
      snapshot.sourceClusterUUID == snapshot.peerClusterUUID || snapshot.rootGeneration == 0 ||
      snapshot.keyEpoch == 0 || snapshot.authorityGeneration == 0 ||
      snapshot.records.size() > ProdigyCousinDiscoveryMaximumRecords ||
      snapshot.workloads.size() > ProdigyCousinDiscoveryMaximumFederatedWorkloads ||
      snapshot.routeOffers.size() > ProdigyCousinDiscoveryMaximumRouteOffers ||
      (snapshot.protocolVersion < ProdigyCousinDiscoverySnapshot::federationVersion &&
       (!snapshot.workloads.empty() || !snapshot.routeOffers.empty()))) return false;
  for (uint32_t index = 0; index < snapshot.records.size(); ++index)
  {
    const auto& record = snapshot.records[index];
    if (!prodigyCousinCounterpartValid(record, snapshot.protocolVersion >= ProdigyCousinDiscoverySnapshot::privateContainerVersion) || record.permission.pairUUID != snapshot.pairUUID ||
        record.permission.localClusterUUID != snapshot.sourceClusterUUID ||
        record.permission.peerClusterUUID != snapshot.peerClusterUUID ||
        record.permission.acceptedAuthorityGeneration > snapshot.authorityGeneration) return false;
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (snapshot.records[earlier].containerUUID == record.containerUUID &&
          snapshot.records[earlier].permission.permissionUUID == record.permission.permissionUUID &&
          (snapshot.records[earlier].routablePrefixUUID == 0) == (record.routablePrefixUUID == 0)) return false;
  }
  for (uint32_t index = 0; index < snapshot.workloads.size(); ++index) {
    if (!prodigyFederatedWorkloadAdvertisementValid(snapshot.workloads[index])) return false;
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (snapshot.workloads[earlier].workloadUUID == snapshot.workloads[index].workloadUUID ||
          snapshot.workloads[earlier].deploymentID == snapshot.workloads[index].deploymentID) return false;
  }
  for (uint32_t index = 0; index < snapshot.routeOffers.size(); ++index) {
    if (!prodigyCousinDiscoveryRouteOfferValid(snapshot, snapshot.routeOffers[index])) return false;
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (snapshot.routeOffers[earlier].routeUUID == snapshot.routeOffers[index].routeUUID) return false;
  }
  return true;
}

static inline bool prodigyCousinDiscoveryPublicationValid(const ProdigyCousinDiscoveryPublication& publication)
{
  return publication.protocolVersion == ProdigyCousinDiscoveryPublication::version && publication.nodeUUID != 0 &&
      publication.projectionGeneration != 0 && prodigyCousinDiscoverySnapshotValid(publication.snapshot);
}

// A v3 snapshot describes the entire authenticated catalog. An empty catalog
// withdraws the last workload. Losing its carrier withdraws the observation.
static inline bool prodigyCousinDiscoverySnapshotPresent(const ProdigyCousinDiscoverySnapshot& snapshot)
{
  return snapshot.protocolVersion == ProdigyCousinDiscoverySnapshot::federationVersion || !snapshot.records.empty();
}

static inline bool prodigyCousinDiscoveryReceiptValid(const ProdigyCousinDiscoveryReceipt& receipt)
{
  return receipt.protocolVersion == ProdigyCousinDiscoveryReceipt::version &&
      clusterPairControlEndpointValid(receipt.localEndpoint) && clusterPairControlEndpointValid(receipt.remoteEndpoint) &&
      receipt.localEndpoint.clusterUUID != receipt.remoteEndpoint.clusterUUID && receipt.wireEpoch != 0 &&
      receipt.projectionGeneration != 0 && receipt.connectionID != 0 && receipt.sequence != 0 &&
      prodigyCousinDiscoverySnapshotValid(receipt.snapshot) &&
      receipt.snapshot.sourceClusterUUID == receipt.remoteEndpoint.clusterUUID &&
      receipt.snapshot.peerClusterUUID == receipt.localEndpoint.clusterUUID &&
      receipt.snapshot.keyEpoch == receipt.wireEpoch &&
      (receipt.withdrawn ? receipt.snapshot.records.empty() && receipt.snapshot.workloads.empty() && receipt.snapshot.routeOffers.empty() :
       prodigyCousinDiscoverySnapshotPresent(receipt.snapshot));
}

static inline bool prodigyCousinDiscoveryQueryValid(const ProdigyCousinDiscoveryQuery& query)
{
  return query.protocolVersion == ProdigyCousinDiscoveryQuery::version && query.permissionUUID != 0 &&
      query.slot < nStatefulServiceGroupSlots;
}

static inline bool prodigyCousinDiscoveryDiagnosticQueryValid(const ProdigyCousinDiscoveryDiagnosticQuery& query)
{
  return query.protocolVersion == ProdigyCousinDiscoveryDiagnosticQuery::version && query.permissionUUID != 0 &&
      query.slot < nStatefulServiceGroupSlots;
}

static inline bool prodigyCousinCounterpartMatchesPermission(const ProdigyCousinCounterpart& counterpart,
    const ProdigyLocalCousinServicePermission& sourcePermission, uint16_t slot, bool allowPrivateContainer = false)
{
  if (!prodigyCousinCounterpartValid(counterpart, allowPrivateContainer) ||
      !prodigyLocalCousinServicePermissionValid(sourcePermission) ||
      sourcePermission.localHalf != CousinRouteHalf::source ||
      sourcePermission.state != ProdigyLocalCousinServicePermissionState::active || slot >= nStatefulServiceGroupSlots ||
      !sourcePermission.slots.contains(slot) || !counterpart.ownedSlots.contains(slot)) return false;
  const auto& destination = counterpart.permission;
  return sourcePermission.pairUUID == destination.pairUUID &&
      sourcePermission.logicalWorkloadUUID == destination.logicalWorkloadUUID &&
      sourcePermission.logicalServiceUUID == destination.logicalServiceUUID &&
      sourcePermission.localClusterUUID == destination.peerClusterUUID &&
      sourcePermission.peerClusterUUID == destination.localClusterUUID &&
      sourcePermission.localApplicationID == destination.peerApplicationID &&
      sourcePermission.peerApplicationID == destination.localApplicationID &&
      sourcePermission.localCousinServicePrefix == destination.peerCousinServicePrefix &&
      sourcePermission.peerCousinServicePrefix == destination.localCousinServicePrefix &&
      sourcePermission.slots.contains(slot) && destination.slots.contains(slot) &&
      prodigyCousinServicePermissionPeerScopeMatches(sourcePermission, destination);
}
