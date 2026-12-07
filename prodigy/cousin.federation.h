#pragma once

// Pure, deterministic construction for the existing local permission and
// route owners.  This file intentionally performs no discovery, persistence,
// transport, or Brain mutation.

#include <cstdlib>

#include <prodigy/cousin.discovery.h>

class ProdigyFederatedPermissionPair {
public:
  ProdigyLocalCousinServicePermission source = {};
  ProdigyLocalCousinServicePermission destination = {};
};

static inline bool prodigyFederatedWorkloadPairCompatible(
    const ProdigyFederatedWorkloadAdvertisement& source,
    const ProdigyFederatedWorkloadAdvertisement& destination,
    ProdigyCousinServicePurpose purpose, uint16_t group)
{
  if (!prodigyFederatedWorkloadAdvertisementValid(source) ||
      !prodigyFederatedWorkloadAdvertisementValid(destination) ||
      source.workloadUUID != destination.workloadUUID ||
      source.applicationID != destination.applicationID ||
      source.neverShard != destination.neverShard ||
      uint8_t(purpose) > uint8_t(ProdigyCousinServicePurpose::seeding)) return false;
  if (purpose == ProdigyCousinServicePurpose::clientAuthority) return false;
  if (purpose == ProdigyCousinServicePurpose::sibling)
    return source.shardGroups == 1 && destination.shardGroups == 1 && group == 0 &&
        source.siblingPrefix == destination.siblingPrefix;
  if (purpose == ProdigyCousinServicePurpose::seeding)
    return source.seedingPrefix == destination.seedingPrefix &&
        source.shardGroups == destination.shardGroups && group < destination.shardGroups;
  return purpose == ProdigyCousinServicePurpose::statefulCousin &&
      source.cousinPrefix == destination.cousinPrefix &&
      source.shardGroups == destination.shardGroups && group < destination.shardGroups;
}

static inline void prodigyFederatedAppendField(String& bytes, const char *label, uint128_t value)
{
  bytes.append(label); bytes.append('=' );
  for (int shift = 120; shift >= 0; shift -= 8) bytes.append(uint8_t(value >> shift));
  bytes.append('\0');
}

static inline void prodigyFederatedAppendField(String& bytes, const char *label, uint64_t value)
{
  bytes.append(label); bytes.append('=' );
  for (int shift = 56; shift >= 0; shift -= 8) bytes.append(uint8_t(value >> shift));
  bytes.append('\0');
}

static inline uint128_t prodigyFederatedDomainUUID(const char *domain, const String& bytes)
{
  String input = {}; input.append(domain); input.append('\0'); input.append(bytes);
  String hex = {};
  if (!prodigyComputeSHA256Hex(input, hex)) return 0;
  uint128_t result = 0;
  for (uint32_t index = 0; index < 32; ++index) {
    const char value = hex[index];
    const uint8_t nibble = value >= 'a' ? uint8_t(value - 'a' + 10) : uint8_t(value - '0');
    result = (result << 4) | nibble;
  }
  return result;
}

static inline uint64_t prodigyFederatedServicePrefix(const ProdigyFederatedWorkloadAdvertisement& value,
                                                       ProdigyCousinServicePurpose purpose)
{
  switch (purpose) {
    case ProdigyCousinServicePurpose::sibling: return value.siblingPrefix;
    case ProdigyCousinServicePurpose::seeding: return value.seedingPrefix;
    case ProdigyCousinServicePurpose::statefulCousin: return value.cousinPrefix;
    default: return 0;
  }
}

static inline bool prodigyFederatedDeriveLocalCousinPermissions(
    uint128_t pairUUID, uint128_t sourceClusterUUID, uint128_t destinationClusterUUID,
    const ProdigyFederatedWorkloadAdvertisement& sourceAdvertisement,
    const ProdigyFederatedWorkloadAdvertisement& destinationAdvertisement,
    ProdigyCousinServicePurpose purpose, uint16_t group,
    ProdigyFederatedPermissionPair& derived)
{
  derived = {};
  if (pairUUID == 0 || sourceClusterUUID == 0 || destinationClusterUUID == 0 ||
      sourceClusterUUID == destinationClusterUUID ||
      !prodigyFederatedWorkloadPairCompatible(sourceAdvertisement, destinationAdvertisement, purpose, group)) return false;
  const uint16_t topologyGroups = destinationAdvertisement.shardGroups;
  const uint64_t sourcePrefix = prodigyFederatedServicePrefix(sourceAdvertisement, purpose);
  const uint64_t destinationPrefix = prodigyFederatedServicePrefix(destinationAdvertisement, purpose);
  String scope = {};
  prodigyFederatedAppendField(scope, "pair", pairUUID);
  prodigyFederatedAppendField(scope, "source", sourceClusterUUID);
  prodigyFederatedAppendField(scope, "destination", destinationClusterUUID);
  prodigyFederatedAppendField(scope, "workload", sourceAdvertisement.workloadUUID);
  prodigyFederatedAppendField(scope, "source-deployment", sourceAdvertisement.deploymentID);
  prodigyFederatedAppendField(scope, "destination-deployment", destinationAdvertisement.deploymentID);
  prodigyFederatedAppendField(scope, "purpose", uint64_t(purpose));
  prodigyFederatedAppendField(scope, "group", uint64_t(group));
  const uint128_t serviceUUID = prodigyFederatedDomainUUID("prodigy.federation.service.v1", scope);
  if (serviceUUID == 0) return false;
  auto construct = [&](bool sourceHalf, ProdigyLocalCousinServicePermission& permission) {
    permission.protocolVersion = ProdigyLocalCousinServicePermission::purposeVersion;
    String permissionScope = scope;
    prodigyFederatedAppendField(permissionScope, "half", uint64_t(sourceHalf ? 1 : 2));
    permission.permissionUUID = prodigyFederatedDomainUUID("prodigy.federation.permission.v1", permissionScope);
    permission.pairUUID = pairUUID; permission.logicalWorkloadUUID = sourceAdvertisement.workloadUUID;
    permission.logicalServiceUUID = serviceUUID;
    permission.localClusterUUID = sourceHalf ? sourceClusterUUID : destinationClusterUUID;
    permission.peerClusterUUID = sourceHalf ? destinationClusterUUID : sourceClusterUUID;
    permission.localHalf = sourceHalf ? CousinRouteHalf::source : CousinRouteHalf::destination;
    const auto& local = sourceHalf ? sourceAdvertisement : destinationAdvertisement;
    const auto& peer = sourceHalf ? destinationAdvertisement : sourceAdvertisement;
    permission.localApplicationID = local.applicationID; permission.peerApplicationID = peer.applicationID;
    permission.localCousinServicePrefix = sourceHalf ? sourcePrefix : destinationPrefix;
    permission.peerCousinServicePrefix = sourceHalf ? destinationPrefix : sourcePrefix;
    // A permission and its derived route are one exact service admission.
    // The existing v3 contract deliberately carries one owned slot, not an
    // implicit grant for every slot in a shard group.
    for (uint16_t slot = 0; slot < CousinRouteSlotBitmap::slotCount; ++slot)
      if (statefulServiceGroupOwnerForSlot(slot, topologyGroups) == group) {
        permission.slots.insert(slot); break;
      }
    permission.localDeploymentID = local.deploymentID;
    permission.canonicalPlanSHA256 = local.canonicalPlanSHA256; permission.artifactSHA256 = local.artifactSHA256;
    permission.artifactBytes = local.artifactBytes; permission.generation = 1;
    permission.state = ProdigyLocalCousinServicePermissionState::active; permission.purpose = purpose;
    permission.peerDeploymentID = peer.deploymentID; permission.peerCanonicalPlanSHA256 = peer.canonicalPlanSHA256;
    permission.peerArtifactSHA256 = peer.artifactSHA256; permission.peerArtifactBytes = peer.artifactBytes;
    permission.authorizedService = MeshServices::constrainPrefixToGroup(permission.peerCousinServicePrefix, group);
    // statefulCousin is the existing generic wire contract: its explicit
    // destination topology fields stay zero, while the exact shard is carried
    // by authorizedService and the single owned slot.
    permission.destinationShardGroup = purpose == ProdigyCousinServicePurpose::statefulCousin ? 0 : group;
    permission.destinationShardGroups = purpose == ProdigyCousinServicePurpose::statefulCousin ? 0 : topologyGroups;
  };
  construct(true, derived.source); construct(false, derived.destination);
  return derived.source.permissionUUID != 0 && derived.destination.permissionUUID != 0 &&
      prodigyLocalCousinServicePermissionValid(derived.source, false) &&
      prodigyLocalCousinServicePermissionValid(derived.destination, false) &&
      prodigyCousinServicePermissionPeerScopeMatches(derived.source, derived.destination);
}

static inline bool prodigyFederatedRouteOwnedByPermissions(
    const CousinRouteRecord& route, const ProdigyFederatedPermissionPair& permissions)
{
  const auto& source = permissions.source; const auto& destination = permissions.destination;
  return cousinRouteStructurallyValid(route) && route.pairUUID == source.pairUUID &&
      route.logicalWorkloadUUID == source.logicalWorkloadUUID &&
      route.logicalServiceUUID == source.logicalServiceUUID &&
      route.sourceClusterUUID == source.localClusterUUID && route.destinationClusterUUID == destination.localClusterUUID &&
      route.sourceApplicationID == source.localApplicationID && route.destinationApplicationID == destination.localApplicationID &&
      route.sourceCousinServicePrefix == source.localCousinServicePrefix &&
      route.destinationCousinServicePrefix == destination.localCousinServicePrefix &&
      route.sourcePermissionUUID == source.permissionUUID && route.destinationPermissionUUID == destination.permissionUUID &&
      route.slots == source.slots;
}

// Detects only permissions produced by this helper's v1 derivation.  This is
// deliberately stronger than a matching application/pair check so a retained
// manual permission remains outside autonomous retirement.
static inline bool prodigyFederatedPermissionIsDerived(const ProdigyLocalCousinServicePermission& permission)
{
  // This predicate is used only for records already committed by the local
  // authority.  An unaccepted request intentionally has the same derived
  // identity, but must never qualify for autonomous retirement.
  if (!prodigyLocalCousinServicePermissionValid(permission) ||
      permission.protocolVersion != ProdigyLocalCousinServicePermission::purposeVersion ||
      permission.purpose == ProdigyCousinServicePurpose::clientAuthority) return false;
  if (!MeshServices::isShard(permission.authorizedService)) return false;
  const uint16_t group = MeshServices::getGroup(permission.authorizedService);
  const bool sourceHalf = permission.localHalf == CousinRouteHalf::source;
  const uint128_t sourceCluster = sourceHalf ? permission.localClusterUUID : permission.peerClusterUUID;
  const uint128_t destinationCluster = sourceHalf ? permission.peerClusterUUID : permission.localClusterUUID;
  const uint64_t sourceDeployment = sourceHalf ? permission.localDeploymentID : permission.peerDeploymentID;
  const uint64_t destinationDeployment = sourceHalf ? permission.peerDeploymentID : permission.localDeploymentID;
  String scope = {};
  prodigyFederatedAppendField(scope, "pair", permission.pairUUID);
  prodigyFederatedAppendField(scope, "source", sourceCluster);
  prodigyFederatedAppendField(scope, "destination", destinationCluster);
  prodigyFederatedAppendField(scope, "workload", permission.logicalWorkloadUUID);
  prodigyFederatedAppendField(scope, "source-deployment", sourceDeployment);
  prodigyFederatedAppendField(scope, "destination-deployment", destinationDeployment);
  prodigyFederatedAppendField(scope, "purpose", uint64_t(permission.purpose));
  prodigyFederatedAppendField(scope, "group", uint64_t(group));
  if (permission.logicalServiceUUID != prodigyFederatedDomainUUID("prodigy.federation.service.v1", scope)) return false;
  prodigyFederatedAppendField(scope, "half", uint64_t(sourceHalf ? 1 : 2));
  return permission.permissionUUID == prodigyFederatedDomainUUID("prodigy.federation.permission.v1", scope);
}

static inline bool prodigyFederatedDeriveCousinRouteWithdrawal(
    const CousinRouteRecord& active, int64_t nowMs, CousinRouteState terminalState, CousinRouteRecord& withdrawn)
{
  withdrawn = {};
  if (!cousinRouteStructurallyValid(active) || cousinRouteTerminal(active) || nowMs < active.issuedAtMs ||
      (terminalState != CousinRouteState::withdrawn && terminalState != CousinRouteState::revoked) ||
      active.generation == UINT64_MAX) return false;
  withdrawn = active; withdrawn.generation = active.generation + 1; withdrawn.state = terminalState;
  withdrawn.issuedAtMs = nowMs; withdrawn.expiresAtMs = nowMs + cousinRouteMaximumLifetimeMs;
  withdrawn.withdrawalGeneration = withdrawn.generation; withdrawn.withdrawnAtMs = nowMs;
  String operationScope = {}; prodigyFederatedAppendField(operationScope, "route", active.routeUUID);
  prodigyFederatedAppendField(operationScope, "generation", withdrawn.generation);
  prodigyFederatedAppendField(operationScope, "state", uint64_t(terminalState));
  withdrawn.operationUUID = prodigyFederatedDomainUUID("prodigy.federation.route-withdrawal.v1", operationScope);
  if (withdrawn.operationUUID == 0 || withdrawn.operationUUID == active.operationUUID ||
      !cousinRouteRememberPriorOperationUUID(withdrawn, active.operationUUID)) return false;
  return cousinRouteStructurallyValid(withdrawn) && cousinRouteTransitionAllowed(active, withdrawn);
}

static inline uint128_t prodigyFederatedRouteOperationUUID(const CousinRouteRecord& route)
{
  String scope = {};
  prodigyFederatedAppendField(scope, "route", route.routeUUID);
  prodigyFederatedAppendField(scope, "epoch", route.keyEpoch);
  prodigyFederatedAppendField(scope, "root", route.rootGeneration);
  prodigyFederatedAppendField(scope, "generation", route.generation);
  prodigyFederatedAppendField(scope, "state", uint64_t(route.state));
  return prodigyFederatedDomainUUID("prodigy.federation.route-operation.v1", scope);
}

// A coordinator supplies the discovered exact counterpart.  The derivation is
// stable for one source/destination container pair; a replacement counterpart
// therefore has a distinct route identity and cannot overwrite a manual route.
static inline bool prodigyFederatedDeriveCousinRoute(
    const ProdigyFederatedPermissionPair& permissions, const ProdigyCousinCounterpart& destination,
    uint64_t keyEpoch, uint64_t rootGeneration, int64_t nowMs, int64_t lifetimeMs,
    const CousinRouteRecord *existing, CousinRouteState desiredState, CousinRouteRecord& derived,
    uint128_t selectedIncarnation = 0)
{
  derived = {};
  const auto& source = permissions.source; const auto& target = permissions.destination;
  if (!prodigyLocalCousinServicePermissionValid(source, false) ||
      !prodigyLocalCousinServicePermissionValid(target, false) ||
      !prodigyCousinServicePermissionPeerScopeMatches(source, target) ||
      keyEpoch == 0 || rootGeneration == 0 || nowMs <= 0 || lifetimeMs <= 0 ||
      lifetimeMs > cousinRouteMaximumLifetimeMs || destination.containerUUID == 0 ||
      destination.permission.permissionUUID != target.permissionUUID ||
      destination.permission.localClusterUUID != target.localClusterUUID ||
      destination.permission.localDeploymentID != target.localDeploymentID ||
      (target.purpose != ProdigyCousinServicePurpose::statefulCousin &&
       (destination.shardGroup != target.destinationShardGroup ||
        destination.shardGroups != target.destinationShardGroups)) ||
      destination.service != target.authorizedService || destination.publicAddress.is6 == false ||
      destination.publicAddress.isNull() || destination.publicTCPPort == 0) return false;
  String scope = {};
  prodigyFederatedAppendField(scope, "pair", source.pairUUID);
  prodigyFederatedAppendField(scope, "workload", source.logicalWorkloadUUID);
  prodigyFederatedAppendField(scope, "service", source.logicalServiceUUID);
  prodigyFederatedAppendField(scope, "source-deployment", source.localDeploymentID);
  prodigyFederatedAppendField(scope, "destination-container", destination.containerUUID);
  uint128_t address = 0;
  for (uint32_t i = 0; i < 16; ++i) address = (address << 8) | destination.publicAddress.v6[i];
  prodigyFederatedAppendField(scope, "destination-address", address);
  prodigyFederatedAppendField(scope, "destination-port", uint64_t(destination.publicTCPPort));
  uint128_t routeUUID = selectedIncarnation ? selectedIncarnation : prodigyFederatedDomainUUID("prodigy.federation.route.v1", scope);
  if (routeUUID == 0) return false;
  if (selectedIncarnation && !existing) return false;
  if (existing && (existing->routeUUID != routeUUID || !prodigyFederatedRouteOwnedByPermissions(*existing, permissions) ||
      !existing->destinationPublicAddress.equals(destination.publicAddress) || existing->destinationTCPPort != destination.publicTCPPort)) return false;
  if (existing != nullptr && cousinRouteTerminal(*existing)) {
    prodigyFederatedAppendField(scope, "previous-route", existing->routeUUID);
    prodigyFederatedAppendField(scope, "previous-generation", existing->generation);
    routeUUID = prodigyFederatedDomainUUID("prodigy.federation.route-incarnation.v1", scope);
    if (routeUUID == 0) return false;
  }
  derived.version = 3; derived.routeUUID = routeUUID; derived.pairUUID = source.pairUUID;
  derived.logicalWorkloadUUID = source.logicalWorkloadUUID; derived.logicalServiceUUID = source.logicalServiceUUID;
  derived.sourceClusterUUID = source.localClusterUUID; derived.sourceApplicationID = source.localApplicationID;
  derived.sourceCousinServicePrefix = source.localCousinServicePrefix;
  derived.destinationClusterUUID = target.localClusterUUID; derived.destinationApplicationID = target.localApplicationID;
  derived.destinationCousinServicePrefix = target.localCousinServicePrefix; derived.slots = source.slots;
  derived.destinationPublicAddress = destination.publicAddress; derived.destinationTCPPort = destination.publicTCPPort;
  derived.sourcePermissionUUID = source.permissionUUID; derived.destinationPermissionUUID = target.permissionUUID;
  derived.transportProtocol = IPPROTO_TCP; derived.destinationCIDR = 128; derived.pathMTU = cousinRouteMinimumPathMTU;
  derived.endpointKind = CousinRouteEndpointKind::privateContainer; derived.keyEpoch = keyEpoch; derived.rootGeneration = rootGeneration;
  derived.state = desiredState; derived.issuedAtMs = nowMs; derived.expiresAtMs = nowMs + lifetimeMs;
  derived.generation = existing && !cousinRouteTerminal(*existing) ? existing->generation + 1 : 1;
  derived.operationUUID = prodigyFederatedRouteOperationUUID(derived);
  if (existing && !cousinRouteTerminal(*existing)) {
    derived.priorOperationUUIDs = existing->priorOperationUUIDs;
    if (!cousinRouteRememberPriorOperationUUID(derived, existing->operationUUID)) return false;
  }
  if (cousinRouteTerminal(derived)) { derived.withdrawalGeneration = derived.generation; derived.withdrawnAtMs = nowMs; }
  // A terminal derived route is intentionally not revived: return with a new
  // deterministic route UUID for the caller to admit as a fresh incarnation.
  return cousinRouteStructurallyValid(derived) &&
      (existing == nullptr || cousinRouteTerminal(*existing) || cousinRouteTransitionAllowed(*existing, derived));
}
