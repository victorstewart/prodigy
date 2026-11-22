#pragma once

#include <arpa/inet.h>
#include <cstring>
#include <iterator>
#include <simdjson.h>
#include <string_view>

#include <prodigy/cousin.route.h>
#include <prodigy/cousin.discovery.h>
#include <prodigy/types.h>

// Caller-owned fields for one retry-stable route generation.  Mothership
// derives the pair, cluster, application, and service identities from the
// durable enrollment plus the two exact local permissions; callers cannot
// relabel those authority-owned fields in JSON.
class MothershipCousinRouteIntent {
public:
  uint128_t routeUUID = 0;
  uint128_t operationUUID = 0;
  uint128_t logicalWorkloadUUID = 0;
  uint128_t logicalServiceUUID = 0;
  uint128_t sourcePermissionUUID = 0;
  uint128_t destinationPermissionUUID = 0;
  CousinRouteSlotBitmap slots = {};
  uint128_t destinationRoutablePrefixUUID = 0;
  IPAddress destinationPublicAddress = {};
  uint8_t transportProtocol = 0;
  uint8_t destinationCIDR = 0;
  uint16_t destinationTCPPort = 0;
  uint16_t pathMTU = 0;
  CousinRouteEndpointKind endpointKind = CousinRouteEndpointKind::externalWormhole;
  uint64_t generation = 0;
  int64_t issuedAtMs = 0;
  int64_t expiresAtMs = 0;
  CousinRouteState state = CousinRouteState::active;
};

static inline bool mothershipParseCousinRouteIntentJSON(
    simdjson::dom::element document, MothershipCousinRouteIntent& intent,
    String& failure)
{
  intent = {};
  failure.clear();
  auto reject = [&]() {
    intent = {};
    failure.assign("invalid cousin route: require all canonical fields, without duplicates or unknown fields"_ctv);
    return false;
  };
  if (document.type() != simdjson::dom::element_type::OBJECT) return reject();
  constexpr std::string_view names[] = {
    "routeUUID", "operationUUID", "logicalWorkloadUUID", "logicalServiceUUID",
    "sourcePermissionUUID", "destinationPermissionUUID", "slots",
    "destinationRoutablePrefixUUID", "destinationPublicAddress", "transportProtocol",
    "destinationCIDR", "destinationTCPPort", "pathMTU", "generation",
    "issuedAtMs", "expiresAtMs", "state", "endpointKind"
  };
  uint32_t seen = 0;
  for (auto field : document.get_object())
  {
    uint32_t index = 0;
    while (index < std::size(names) && names[index] != field.key) ++index;
    if (index == std::size(names) || (seen & (uint32_t(1) << index))) return reject();
    seen |= uint32_t(1) << index;
    if (index <= 5 || index == 7)
    {
      std::string_view value;
      if (field.value.get(value) != simdjson::SUCCESS) return reject();
      String text; text.setInvariant(value.data(), value.size());
      uint128_t parsed = 0;
      if (!(index == 7 && text.equals("0x0"_ctv)) && !prodigyParseCanonicalHex128(text, parsed)) return reject();
      uint128_t *targets[] = {&intent.routeUUID, &intent.operationUUID,
        &intent.logicalWorkloadUUID, &intent.logicalServiceUUID,
        &intent.sourcePermissionUUID, &intent.destinationPermissionUUID};
      if (index <= 5) *targets[index] = parsed;
      else intent.destinationRoutablePrefixUUID = parsed;
    }
    else if (index == 6)
    {
      if (field.value.type() != simdjson::dom::element_type::ARRAY) return reject();
      uint32_t count = 0;
      for (auto entry : field.value.get_array())
      {
        uint64_t slot = 0;
        if (++count > CousinRouteSlotBitmap::slotCount || entry.get(slot) != simdjson::SUCCESS ||
            slot >= CousinRouteSlotBitmap::slotCount || intent.slots.contains(uint16_t(slot))) return reject();
        intent.slots.insert(uint16_t(slot));
      }
      if (count == 0) return reject();
    }
    else if (index == 8)
    {
      std::string_view value;
      if (field.value.get(value) != simdjson::SUCCESS || value.empty() || value.size() >= INET6_ADDRSTRLEN) return reject();
      char text[INET6_ADDRSTRLEN] = {};
      std::memcpy(text, value.data(), value.size());
      intent.destinationPublicAddress = {};
      intent.destinationPublicAddress.is6 = true;
      if (::inet_pton(AF_INET6, text, intent.destinationPublicAddress.v6) != 1) return reject();
      char canonical[INET6_ADDRSTRLEN] = {};
      if (::inet_ntop(AF_INET6, intent.destinationPublicAddress.v6, canonical, sizeof(canonical)) == nullptr ||
          value != std::string_view(canonical)) return reject();
    }
    else if (index == 9)
    {
      std::string_view value;
      if (field.value.get(value) != simdjson::SUCCESS || value != "TCP") return reject();
      intent.transportProtocol = IPPROTO_TCP;
    }
    else if (index == 17)
    {
      std::string_view value;
      if (field.value.get(value) != simdjson::SUCCESS || value != "privateContainer") return reject();
      intent.endpointKind = CousinRouteEndpointKind::privateContainer;
    }
    else if (index == 16)
    {
      std::string_view value;
      if (field.value.get(value) != simdjson::SUCCESS) return reject();
      if (value == "active") intent.state = CousinRouteState::active;
      else if (value == "draining") intent.state = CousinRouteState::draining;
      else if (value == "withdrawn") intent.state = CousinRouteState::withdrawn;
      else if (value == "revoked") intent.state = CousinRouteState::revoked;
      else return reject();
    }
    else if (index == 14 || index == 15)
    {
      int64_t value = 0;
      if (field.value.get(value) != simdjson::SUCCESS || value <= 0) return reject();
      (index == 14 ? intent.issuedAtMs : intent.expiresAtMs) = value;
    }
    else
    {
      uint64_t value = 0;
      if (field.value.get(value) != simdjson::SUCCESS || (index != 11 && value == 0)) return reject();
      if (index == 10) {
        if (value > UINT8_MAX) return reject();
        intent.destinationCIDR = uint8_t(value);
      } else if (index == 11) {
        if (value > UINT16_MAX) return reject();
        intent.destinationTCPPort = uint16_t(value);
      } else if (index == 12) {
        if (value > UINT16_MAX) return reject();
        intent.pathMTU = uint16_t(value);
      } else if (index == 13) intent.generation = value;
      else return reject();
    }
  }
  constexpr uint32_t required = (uint32_t(1) << 17) - 1;
  if ((seen & required) != required ||
      (intent.endpointKind == CousinRouteEndpointKind::privateContainer ?
       (intent.destinationRoutablePrefixUUID != 0 || intent.destinationCIDR != 128 ||
        (intent.destinationPublicAddress.isNull() != (intent.destinationTCPPort == 0))) :
       (intent.destinationRoutablePrefixUUID == 0 || intent.destinationPublicAddress.isNull() ||
        intent.destinationTCPPort == 0)) || intent.expiresAtMs <= intent.issuedAtMs ||
      intent.expiresAtMs - intent.issuedAtMs > cousinRouteMaximumLifetimeMs ||
      intent.destinationCIDR == 0 || intent.destinationCIDR > 128 ||
      intent.pathMTU < cousinRouteMinimumPathMTU || intent.pathMTU > cousinRouteMaximumPathMTU)
    return reject();
  return true;
}

// A private-container request may omit its endpoint or preserve one from a
// prior authenticated observation.  The destination Brain's current discovery
// record remains authoritative in both cases.
static inline bool mothershipResolvePrivateCousinRouteEndpoint(
    const MothershipCousinRouteIntent& intent,
    const ProdigyLocalCousinServicePermission& source,
    const ProdigyLocalCousinServicePermission& destination,
    const ProdigyCousinDiscoveryResponse& discovery,
    const Vector<DeploymentIdentityStatefulMember>& cohort,
    ProdigyCousinCounterpart& endpoint)
{
  endpoint = {};
  if (intent.endpointKind != CousinRouteEndpointKind::privateContainer ||
      intent.destinationRoutablePrefixUUID != 0 || intent.destinationCIDR != 128 ||
      (intent.destinationPublicAddress.isNull() != (intent.destinationTCPPort == 0)) ||
      !prodigyLocalCousinServicePermissionValid(source) ||
      !prodigyLocalCousinServicePermissionValid(destination) ||
      discovery.protocolVersion != ProdigyCousinDiscoveryResponse::version || !discovery.success ||
      discovery.records.size() > ProdigyCousinDiscoveryMaximumRecords) return false;

  uint16_t querySlot = CousinRouteSlotBitmap::slotCount;
  for (uint16_t slot = 0; slot < CousinRouteSlotBitmap::slotCount; ++slot)
    if (intent.slots.contains(slot)) { querySlot = slot; break; }
  if (querySlot == CousinRouteSlotBitmap::slotCount) return false;

  const ProdigyCousinCounterpart *selected = nullptr;
  Vector<const ProdigyCousinCounterpart *> eligible = {};
  for (const auto& candidate : discovery.records)
  {
    if (candidate.routablePrefixUUID != 0 ||
        !prodigyCousinCounterpartMatchesPermission(candidate, source, querySlot, true) ||
        !prodigyLocalCousinServicePermissionEqual(candidate.permission, destination)) continue;
    bool ownsEveryRequestedSlot = true;
    for (uint16_t slot = 0; slot < CousinRouteSlotBitmap::slotCount; ++slot)
      if (intent.slots.contains(slot) && !candidate.ownedSlots.contains(slot)) {
        ownsEveryRequestedSlot = false;
        break;
      }
    if (!ownsEveryRequestedSlot) continue;

    const DeploymentIdentityStatefulMember *member = nullptr;
    for (const auto& row : cohort) {
      if (row.clusterUUID != destination.localClusterUUID || row.containerUUID != candidate.containerUUID ||
          row.machineUUID != candidate.nodeUUID || row.shardGroup != candidate.shardGroup) continue;
      if (member) return false;
      member = &row;
    }
    if (!member) continue;
    // Multiple advertisements are interchangeable only for live replicas of
    // one all-writers shard. Conflicting endpoint identities stay ambiguous.
    for (const auto *previous : eligible) {
      if (previous->containerUUID == candidate.containerUUID ||
          (previous->publicAddress.equals(candidate.publicAddress) && previous->publicTCPPort == candidate.publicTCPPort) ||
          previous->shardGroup != candidate.shardGroup) return false;
    }
    eligible.push_back(&candidate);
    if (!intent.destinationPublicAddress.isNull() &&
        (!intent.destinationPublicAddress.equals(candidate.publicAddress) || intent.destinationTCPPort != candidate.publicTCPPort)) continue;
    if (!selected || candidate.containerUUID < selected->containerUUID) selected = &candidate;
  }
  if (!selected) return false;
  if (eligible.size() > 1) {
    for (const auto& row : cohort)
      if (row.clusterUUID == destination.localClusterUUID && row.shardGroup == selected->shardGroup && !row.allMasters) return false;
  }
  endpoint = *selected;
  return true;
}
