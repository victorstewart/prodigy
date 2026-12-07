#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <services/debug.h>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/resource.h>
#include <sys/random.h>
#include <unistd.h>
#include <stdarg.h>

#include <macros/bytes.h>
#include <services/bitsery.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/msg.h>
#include <networking/pool.h>
#include <networking/socket.h>
#include <networking/eth.h>

#include <ebpf/interface.h>
#include <ebpf/common/structs.h>

#include <prodigy/quic.cid.generator.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/neuron/base.h>
#include <prodigy/neuron/containers.h>
#include <prodigy/netdev.detect.h>
#include <prodigy/types.h>
#include <prodigy/cousin.discovery.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/quic.cid.h>
#include <switchboard/common/structs.h>
#include <switchboard/owned.routable.prefix.h>
#include <switchboard/whitehole.route.h>

#ifndef NAMETAG_PRODIGY_DEV_FAKE_IPV4_ROUTE
#define NAMETAG_PRODIGY_DEV_FAKE_IPV4_ROUTE 0
#endif

struct quic_cid_aes_decrypt_state {

  uint32_t rk[44];
};

namespace switchboard_runtime {
class Wormhole;
} // namespace switchboard_runtime

class SwitchboardPortal {
public:

  IPAddress address;
  uint16_t port;
  uint8_t proto;
  bool isQuic;
  bool gatewayListener = false;

  bytell_hash_set<switchboard_runtime::Wormhole *> wormholes;
  bool hasQuicCidKeyState = false;
  // QUIC CID keys are Switchboard routing metadata only. They are unrelated to
  // TLS resumption ticket keys and must not be used for TLS ticket encryption.
  uint128_t quicCidKeyMaterialByIndex[2] = {};
  uint32_t slot;

  uint64_t hash(void) const
  {
    // Portal identity is its public tuple and QUIC mode. Do not include object
    // padding or mutable routing state: stack lookup keys may carry arbitrary
    // padding and must find the existing portal.
    uint8_t identity[21] = {};
    memcpy(identity, address.v6, sizeof(address.v6));
    identity[16] = address.is6 ? 1 : 0;
    memcpy(identity + 17, &port, sizeof(port));
    identity[19] = proto;
    identity[20] = isQuic ? 1 : 0;
    return Hasher::hash<Hasher::SeedPolicy::thread_shared>(identity, sizeof(identity));
  }

  bool equals(const SwitchboardPortal& lhs) const
  {
    return address.equals(lhs.address) && port == lhs.port && proto == lhs.proto && isQuic == lhs.isQuic;
  }

  portal_definition generatePortalDefinition(void) const
  {
    portal_definition portalDef = {};

    memcpy(portalDef.addr6, address.v6, 16);
    portalDef.port = switchboardPortalKeyPort(port);
    portalDef.proto = proto;

    return portalDef;
  }

};

using Portal = SwitchboardPortal;

// Portal lookup uses transient tuple queries. The generic pointer container
// compares addresses, so keep semantic ownership in this local dereferencing
// key policy rather than relying on object allocation identity.
struct SwitchboardPortalPointerHasher {
  using hash_policy = ska::power_of_two_hash_policy;

  size_t operator()(const SwitchboardPortal *portal) const
  {
    return portal == nullptr ? 0 : size_t(portal->hash());
  }
};

struct SwitchboardPortalPointerEquals {
  bool operator()(const SwitchboardPortal *lhs, const SwitchboardPortal *rhs) const
  {
    return lhs == rhs || (lhs != nullptr && rhs != nullptr && lhs->equals(*rhs));
  }
};

#if USE_MIMALLOC == 2
using SwitchboardPortalSet = ska::bytell_hash_set<
  SwitchboardPortal *,
  SwitchboardPortalPointerHasher,
  SwitchboardPortalPointerEquals,
  mi_stl_allocator<SwitchboardPortal *>>;
#else
using SwitchboardPortalSet = ska::bytell_hash_set<
  SwitchboardPortal *,
  SwitchboardPortalPointerHasher,
  SwitchboardPortalPointerEquals>;
#endif

static inline bool switchboardAssignDeterministicPortalSlots(
    Vector<SwitchboardPortal *>& ordered,
    Vector<uint32_t>& freeSlots)
{
  std::sort(ordered.begin(), ordered.end(), [](const SwitchboardPortal *lhs, const SwitchboardPortal *rhs) {
    int addressOrder = std::memcmp(lhs->address.v6, rhs->address.v6, sizeof(lhs->address.v6));
    if (addressOrder != 0)
    {
      return addressOrder < 0;
    }
    if (lhs->address.is6 != rhs->address.is6)
    {
      return lhs->address.is6 < rhs->address.is6;
    }
    if (lhs->port != rhs->port)
    {
      return lhs->port < rhs->port;
    }
    if (lhs->proto != rhs->proto)
    {
      return lhs->proto < rhs->proto;
    }
    return lhs->isQuic < rhs->isQuic;
  });

  bool changed = false;
  for (uint32_t index = 0; index < ordered.size(); ++index)
  {
    const uint32_t slot = uint32_t(MAX_PORTALS - 1u - index);
    changed = changed || ordered[index]->slot != slot;
    ordered[index]->slot = slot;
  }

  freeSlots.clear();
  freeSlots.reserve(MAX_PORTALS - ordered.size());
  for (uint32_t slot = 0; slot < MAX_PORTALS - ordered.size(); ++slot)
  {
    freeSlots.push_back(slot);
  }
  return changed;
}

class SwitchboardWormholeEgressBindingEntry {
public:

  switchboard_wormhole_egress_key key = {};
  switchboard_wormhole_egress_binding binding = {};
};

class SwitchboardWormholeEgress4BindingEntry {
public:

  switchboard_wormhole_egress4_key key = {};
  switchboard_wormhole_egress_binding binding = {};
};

static inline bool switchboardGenerateWormholeOwnerGeneration(uint64_t& generation)
{
  do
  {
    uint8_t *output = reinterpret_cast<uint8_t *>(&generation);
    size_t remaining = sizeof(generation);
    while (remaining > 0)
    {
      ssize_t bytes = getrandom(output, remaining, 0);
      if (bytes < 0)
      {
        if (errno == EINTR)
        {
          continue;
        }
        generation = 0;
        return false;
      }
      if (bytes == 0)
      {
        generation = 0;
        return false;
      }
      output += bytes;
      remaining -= size_t(bytes);
    }
  } while (generation == 0);
  return true;
}

static inline bool switchboardWormholeAdmissionProfileValid(uint8_t profile)
{
  return profile == SWITCHBOARD_WORMHOLE_ADMISSION_NONE ||
         profile == SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT;
}

static inline bool switchboardBuildWormholeEgressBinding(const IPAddress& externalAddress,
                                                         uint16_t externalPort,
                                                         uint8_t proto,
                                                         uint64_t ownerGeneration,
                                                         uint8_t admissionProfile,
                                                         switchboard_wormhole_egress_binding& binding)
{
  if (externalPort == 0 || proto == 0 || ownerGeneration == 0 ||
      !switchboardWormholeAdmissionProfileValid(admissionProfile) ||
      (admissionProfile == SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT &&
       (proto != IPPROTO_TCP || !externalAddress.is6 || externalAddress.isNull())))
  {
    binding = {};
    return false;
  }

  binding = {};
  binding.port = htons(externalPort);
  binding.proto = proto;
  binding.is_ipv6 = externalAddress.is6 ? 1 : 0;
  binding.admission_profile = admissionProfile;
  binding.owner_generation = ownerGeneration;
  std::memcpy(binding.addr6, externalAddress.v6, sizeof(binding.addr6));
  return true;
}

static inline bool switchboardBuildWormholeEgressBinding(const IPAddress& externalAddress,
                                                         uint16_t externalPort,
                                                         uint8_t proto,
                                                         uint64_t ownerGeneration,
                                                         switchboard_wormhole_egress_binding& binding)
{
  return switchboardBuildWormholeEgressBinding(externalAddress, externalPort, proto, ownerGeneration,
                                                SWITCHBOARD_WORMHOLE_ADMISSION_NONE, binding);
}

static inline bool switchboardWormholeEgressKeysEqual(const switchboard_wormhole_egress_key& lhs,
                                                      const switchboard_wormhole_egress_key& rhs)
{
  return std::memcmp(&lhs, &rhs, sizeof(lhs)) == 0;
}

static inline bool switchboardWormholeEgress4KeysEqual(const switchboard_wormhole_egress4_key& lhs,
                                                       const switchboard_wormhole_egress4_key& rhs)
{
  return std::memcmp(&lhs, &rhs, sizeof(lhs)) == 0;
}

static inline bool switchboardWormholeEgressDesiredContainsKey(const Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                                               const switchboard_wormhole_egress_key& key)
{
  for (const SwitchboardWormholeEgressBindingEntry& desired : desiredBindings)
  {
    if (switchboardWormholeEgressKeysEqual(desired.key, key))
    {
      return true;
    }
  }

  return false;
}

static inline bool switchboardWormholeEgress4DesiredContainsKey(const Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings,
                                                                const switchboard_wormhole_egress4_key& key)
{
  for (const SwitchboardWormholeEgress4BindingEntry& entry : desiredBindings)
  {
    if (switchboardWormholeEgress4KeysEqual(entry.key, key))
    {
      return true;
    }
  }

  return false;
}

template <typename UpsertFn, typename DeleteFn>
static inline void switchboardReconcileWormholeEgressBindings(const Vector<switchboard_wormhole_egress_key>& existingKeys,
                                                              const Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                                              UpsertFn&& upsert,
                                                              DeleteFn&& remove)
{
  for (const SwitchboardWormholeEgressBindingEntry& desired : desiredBindings)
  {
    upsert(desired);
  }

  for (const switchboard_wormhole_egress_key& existingKey : existingKeys)
  {
    if (switchboardWormholeEgressDesiredContainsKey(desiredBindings, existingKey) == false)
    {
      remove(existingKey);
    }
  }
}

template <typename UpsertFn, typename DeleteFn>
static inline void switchboardReconcileWormholeEgress4Bindings(const Vector<switchboard_wormhole_egress4_key>& existingKeys,
                                                               const Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings,
                                                               UpsertFn&& upsert,
                                                               DeleteFn&& remove)
{
  for (const SwitchboardWormholeEgress4BindingEntry& desired : desiredBindings)
  {
    upsert(desired);
  }

  for (const switchboard_wormhole_egress4_key& existingKey : existingKeys)
  {
    if (switchboardWormholeEgress4DesiredContainsKey(desiredBindings, existingKey) == false)
    {
      remove(existingKey);
    }
  }
}

static inline void switchboardSyncWormholeEgressBindingsForProgram(BPFProgram *program,
                                                                   const Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                                                   uint32_t ifidx,
                                                                   const char *scope)
{
  if (program == nullptr)
  {
    return;
  }

  program->openMap("wh_egress"_ctv, [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Switchboard missing %s wh_egress map ifidx=%u\n",
                 (scope ? scope : "egress"),
                 ifidx);
      return;
    }

    Vector<switchboard_wormhole_egress_key> existingKeys = {};
    switchboard_wormhole_egress_key currentKey = {};
    switchboard_wormhole_egress_key nextKey = {};
    bool haveCurrentKey = false;

    int nextResult = 0;
    errno = 0;
    while ((nextResult = bpf_map_get_next_key(map_fd, haveCurrentKey ? &currentKey : nullptr, &nextKey)) == 0)
    {
      existingKeys.push_back(nextKey);
      currentKey = nextKey;
      haveCurrentKey = true;
    }
    if (nextResult != 0 && errno != ENOENT)
    {
      basics_log("Switchboard %s wh_egress get_next failed ifidx=%u errno=%d\n",
                 (scope ? scope : "egress"),
                 ifidx,
                 errno);
    }

    switchboardReconcileWormholeEgressBindings(existingKeys, desiredBindings, [&](const SwitchboardWormholeEgressBindingEntry& desired) -> void {
      if (bpf_map_update_elem(map_fd, &desired.key, &desired.binding, BPF_ANY) != 0)
      {
        basics_log("Switchboard %s wh_egress update failed ifidx=%u errno=%d port=%u proto=%u\n",
                   (scope ? scope : "egress"),
                   ifidx,
                   errno,
                   unsigned(ntohs(desired.key.port)),
                   unsigned(desired.key.proto));
      }
    },
                                               [&](const switchboard_wormhole_egress_key& staleKey) -> void {
                                                 if (bpf_map_delete_elem(map_fd, &staleKey) != 0)
                                                 {
                                                   basics_log("Switchboard %s wh_egress delete failed ifidx=%u errno=%d port=%u proto=%u\n",
                                                              (scope ? scope : "egress"),
                                                              ifidx,
                                                              errno,
                                                              unsigned(ntohs(staleKey.port)),
                                                              unsigned(staleKey.proto));
                                                 }
                                               });
  });
}

static inline void switchboardSyncWormholeEgress4BindingsForProgram(BPFProgram *program,
                                                                    const Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings,
                                                                    uint32_t ifidx,
                                                                    const char *scope)
{
  if (program == nullptr)
  {
    return;
  }

  program->openMap("wh_egress4"_ctv, [&](int map_fd) -> void {
    if (map_fd < 0)
    {
      basics_log("Switchboard missing %s wh_egress4 map ifidx=%u\n",
                 (scope ? scope : "egress4"),
                 ifidx);
      return;
    }

    Vector<switchboard_wormhole_egress4_key> existingKeys = {};
    switchboard_wormhole_egress4_key currentKey = {};
    switchboard_wormhole_egress4_key nextKey = {};
    bool haveCurrentKey = false;

    int nextResult = 0;
    errno = 0;
    while ((nextResult = bpf_map_get_next_key(map_fd, haveCurrentKey ? &currentKey : nullptr, &nextKey)) == 0)
    {
      existingKeys.push_back(nextKey);
      currentKey = nextKey;
      haveCurrentKey = true;
    }
    if (nextResult != 0 && errno != ENOENT)
    {
      basics_log("Switchboard %s wh_egress4 get_next failed ifidx=%u errno=%d\n",
                 (scope ? scope : "egress4"),
                 ifidx,
                 errno);
    }

    switchboardReconcileWormholeEgress4Bindings(existingKeys, desiredBindings, [&](const SwitchboardWormholeEgress4BindingEntry& desired) -> void {
      if (bpf_map_update_elem(map_fd, &desired.key, &desired.binding, BPF_ANY) != 0)
      {
        basics_log("Switchboard %s wh_egress4 update failed ifidx=%u errno=%d port=%u proto=%u\n",
                   (scope ? scope : "egress4"),
                   ifidx,
                   errno,
                   unsigned(ntohs(desired.key.port)),
                   unsigned(desired.key.proto));
      }
    },
                                                [&](const switchboard_wormhole_egress4_key& staleKey) -> void {
                                                  if (bpf_map_delete_elem(map_fd, &staleKey) != 0)
                                                  {
                                                    basics_log("Switchboard %s wh_egress4 delete failed ifidx=%u errno=%d port=%u proto=%u\n",
                                                               (scope ? scope : "egress4"),
                                                               ifidx,
                                                               errno,
                                                               unsigned(ntohs(staleKey.port)),
                                                               unsigned(staleKey.proto));
                                                  }
                                                });
  });
}

namespace switchboard_runtime {
class Wormhole {
public:

  uint32_t containerID;
  uint16_t port;
  uint8_t proto;
  ServiceUserCapacity userCapacity;
  uint32_t weight = 1;
  uint64_t ownerGeneration = 0;
  uint8_t admissionProfile = SWITCHBOARD_WORMHOLE_ADMISSION_NONE;
  ::Wormhole definition = {};
  SwitchboardPortal *portal;

  // Maglev ring identity. Every machine must build the same ring for the same
  // backends, across restarts, so this hashes only the fields that identify
  // the backend (the same ones equals() compares), packed without padding,
  // with the process-stable global seed. Pointers, generations, weights and
  // per-thread seeds would make each machine's ring different.
  uint64_t hash(void) const
  {
    uint8_t identity[sizeof(containerID) + sizeof(port) + sizeof(proto)] = {};
    std::memcpy(identity, &containerID, sizeof(containerID));
    std::memcpy(identity + sizeof(containerID), &port, sizeof(port));
    std::memcpy(identity + sizeof(containerID) + sizeof(port), &proto, sizeof(proto));
    return Hasher::hash<Hasher::SeedPolicy::global_shared>(identity, sizeof(identity));
  }

  // Local change detection for ring republication: any routing state that
  // the published ring entries depend on, but not the owning portal pointer.
  // This never leaves the process, so the per-thread seed is fine here.
  uint64_t ringStateFingerprint(void) const
  {
    const uint8_t *start = reinterpret_cast<const uint8_t *>(&containerID);
    const uint8_t *end = reinterpret_cast<const uint8_t *>(&portal);
    return Hasher::hash<Hasher::SeedPolicy::thread_shared>(start, static_cast<uint64_t>(end - start));
  }

  bool equals(const Wormhole& lhs) const
  {
    return (containerID == lhs.containerID) && (port == lhs.port) && (proto == lhs.proto);
  }
};

class Whitehole {
public:

  uint32_t containerID = 0;
  IPAddress address = {};
  uint16_t port = 0;
  uint8_t proto = 0;
  uint64_t nonce = 0;

  uint64_t hash(void) const
  {
    const uint8_t *start = reinterpret_cast<const uint8_t *>(&containerID);
    const uint8_t *end = reinterpret_cast<const uint8_t *>(&nonce) + sizeof(nonce);
    return Hasher::hash<Hasher::SeedPolicy::thread_shared>(start, static_cast<uint64_t>(end - start));
  }

  bool equals(const Whitehole& lhs) const
  {
    return containerID == lhs.containerID && port == lhs.port && proto == lhs.proto && nonce == lhs.nonce && address.equals(lhs.address);
  }
};
} // namespace switchboard_runtime

#include <switchboard/maglevhashv2.h>
#include <switchboard/maglev.ring.prepare.h>

class Switchboard {
  friend class SwitchboardRingTestAccess;
public:
  enum class RingConsumer : uint32_t { brainReceipt, containerRefresh };
private:

  EthDevice& eth;
  BPFProgram *bpf_router = nullptr;
  BPFProgram *host_ingress = nullptr;
  BPFProgram *host_egress = nullptr;
  // A usable private BGP fallback needs the boundary routing maps even when
  // this machine has no public portals or other boundary consumers.
  bool privateBGPBoundaryConsumer = false;
  // An optional Ethernet veth delivers decrypted web-tunnel packets.  It
  // deliberately reuses the boundary programs, rather than loading another
  // object with a divergent copy of the routing maps.
  EthDevice *additionalIngressEth = nullptr;
  int additionalIngressTCXLink = -1;
  bool additionalIngressXDPAttached = false;
  uint32_t additionalIngressIfidx = 0;
  uint32_t additionalIngressXDPProgramID = 0;
  uint32_t additionalIngressTCXProgramID = 0;
  // A root-selected physical overlay NIC carries IP-in-IP before the host
  // router decapsulates it. It shares the primary programs and maps; only
  // its two TCX links are distinct.
  EthDevice *privateOverlayEth = nullptr;
  int privateOverlayIngressTCXLink = -1;
  int privateOverlayEgressTCXLink = -1;
  uint32_t privateOverlayIfidx = 0;
  uint32_t privateOverlayIngressProgramID = 0;
  uint32_t privateOverlayEgressProgramID = 0;
  // An ordinary Prodigy exec can leave the prior process's additional XDP
  // attachment alive while this Switchboard replaces the primary attachment.
  // Keep an exact, pre-replacement primary-program witness for the normal
  // successor path. An older orphan can instead be admitted only after the
  // stricter compiled-program family, map-shape, and subnet validation below.
  struct RetainedAdditionalIngressXDPWitness {
    uint32_t programID = 0;
    uint32_t mapCount = 0;
    uint8_t tag[BPF_TAG_SIZE] = {};
    bool valid = false;
  } retainedAdditionalIngressXDPWitness;
  struct local_container_subnet6 subnet = {};

  Vector<IPPrefix> announcingPrefixes;
  Vector<DistributableExternalSubnet> routableSubnets;
  Vector<IPPrefix> hostedIngressPrefixes;
  Vector<switchboard_owned_routable_prefix4_key> installedOwnedRoutablePrefixes4;
  Vector<switchboard_owned_routable_prefix6_key> installedOwnedRoutablePrefixes6;
  Vector<portal_definition> installedWhiteholeBindingKeys;

  SwitchboardPortalSet portals;
  bytell_hash_subset<uint32_t, switchboard_runtime::Wormhole *> wormholesByContainer;
  bytell_hash_map<uint32_t, String> wormholeRevisionByContainer;
  bytell_hash_subset<uint32_t, switchboard_runtime::Whitehole *> whiteholesByContainer;
  Vector<uint32_t> portalSlots;

  // Desired routing remains Ring-owned. The worker sees only copied endpoints
  // and creates private inner maps; the current owner alone publishes them.
  struct PortalRingState {
    uint64_t generation = 0;
    uint8_t datacenterPrefix = 0;
    std::vector<MaglevHashV2::Endpoint> endpoints;
    std::vector<uint64_t> stateFingerprints;
    std::shared_ptr<SwitchboardMaglevRingPrepareResult> prepared;
    bool failed = false;
  };
  std::unordered_map<SwitchboardPortal *, PortalRingState> portalRings;
  std::unique_ptr<ProdigyArtifactIO> ringPreparation;
  std::shared_ptr<uint8_t> ringPreparationLifetime = std::make_shared<uint8_t>(0);
  std::unordered_map<uint64_t, std::function<void(bool)>> ringWaiters;
  uint64_t nextRingGeneration = 1;
  bool ringPreparationInFlight = false;
  bool resettingRings = false;
  bool ringPreparationQuiescing = false;

  // QUIC CID state belongs to the same desired/published owner as portal
  // rings.  A program identity is the kernel map ID, never a reused C++
  // pointer.  The initial scan is deliberately bounded: a preattached ARRAY
  // can contain stale decrypt keys that must be removed before an applied
  // routing receipt is emitted.
  static constexpr uint32_t quicCidMapEntries = MAX_PORTALS * 2;
  // Bound both operation count and elapsed time: a count alone can still
  // accumulate slow map calls into a long Ring callback. Yield through the
  // existing reconciliation wake without releasing the routing receipt.
  static constexpr uint32_t quicCidReconcileOperationsPerTurn = 32;
  struct RoutingReconcileBudget {
    uint32_t remaining = quicCidReconcileOperationsPerTurn;
    const std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(1);

    bool available(uint32_t operations = 1) const
    {
      return remaining >= operations && std::chrono::steady_clock::now() < deadline;
    }

    bool take(uint32_t operations = 1)
    {
      if (!available(operations)) return false;
      remaining -= operations;
      return true;
    }
  };
  struct QuicCidProgramState {
    // Store only observed non-zero slots.  The initial scan proves every
    // omitted slot is zero, avoiding a 2,048-entry resident copy per peer.
    bytell_hash_map<uint32_t, quic_cid_aes_decrypt_state> published = {};
    uint32_t scanCursor = 0;
    Vector<uint32_t> dirtyIndices = {};
    uint32_t dirtyCursor = 0;
    uint64_t desiredGeneration = 0;
    bool scanned = false;
    bool failed = false;
  };
  std::unordered_map<uint32_t, QuicCidProgramState> quicCidPrograms;
  bool quicCidDiscoveryFailed = false;
  bool quicCidReconciliationDirty = false;
  // Rebuilt once when a coalesced request reaches the Ring, never for every
  // bounded continuation.  Only non-zero desired slots are retained.
  bytell_hash_map<uint32_t, quic_cid_aes_decrypt_state> quicCidDesired = {};
  bool quicCidDesiredRefreshPending = false;
  uint64_t quicCidDesiredGeneration = 1;
  // The cursor is an index into a fresh, per-callback program list.  It never
  // retains a BPFProgram pointer past that callback; kernel map identities are
  // retained only until the entire sweep can safely prune removed maps.
  uint32_t quicCidProgramSweepCursor = 0;
  uint32_t quicCidProgramSweepCount = 0;
  bool quicCidProgramSweepComplete = false;
  bytell_hash_set<uint32_t> quicCidSweepActiveMapIDs = {};

  // Non-QUIC routing uses the same Ring wake and receipt barrier. Each hash
  // map is adopted once by kernel identity, then only changed entries are
  // written. No program or portal pointer survives a continuation.
  // Withdraw changed/stale definitions before a slot is reassigned. Targets
  // and complete inner rings must precede the new definitions, including
  // across Ring turns; otherwise an old portal could select a different one.
  enum class RuntimeMap : uint8_t { retiredPortals, targets, egress, egress4, rings, portals, count };
  using RuntimeEntries = std::unordered_map<std::string, std::string>;
  struct RuntimeMapState {
    RuntimeEntries published;
    std::string scanKey;
    std::vector<std::string> dirty;
    size_t cursor = 0;
    uint64_t generation = 0;
    bool removingPortals = false;
    bool scanned = false;
    bool failed = false;
  };
  std::unordered_map<uint32_t, RuntimeMapState> runtimeMaps;
  std::array<RuntimeEntries, size_t(RuntimeMap::count)> runtimeDesired;
  uint64_t runtimeGeneration = 1;
  size_t runtimeProgramCursor = 0;
  size_t runtimeMapCursor = 0;
  std::vector<std::pair<uintptr_t, uint8_t>> runtimeProgramIdentities;
  std::unordered_set<uint32_t> runtimeActiveMapIDs;
  bool runtimeRoutingDirty = false;
  bool runtimeDesiredPending = false;
  bool runtimeRoutingFailed = false;

  template<class T> static std::string routingBytes(const T& value)
  { return std::string(reinterpret_cast<const char *>(&value), sizeof(value)); }

  struct QuicCidReconcileWakeLifetime {
    uint32_t pending = 0;
  };
  std::shared_ptr<QuicCidReconcileWakeLifetime> quicCidReconcileWakeLifetime =
      std::make_shared<QuicCidReconcileWakeLifetime>();

  class QuicCidReconcileWake final : public TimeoutDispatcher {
  public:
    Switchboard *owner = nullptr;
    std::shared_ptr<QuicCidReconcileWakeLifetime> lifetime;
    TimeoutPacket packet = {};
    QuicCidReconcileWake(Switchboard *requestedOwner,
                          std::shared_ptr<QuicCidReconcileWakeLifetime> requestedLifetime)
        : owner(requestedOwner), lifetime(std::move(requestedLifetime))
    {
      lifetime->pending += 1;
      packet.dispatcher = this;
    }

    void cancel(void)
    {
      owner = nullptr;
      Ring::queueCancelTimeout(&packet);
    }

    void dispatchTimeout(TimeoutPacket *completedPacket) override
    {
      if (completedPacket != &packet) return;
      Switchboard *completedOwner = owner;
      if (completedOwner) completedOwner->quicCidReconcileWake = nullptr;
      if (lifetime && lifetime->pending > 0) lifetime->pending -= 1;
      delete this;
      if (completedOwner) completedOwner->continueQuicCidReconciliation();
    }
  };
  QuicCidReconcileWake *quicCidReconcileWake = nullptr;

  static bool sameRingEndpoints(const std::vector<MaglevHashV2::Endpoint>& a,
                                const std::vector<MaglevHashV2::Endpoint>& b)
  {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
      if (a[i].num != b[i].num || a[i].weight != b[i].weight || a[i].hash != b[i].hash) return false;
    return true;
  }

  void settleRingWaiters()
  {
    if (ringPreparationInFlight) return;
    if (runtimeRoutingDirty || runtimeRoutingFailed)
    {
      if (runtimeRoutingFailed)
      {
        wormholeRevisionByContainer.clear();
        auto failed = std::move(ringWaiters);
        ringWaiters.clear();
        for (auto& [id, completion] : failed) { (void)id; completion(false); }
      }
      return;
    }
    if (quicCidReconciliationReady() == false)
    {
      if (quicCidReconciliationFailed())
      {
        auto failed = std::move(ringWaiters);
        ringWaiters.clear();
        for (auto& [id, completion] : failed) { (void)id; completion(false); }
      }
      return;
    }
    bool ok = true;
    for (const auto& [portal, state] : portalRings)
    {
      (void)portal;
      if (!state.failed && (!state.prepared || state.prepared->generation != state.generation)) return;
      ok = ok && !state.failed;
    }
    // A failed asynchronous publication can have reached some programs. It is
    // not a successful transaction or a proven rollback; force a fresh retry.
    if (!ok) wormholeRevisionByContainer.clear();
    auto ready = std::move(ringWaiters);
    ringWaiters.clear();
    for (auto& [id, completion] : ready) { (void)id; completion(ok); }
  }

  void preparePendingRings()
  {
    if (ringPreparationInFlight || resettingRings || ringPreparationQuiescing) return;
    std::vector<SwitchboardMaglevRingPrepareRequest> requests;
    for (const auto& [portal, state] : portalRings)
    {
      (void)portal;
      if (!state.failed && (!state.prepared || state.prepared->generation != state.generation))
      {
        requests.push_back({state.generation, state.datacenterPrefix, state.endpoints});
        if (requests.size() == 8) break; // bound one worker/completion batch
      }
    }
    if (requests.empty()) { settleRingWaiters(); return; }
    if (!ringPreparation) ringPreparation = ProdigyArtifactIO::startOwned();
    auto failed = [this]() {
      ringPreparationInFlight = false;
      for (auto& [portal, state] : portalRings)
      {
        (void)portal;
        if (!state.prepared || state.prepared->generation != state.generation) state.failed = true;
      }
      basics_log("Switchboard ring preparation failed ifidx=%u\n", eth.ifidx);
      requestRuntimeRoutingReconciliation();
      settleRingWaiters();
    };
    if (!ringPreparation) { failed(); return; }
    const std::weak_ptr<uint8_t> lifetime = ringPreparationLifetime;
    ringPreparationInFlight = true;
    if (!switchboardPrepareMaglevRingsAsync(*ringPreparation, std::move(requests),
        switchboardDefaultMaglevMapBackend(),
        [this, lifetime](std::vector<SwitchboardMaglevRingPrepareResult>&& results) {
          if (lifetime.expired()) return;
          ringPreparationInFlight = false;
          for (auto& result : results)
          {
            for (auto& [portal, state] : portalRings)
            {
              if (state.generation != result.generation) continue;
              if (!result.prepared())
              {
                state.failed = true;
                basics_log("Switchboard inner ring preparation failed ifidx=%u slot=%u error=%u errno=%d\n",
                           eth.ifidx, unsigned(portal->slot), unsigned(result.error), result.errorNumber);
                break;
              }
              auto prepared = std::make_shared<SwitchboardMaglevRingPrepareResult>(std::move(result));
              state.prepared = prepared;
              break;
            }
          }
          // A failure must wake the routing barrier too: QUIC may already
          // have completed while the worker was still preparing this batch.
          requestRuntimeRoutingReconciliation();
          preparePendingRings();
        },
        [lifetime, failed](std::exception_ptr) { if (!lifetime.expired()) failed(); })) failed();
  }


  // Portal slots cross the machine boundary in overlay packets.  They must
  // therefore depend on the portal set, not on each node's replay order.
  bool assignDeterministicPortalSlots(void)
  {
    Vector<SwitchboardPortal *> ordered = {};
    ordered.reserve(portals.size());
    for (SwitchboardPortal *portal : portals)
    {
      if (portal != nullptr)
      {
        ordered.push_back(portal);
      }
    }
    return switchboardAssignDeterministicPortalSlots(ordered, portalSlots);
  }

#if PRODIGY_DEBUG
  static void appendAttachLogImpl(const char *message)
  {
    if (message == nullptr)
    {
      return;
    }

    int fd = open("/switchboard.attach.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
    {
      return;
    }

    (void)write(fd, message, strlen(message));
    (void)write(fd, "\n", 1);
    (void)close(fd);
  }

  static void appendAttachLogfImpl(const char *format, ...)
  {
    if (format == nullptr)
    {
      return;
    }

    char line[512] = {};
    va_list args;
    va_start(args, format);
    (void)vsnprintf(line, sizeof(line), format, args);
    va_end(args);

    appendAttachLogImpl(line);
  }
#endif

#if PRODIGY_DEBUG
#define appendAttachLog(...) appendAttachLogImpl(__VA_ARGS__)
#define appendAttachLogf(...) appendAttachLogfImpl(__VA_ARGS__)
#else
#define appendAttachLog(...) ((void)0)
#define appendAttachLogf(...) ((void)0)
#endif

  static __u32 kernelMapIDForFD(int fd)
  {
    if (fd < 0)
    {
      return 0;
    }

    struct bpf_map_info info = {};
    __u32 infoLen = sizeof(info);
    if (bpf_map_get_info_by_fd(fd, &info, &infoLen) != 0)
    {
      return 0;
    }

    return info.id;
  }

  static bool fileReadable(const char *path)
  {
    return (path && path[0] && access(path, R_OK) == 0);
  }

  static bool parseDefaultRouteDevice(String& deviceName)
  {
    FILE *routes = fopen("/proc/net/route", "r");
    if (routes == nullptr)
    {
      return false;
    }

    char line[512] = {};
    if (fgets(line, sizeof(line), routes) == nullptr)
    {
      fclose(routes);
      return false;
    }

    while (fgets(line, sizeof(line), routes) != nullptr)
    {
      char iface[IF_NAMESIZE] = {};
      char destination[32] = {};
      char gateway[32] = {};
      unsigned int flags = 0;

      if (sscanf(line, "%15s %31s %31s %x", iface, destination, gateway, &flags) < 4)
      {
        continue;
      }

      if (strcmp(destination, "00000000") == 0 && (flags & RTF_UP))
      {
        deviceName.assign(iface);
        fclose(routes);
        return true;
      }
    }

    fclose(routes);
    return false;
  }

  static bool resolveBoundaryDevice(String& deviceName)
  {
    if (const char *switchboardNetdev = getenv("SWITCHBOARD_NETDEV"); switchboardNetdev && switchboardNetdev[0])
    {
      deviceName.assign(switchboardNetdev);
      return true;
    }

    if (prodigyGetPrimaryNetworkDeviceOverride(deviceName))
    {
      return true;
    }

    return prodigyResolvePrimaryNetworkDevice(deviceName) || parseDefaultRouteDevice(deviceName);
  }

  static String resolveBalancerObjectPath(void)
  {
    String resolvedPath;

    if (const char *overridePath = getenv("SWITCHBOARD_BALANCER_OBJ"); fileReadable(overridePath))
    {
      resolvedPath.assign(overridePath);
      return resolvedPath;
    }

    String executablePath = {};
    if (prodigyResolveCurrentExecutablePath(executablePath))
    {
      String executableDirectory = {};
      prodigyDirname(executablePath, executableDirectory);
      if (executableDirectory.size() > 0 && executableDirectory[executableDirectory.size() - 1] != '/')
      {
        executableDirectory.append('/');
      }
      executableDirectory.append("balancer.ebpf.o"_ctv);
      if (fileReadable(executableDirectory.c_str()))
      {
        return executableDirectory;
      }
    }

    if (fileReadable("/root/balancer.ebpf.o"))
    {
      resolvedPath.assign("/root/balancer.ebpf.o");
      return resolvedPath;
    }

    if (fileReadable("/root/prodigy/balancer.ebpf.o"))
    {
      resolvedPath.assign("/root/prodigy/balancer.ebpf.o");
      return resolvedPath;
    }

    if (fileReadable("balancer.ebpf.o"))
    {
      resolvedPath.assign("balancer.ebpf.o");
      return resolvedPath;
    }

    resolvedPath.assign("balancer.ebpf.o");
    return resolvedPath;
  }

  static bool usePreattachedXDPProgram(void)
  {
    if (const char *mode = getenv("SWITCHBOARD_USE_PREATTACHED_XDP"); mode && mode[0] == '1' && mode[1] == '\0')
    {
      return true;
    }

    return false;
  }

  static bool detachCurrentXDP(EthDevice& eth)
  {
    constexpr static uint32_t xdpQueryModes[] = {
        XDP_FLAGS_DRV_MODE,
        XDP_FLAGS_SKB_MODE,
        0};

    uint32_t currentProgID = 0;
    uint32_t detachFlags = 0;
    bool foundXDP = false;

    for (uint32_t queryFlags : xdpQueryModes)
    {
      currentProgID = 0;
      int queryResult = bpf_xdp_query_id(eth.ifidx, queryFlags, &currentProgID);
      if (queryResult != 0)
      {
        basics_log("Switchboard detachCurrentXDP query failed ifidx=%u flags=0x%x result=%d errno=%d\n",
                   eth.ifidx,
                   queryFlags,
                   queryResult,
                   errno);
        continue;
      }

      if (currentProgID != 0)
      {
        detachFlags = (queryFlags & XDP_FLAGS_MODES);
        foundXDP = true;
        break;
      }
    }

    if (foundXDP == false)
    {
      return true;
    }

    int detachResult = bpf_xdp_detach(eth.ifidx, detachFlags, nullptr);
    if (detachResult != 0)
    {
      basics_log("Switchboard detachCurrentXDP failed ifidx=%u prog_id=%u flags=0x%x rc=%d errno=%d\n",
                 eth.ifidx,
                 currentProgID,
                 detachFlags,
                 detachResult,
                 errno);
      return false;
    }

    return true;
  }

#if PRODIGY_DEBUG
  static void appendCurrentXDPStateImpl(EthDevice& eth, StringType auto&& balancerObjectPath, const char *stage)
  {
    __u32 drvProgID = 0;
    __u32 skbProgID = 0;
    __u32 anyProgID = 0;
    int drvRC = bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_DRV_MODE, &drvProgID);
    int skbRC = bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_SKB_MODE, &skbProgID);
    int anyRC = bpf_xdp_query_id(eth.ifidx, 0, &anyProgID);
    if (drvRC != 0 || skbRC != 0 || anyRC != 0)
    {
      basics_log("Switchboard XDP state query failed stage=%s ifidx=%u drvRC=%d skbRC=%d anyRC=%d errno=%d\n",
                 (stage ? stage : "unknown"),
                 eth.ifidx,
                 drvRC,
                 skbRC,
                 anyRC,
                 errno);
    }

    appendAttachLogf(
        "Switchboard XDP state stage=%s ifidx=%u path=%s readable=%d drvRC=%d drvProg=%u skbRC=%d skbProg=%u anyRC=%d anyProg=%u errno=%d",
        (stage ? stage : "unknown"),
        eth.ifidx,
        balancerObjectPath.c_str(),
        fileReadable(balancerObjectPath.c_str()) ? 1 : 0,
        drvRC,
        drvProgID,
        skbRC,
        skbProgID,
        anyRC,
        anyProgID,
        errno);
  }
#define appendCurrentXDPState(...) appendCurrentXDPStateImpl(__VA_ARGS__)
#else
#define appendCurrentXDPState(...) ((void)0)
#endif

  static void ensureBPFMemlockLimit(void)
  {
    struct rlimit limit = {};
    limit.rlim_cur = RLIM_INFINITY;
    limit.rlim_max = RLIM_INFINITY;

    if (setrlimit(RLIMIT_MEMLOCK, &limit) != 0)
    {
      basics_log("Switchboard setrlimit(RLIMIT_MEMLOCK) failed errno=%d\n", errno);
      char line[128] = {};
      (void)snprintf(line, sizeof(line), "Switchboard setrlimit memlock failed errno=%d", errno);
      appendAttachLog(line);
    }
  }

  static void buildQuicCidDecryptState(uint128_t keyMaterial, quic_cid_aes_decrypt_state& aesState)
  {
    aesState = {};

    uint8_t key[16] = {};
    wormholeQuicCidExtractKeyBytes(keyMaterial, key);
    if (prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk) == false)
    {
      basics_log("Switchboard OpenSSL decrypt key setup failed\n");
    }
  }

  bool refreshQuicCidDesired(void)
  {
    bytell_hash_map<uint32_t, quic_cid_aes_decrypt_state> desired = {};
    for (const SwitchboardPortal *portal : portals)
    {
      if (portal == nullptr || portal->isQuic == false || portal->hasQuicCidKeyState == false)
      {
        continue;
      }
      for (uint8_t keyIndex = 0; keyIndex < 2; ++keyIndex)
      {
        const uint128_t keyMaterial = portal->quicCidKeyMaterialByIndex[keyIndex];
        const uint32_t mapIndex = quicCidPortalDecryptMapIndex(
            portal->slot, wormholeQuicCidKeyMaterialPhase(keyMaterial));
        if (mapIndex >= quicCidMapEntries) continue;
        quic_cid_aes_decrypt_state state = {};
        buildQuicCidDecryptState(keyMaterial, state);
        desired.insert_or_assign(mapIndex, state);
      }
    }

    if (desired.size() == quicCidDesired.size())
    {
      bool unchanged = true;
      for (const auto& [index, state] : desired)
      {
        const auto current = quicCidDesired.find(index);
        if (current == quicCidDesired.end() ||
            std::memcmp(&current->second, &state, sizeof(state)) != 0)
        {
          unchanged = false;
          break;
        }
      }
      if (unchanged) return false;
    }

    quicCidDesired = std::move(desired);
    if (quicCidDesiredGeneration < UINT64_MAX) quicCidDesiredGeneration += 1;
    return true;
  }

  void collectActiveQuicCidPrograms(Vector<BPFProgram *>& programs) const
  {
    auto add = [&programs](BPFProgram *program) {
      if (program != nullptr && std::find(programs.begin(), programs.end(), program) == programs.end())
      {
        programs.push_back(program);
      }
    };
    add(bpf_router);
    add(host_ingress);
    forEachActivePeerProgram([&add](BPFProgram *program) { add(program); });
  }

  bool quicCidProgramConverged(const QuicCidProgramState& state) const
  {
    return state.scanned && !state.failed &&
           state.desiredGeneration == quicCidDesiredGeneration &&
           state.dirtyCursor == state.dirtyIndices.size();
  }

  void refreshQuicCidProgramDirtyIndices(QuicCidProgramState& state)
  {
    if (!state.scanned || state.desiredGeneration == quicCidDesiredGeneration) return;
    state.dirtyIndices.clear();
    for (const auto& [index, desired] : quicCidDesired)
    {
      const auto observed = state.published.find(index);
      if (observed == state.published.end() ||
          std::memcmp(&observed->second, &desired, sizeof(desired)) != 0)
      {
        state.dirtyIndices.push_back(index);
      }
    }
    for (const auto& [index, observed] : state.published)
    {
      (void)observed;
      if (quicCidDesired.contains(index) == false) state.dirtyIndices.push_back(index);
    }
    state.dirtyCursor = 0;
    state.desiredGeneration = quicCidDesiredGeneration;
  }

  bool reconcileQuicCidProgram(BPFProgram *program,
                               RoutingReconcileBudget& budget,
                               bytell_hash_set<uint32_t>& activeMapIDs)
  {
    if (program == nullptr) return true;
    if (!budget.available()) return false;
    bool complete = false;
    uint32_t resolvedMapID = 0;
    program->openMap("quic_cid_dec"_ctv, [this, &complete, &resolvedMapID, &budget, &activeMapIDs](int mapFD) {
      if (mapFD < 0)
      {
        basics_log("Switchboard missing quic_cid_dec during reconciliation ifidx=%u\n", eth.ifidx);
        quicCidDiscoveryFailed = true;
        complete = true;
        return;
      }
      if (!budget.take()) return; // map-ID metadata lookup
      const uint32_t mapID = kernelMapIDForFD(mapFD);
      if (mapID == 0)
      {
        basics_log("Switchboard quic_cid_dec identity lookup failed ifidx=%u fd=%d\n", eth.ifidx, mapFD);
        quicCidDiscoveryFailed = true;
        complete = true;
        return;
      }
      resolvedMapID = mapID;
      QuicCidProgramState& state = quicCidPrograms[mapID];
      while (state.scanned == false && budget.take())
      {
        quic_cid_aes_decrypt_state observed = {};
        errno = 0;
        if (bpf_map_lookup_elem(mapFD, &state.scanCursor, &observed) != 0)
        {
          basics_log("Switchboard quic_cid_dec read failed ifidx=%u map=%u index=%u errno=%d\n",
                     eth.ifidx, mapID, state.scanCursor, errno);
          state.failed = true;
          return;
        }
        const quic_cid_aes_decrypt_state empty = {};
        if (std::memcmp(&observed, &empty, sizeof(empty)) != 0)
        {
          state.published.insert_or_assign(state.scanCursor, observed);
        }
        state.scanCursor += 1;
        if (state.scanCursor == quicCidMapEntries)
        {
          state.scanned = true;
          refreshQuicCidProgramDirtyIndices(state);
        }
      }
      refreshQuicCidProgramDirtyIndices(state);
      while (state.dirtyCursor < state.dirtyIndices.size() && budget.take())
      {
        const uint32_t index = state.dirtyIndices[state.dirtyCursor];
        const auto desired = quicCidDesired.find(index);
        const quic_cid_aes_decrypt_state empty = {};
        const quic_cid_aes_decrypt_state& expected =
            desired == quicCidDesired.end() ? empty : desired->second;
        errno = 0;
        if (bpf_map_update_elem(mapFD, &index, &expected, BPF_ANY) != 0)
        {
          basics_log("Switchboard quic_cid_dec reconcile update failed ifidx=%u map=%u index=%u errno=%d\n",
                     eth.ifidx, mapID, index, errno);
          state.failed = true;
          return;
        }
        if (desired == quicCidDesired.end()) state.published.erase(index);
        else state.published.insert_or_assign(index, expected);
        state.dirtyCursor += 1;
      }
    });
    if (resolvedMapID == 0) return complete;
    const auto state = quicCidPrograms.find(resolvedMapID);
    complete = state != quicCidPrograms.end() && quicCidProgramConverged(state->second);
    // A map replaced during its initial scan never joined this completed
    // sweep. Retaining its partial mirror would keep readiness false forever.
    if (complete) activeMapIDs.insert(resolvedMapID);
    return complete;
  }

  bool quicCidProgramStatesConverged(void) const
  {
    if (quicCidDiscoveryFailed || quicCidProgramSweepComplete == false) return false;
    for (const auto& [mapID, state] : quicCidPrograms)
    {
      (void)mapID;
      if (!quicCidProgramConverged(state)) return false;
    }
    return true;
  }

  bool quicCidReconciliationReady(void) const
  {
    return quicCidReconciliationDirty == false && quicCidProgramStatesConverged();
  }

  bool quicCidReconciliationFailed(void) const
  {
    if (quicCidDiscoveryFailed) return true;
    for (const auto& [mapID, state] : quicCidPrograms)
    {
      (void)mapID;
      if (state.failed) return true;
    }
    return false;
  }

  void continueQuicCidReconciliation(void)
  {
    if (resettingRings || ringPreparationQuiescing) return;
    // Timers and control I/O queued by earlier completions must reach the
    // kernel before this callback enters blocking BPF calls. Otherwise their
    // relative timeouts start only after the slow map work, allowing another
    // reconciliation turn to run before the control timer becomes ready.
    Ring::submitPending();
    RoutingReconcileBudget budget;
    quicCidDiscoveryFailed = false;
    if (quicCidDesiredRefreshPending)
    {
      quicCidDesiredRefreshPending = false;
      (void)refreshQuicCidDesired();
    }
    Vector<BPFProgram *> programs = {};
    collectActiveQuicCidPrograms(programs);
    if (quicCidProgramSweepCount != programs.size())
    {
      quicCidProgramSweepCursor = 0;
      quicCidProgramSweepComplete = false;
      quicCidSweepActiveMapIDs.clear();
    }
    quicCidProgramSweepCount = programs.size();
    continueRuntimeRoutingReconciliation(budget);
    while (quicCidProgramSweepCursor < programs.size() && budget.available())
    {
      if (reconcileQuicCidProgram(programs[quicCidProgramSweepCursor], budget,
                                  quicCidSweepActiveMapIDs) == false)
      {
        break;
      }
      quicCidProgramSweepCursor += 1;
      if (quicCidReconciliationFailed()) break;
    }
    if (quicCidProgramSweepCursor == programs.size())
    {
      for (auto it = quicCidPrograms.begin(); it != quicCidPrograms.end();)
      {
        if (quicCidSweepActiveMapIDs.contains(it->first) == false) it = quicCidPrograms.erase(it);
        else ++it;
      }
      quicCidProgramSweepComplete = true;
    }
    quicCidReconciliationDirty = quicCidProgramStatesConverged() == false;
    if ((runtimeRoutingDirty && !runtimeRoutingFailed && !runtimeRoutingWaitingForPreparation()) ||
        (quicCidReconciliationReady() == false && quicCidReconciliationFailed() == false))
    {
      if (quicCidReconcileWake == nullptr)
      {
        quicCidReconcileWake = new QuicCidReconcileWake(this, quicCidReconcileWakeLifetime);
        quicCidReconcileWake->packet.setTimeoutUs(1);
        Ring::queueTimeout(&quicCidReconcileWake->packet);
      }
    }
    settleRingWaiters();
  }

  void requestQuicCidReconciliation(void)
  {
    // A fresh runtime-routing request is the explicit retry boundary for a
    // prior map failure.  Timer-driven continuation deliberately leaves a
    // failure sticky, so a bad map cannot busy-loop BPF syscalls.  Re-scan on
    // a new request because the active map may have been replaced meanwhile.
    if (quicCidReconciliationFailed())
    {
      quicCidDiscoveryFailed = false;
      for (auto& [mapID, state] : quicCidPrograms)
      {
        (void)mapID;
        if (state.failed == false) continue;
        state = {};
      }
    }
    quicCidDesiredRefreshPending = true;
    quicCidReconciliationDirty = true;
    quicCidProgramSweepCursor = 0;
    quicCidProgramSweepCount = 0;
    quicCidProgramSweepComplete = false;
    quicCidSweepActiveMapIDs.clear();
    if (resettingRings || ringPreparationQuiescing || quicCidReconcileWake != nullptr) return;
    quicCidReconcileWake = new QuicCidReconcileWake(this, quicCidReconcileWakeLifetime);
    quicCidReconcileWake->packet.setTimeoutUs(1);
    Ring::queueTimeout(&quicCidReconcileWake->packet);
  }

  void requestRuntimeRoutingReconciliation()
  {
    if (resettingRings || ringPreparationQuiescing) return;
    if (runtimeRoutingFailed)
    {
      for (auto& [id, state] : runtimeMaps)
      { (void)id; if (state.failed) state = {}; }
      runtimeRoutingFailed = false;
    }
    runtimeRoutingDirty = runtimeDesiredPending = true;
    runtimeProgramCursor = runtimeMapCursor = 0;
    runtimeActiveMapIDs.clear();
    requestQuicCidReconciliation();
  }

  void refreshRuntimeRoutingDesired()
  {
    std::array<RuntimeEntries, size_t(RuntimeMap::count)> desired;
    for (auto *portal : portals)
    {
      const auto ring = portalRings.find(portal);
      if (ring == portalRings.end() || ring->second.failed || !ring->second.prepared ||
          ring->second.prepared->generation != ring->second.generation) continue;
      // The generation disambiguates an inner FD recycled after an older
      // prepared ring is released. Only the FD prefix is passed to BPF.
      std::string ringValue = routingBytes(ring->second.prepared->innerMapFD);
      ringValue += routingBytes(ring->second.generation);
      desired[size_t(RuntimeMap::rings)].emplace(routingBytes(portal->slot), std::move(ringValue));
      portal_meta meta = {};
      meta.flags = portal->isQuic ? F_QUIC_PORTAL : 0;
      // openWormhole keeps every endpoint of one portal on the same admission
      // profile. Publish the protected profile with the portal so XDP can pass
      // pair-grant TCP to host TC, the existing exact-grant owner.
      for (const auto *wormhole : portal->wormholes)
      {
        if (wormhole != nullptr &&
            wormhole->admissionProfile == SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT)
        {
          meta.flags |= F_PAIR_GRANT_PORTAL;
          break;
        }
      }
      meta.slot = portal->slot;
      desired[size_t(RuntimeMap::portals)].emplace(routingBytes(portal->generatePortalDefinition()), routingBytes(meta));
    }
    for (const auto& [containerID, wormholes] : wormholesByContainer)
    {
      (void)containerID;
      for (const auto *wormhole : wormholes)
      {
        if (!wormhole || !wormhole->portal) continue;
        switchboard_wormhole_target_key key = {};
        if (!buildWormholeTargetKey(wormhole->portal, wormhole->containerID, key))
        { runtimeRoutingFailed = true; return; }
        const __u16 port = htons(wormhole->port);
        desired[size_t(RuntimeMap::targets)].insert_or_assign(routingBytes(key), routingBytes(port));
      }
    }
    Vector<SwitchboardWormholeEgressBindingEntry> egress = {};
    Vector<SwitchboardWormholeEgress4BindingEntry> egress4 = {};
    collectWormholeEgressBindingEntries(egress, egress4);
    for (const auto& entry : egress)
      desired[size_t(RuntimeMap::egress)].insert_or_assign(routingBytes(entry.key), routingBytes(entry.binding));
    for (const auto& entry : egress4)
      desired[size_t(RuntimeMap::egress4)].insert_or_assign(routingBytes(entry.key), routingBytes(entry.binding));
    if (desired != runtimeDesired)
    {
      runtimeDesired = std::move(desired);
      ++runtimeGeneration;
    }
  }

  struct RuntimeProgram {
    static constexpr uint8_t ingress = 1;
    static constexpr uint8_t egress = 2;
    BPFProgram *program;
    uint8_t directions;
  };

  void collectActiveRuntimePrograms(std::vector<RuntimeProgram>& programs) const
  {
    auto add = [&programs](BPFProgram *program, uint8_t directions) {
      if (!program) return;
      for (auto& entry : programs)
        if (entry.program == program) { entry.directions |= directions; return; }
      programs.push_back({program, directions});
    };
    // A reopened program exposes only maps referenced by its BPF instructions.
    // The balancer selects ingress targets; egress bindings belong to routers.
    add(bpf_router, RuntimeProgram::ingress);
    add(host_ingress, RuntimeProgram::ingress | RuntimeProgram::egress);
    add(host_egress, RuntimeProgram::egress);
    if (!thisNeuron) return;
    for (const auto& [id, container] : thisNeuron->containers)
    {
      (void)id;
      if (!container || container->plan.useHostNetworkNamespace || !container->netdevs.areActive()) continue;
      add(container->peer_program, RuntimeProgram::ingress | RuntimeProgram::egress);
      add(container->primary_program, RuntimeProgram::egress);
    }
  }

  bool reconcileRuntimeMap(BPFProgram *program, RuntimeMap kind, RoutingReconcileBudget& budget)
  {
    if (!budget.available()) return false;
    const bool rings = kind == RuntimeMap::rings;
    const bool retiringPortals = kind == RuntimeMap::retiredPortals;
    const char *mapName = kind == RuntimeMap::retiredPortals || kind == RuntimeMap::portals ? "ext_portals" :
        kind == RuntimeMap::targets ? "wh_targets" :
        kind == RuntimeMap::egress ? "wh_egress" :
        kind == RuntimeMap::egress4 ? "wh_egress4" : "cid_rings";
    const size_t keySize = kind == RuntimeMap::targets ? sizeof(switchboard_wormhole_target_key) :
        kind == RuntimeMap::egress ? sizeof(switchboard_wormhole_egress_key) :
        kind == RuntimeMap::egress4 ? sizeof(switchboard_wormhole_egress4_key) :
        rings ? sizeof(uint32_t) : sizeof(portal_definition);
    const size_t valueSize = kind == RuntimeMap::targets ? sizeof(__u16) :
        kind == RuntimeMap::egress || kind == RuntimeMap::egress4 ? sizeof(switchboard_wormhole_egress_binding) :
        rings ? sizeof(uint32_t) : sizeof(portal_meta);
    const __u32 expectedMapType = rings ? BPF_MAP_TYPE_ARRAY_OF_MAPS : BPF_MAP_TYPE_HASH;
    bool complete = false;
    auto reconcile = [&](int fd) {
      if (!budget.take()) return;
      bpf_map_info info = {};
      __u32 length = sizeof(info);
      int infoResult = -1;
      int infoErrno = 0;
      if (fd >= 0)
      {
        infoResult = bpf_map_get_info_by_fd(fd, &info, &length);
        if (infoResult != 0) infoErrno = errno;
      }
      const bool schemaMatches = info.id != 0 && info.key_size == keySize && info.value_size == valueSize &&
                                 info.type == expectedMapType;
      if (fd < 0 || infoResult != 0 || schemaMatches == false)
      {
        std::fprintf(stderr,
                     "Switchboard routing map identity/schema failed ifidx=%u map=%s expectedKind=%u fd=%d getInfoResult=%d getInfoErrno=%d mapID=%u mapType=%u mapKeySize=%u mapValueSize=%u expectedType=%u expectedKeySize=%u expectedValueSize=%u\n",
                     eth.ifidx, mapName, unsigned(kind), fd, infoResult, infoErrno, info.id, info.type,
                     info.key_size, info.value_size, expectedMapType, unsigned(keySize), unsigned(valueSize));
        runtimeRoutingFailed = true;
        return;
      }
      auto& state = runtimeMaps[info.id];
      const auto& desired = runtimeDesired[size_t(retiringPortals ? RuntimeMap::portals : kind)];
      auto fail = [&]() {
        std::fprintf(stderr, "Switchboard routing reconciliation failed ifidx=%u kind=%u map=%u errno=%d\n",
                   eth.ifidx, unsigned(kind), info.id, errno);
        state.failed = runtimeRoutingFailed = true;
      };
      if (state.failed) { runtimeRoutingFailed = true; return; }
      // Old unreachable inner slots are inert without ext_portals. Publish
      // every desired slot on adoption; never enumerate 1,024 empty slots.
      if (rings) state.scanned = true;
      // Keep enumeration and its value read together so yielding never loses
      // an adopted key. A syscall (or this two-call pair) is not preemptible;
      // check elapsed time before starting the next bounded unit of work.
      while (!state.scanned && budget.take(2))
      {
        std::string next(keySize, '\0');
        if (bpf_map_get_next_key(fd, state.scanKey.empty() ? nullptr : state.scanKey.data(), next.data()) != 0)
        {
          if (errno != ENOENT) { fail(); return; }
          ++budget.remaining; // No value lookup followed end-of-map.
          state.scanned = true;
          break;
        }
        std::string value(valueSize, '\0');
        if (bpf_map_lookup_elem(fd, next.data(), value.data()) != 0)
        { fail(); return; }
        if (state.published.contains(next) || state.published.size() >= info.max_entries)
        { errno = ELOOP; fail(); return; }
        state.published.emplace(next, std::move(value));
        state.scanKey = std::move(next);
      }
      if (!state.scanned) return;
      if (state.generation != runtimeGeneration || state.removingPortals != retiringPortals)
      {
        state.dirty.clear();
        if (!retiringPortals)
          for (const auto& [key, value] : desired)
          {
            const auto observed = state.published.find(key);
            if (observed == state.published.end() || observed->second != value) state.dirty.push_back(key);
          }
        for (const auto& [key, value] : state.published)
        {
          const auto expected = desired.find(key);
          if (expected == desired.end() || (retiringPortals && expected->second != value)) state.dirty.push_back(key);
        }
        state.cursor = 0;
        state.generation = runtimeGeneration;
        state.removingPortals = retiringPortals;
      }
      while (state.cursor < state.dirty.size() && budget.take())
      {
        const auto& key = state.dirty[state.cursor];
        const auto expected = desired.find(key);
        if (retiringPortals || expected == desired.end())
        {
          if (bpf_map_delete_elem(fd, key.data()) != 0 && errno != ENOENT) { fail(); return; }
          state.published.erase(key);
        }
        else
        {
          if (bpf_map_update_elem(fd, key.data(), expected->second.data(), BPF_ANY) != 0) { fail(); return; }
          state.published.insert_or_assign(key, expected->second);
        }
        ++state.cursor;
      }
      complete = state.cursor == state.dirty.size();
      if (complete) runtimeActiveMapIDs.insert(info.id);
    };
    switch (kind)
    {
      case RuntimeMap::retiredPortals: program->openMap("ext_portals"_ctv, reconcile); break;
      case RuntimeMap::targets: program->openMap("wh_targets"_ctv, reconcile); break;
      case RuntimeMap::egress: program->openMap("wh_egress"_ctv, reconcile); break;
      case RuntimeMap::egress4: program->openMap("wh_egress4"_ctv, reconcile); break;
      case RuntimeMap::rings: program->openMap("cid_rings"_ctv, reconcile); break;
      case RuntimeMap::portals: program->openMap("ext_portals"_ctv, reconcile); break;
      default: break;
    }
    return complete;
  }

  bool runtimeRoutingWaitingForPreparation() const
  {
    if (ringPreparationInFlight) return true;
    for (const auto& [portal, state] : portalRings)
    {
      (void)portal;
      if (!state.failed && (!state.prepared || state.prepared->generation != state.generation)) return true;
    }
    return false;
  }

  void continueRuntimeRoutingReconciliation(RoutingReconcileBudget& budget)
  {
    if (!runtimeRoutingDirty || runtimeRoutingFailed) return;
    if (runtimeDesiredPending)
    {
      // Prepared results schedule this owner; retain the previous applied
      // view while a replacement inner map is being built privately.
      if (runtimeRoutingWaitingForPreparation()) return;
      runtimeDesiredPending = false;
      refreshRuntimeRoutingDesired();
      if (runtimeRoutingFailed) return;
    }
    std::vector<RuntimeProgram> programs;
    collectActiveRuntimePrograms(programs);
    std::vector<std::pair<uintptr_t, uint8_t>> identities;
    for (const auto& entry : programs)
      identities.emplace_back(reinterpret_cast<uintptr_t>(entry.program), entry.directions);
    if (identities != runtimeProgramIdentities)
    {
      runtimeProgramIdentities = std::move(identities);
      runtimeProgramCursor = runtimeMapCursor = 0;
      runtimeActiveMapIDs.clear();
    }
    while (runtimeProgramCursor < programs.size() && budget.available())
    {
      const auto& entry = programs[runtimeProgramCursor];
      const auto kind = RuntimeMap(runtimeMapCursor);
      const bool egress = kind == RuntimeMap::egress || kind == RuntimeMap::egress4;
      if (entry.directions & (egress ? RuntimeProgram::egress : RuntimeProgram::ingress))
        if (!reconcileRuntimeMap(entry.program, kind, budget)) return;
      if (++runtimeMapCursor == size_t(RuntimeMap::count))
      { runtimeMapCursor = 0; ++runtimeProgramCursor; }
    }
    if (runtimeProgramCursor != programs.size()) return;
    for (auto it = runtimeMaps.begin(); it != runtimeMaps.end();)
      if (!runtimeActiveMapIDs.contains(it->first)) it = runtimeMaps.erase(it);
      else ++it;
    runtimeRoutingDirty = false;
  }

  template <typename Callback>
  void forEachActivePeerProgram(Callback&& callback) const
  {
    if (thisNeuron == nullptr)
    {
      return;
    }

    for (const auto& [uuid, container] : thisNeuron->containers)
    {
      (void)uuid;

      if (container == nullptr || container->plan.useHostNetworkNamespace || container->netdevs.areActive() == false || container->peer_program == nullptr)
      {
        continue;
      }

      callback(container->peer_program);
    }
  }

  void syncAllPortalQuicCidDecryptStates(void)
  {
    requestQuicCidReconciliation();
  }

  bool buildContainerIDStruct(uint32_t containerKey, container_id& id) const
  {
    if (containerKey == 0)
    {
      id = {};
      return false;
    }

    id = {};
    id.hasID = true;
    id.value[0] = subnet.dpfx;
    id.value[1] = static_cast<uint8_t>((containerKey >> 16) & 0xFF);
    id.value[2] = static_cast<uint8_t>((containerKey >> 8) & 0xFF);
    id.value[3] = static_cast<uint8_t>(containerKey & 0xFF);
    id.value[4] = static_cast<uint8_t>((containerKey >> 24) & 0xFF);
    return true;
  }

  bool buildWormholeTargetKey(const SwitchboardPortal *portal, uint32_t containerKey, switchboard_wormhole_target_key& key) const
  {
    if (portal == nullptr)
    {
      key = {};
      return false;
    }

    container_id id = {};
    if (buildContainerIDStruct(containerKey, id) == false)
    {
      key = {};
      return false;
    }

    key = {};
    key.slot = portal->slot;
    std::memcpy(key.container, id.value, sizeof(key.container));
    return true;
  }

  bool buildWormholeEgressKey(uint32_t containerKey, uint16_t containerPort, uint8_t proto, switchboard_wormhole_egress_key& key) const
  {
    container_id id = {};
    if (buildContainerIDStruct(containerKey, id) == false || containerPort == 0 || proto == 0)
    {
      key = {};
      return false;
    }

    // This key has padding bytes in its C layout. Zero the full object so
    // userspace map updates byte-match the BPF-side lookup key, which also
    // clears the whole struct before populating fields.
    std::memset(&key, 0, sizeof(key));
    std::memcpy(key.container, id.value, sizeof(key.container));
    key.port = htons(containerPort);
    key.proto = proto;
    return true;
  }

  bool buildWormholeEgress4Key(const IPAddress& externalAddress,
                               uint16_t containerPort,
                               uint8_t proto,
                               switchboard_wormhole_egress4_key& key) const
  {
    if (externalAddress.is6 || externalAddress.v4 == 0 || containerPort == 0 || proto == 0)
    {
      key = {};
      return false;
    }

    key = {};
    key.addr = externalAddress.v4;
    key.port = htons(containerPort);
    key.proto = proto;
    return true;
  }

  void collectWormholeEgressBindingEntries(Vector<SwitchboardWormholeEgressBindingEntry>& desiredBindings,
                                           Vector<SwitchboardWormholeEgress4BindingEntry>& desiredBindings4)
  {
    desiredBindings.clear();
    desiredBindings4.clear();

    for (const auto& [containerID, wormholes] : wormholesByContainer)
    {
      (void)containerID;

      for (switchboard_runtime::Wormhole *wormhole : wormholes)
      {
        if (wormhole == nullptr || wormhole->portal == nullptr)
        {
          continue;
        }

        SwitchboardWormholeEgressBindingEntry desired = {};
        if (buildWormholeEgressKey(wormhole->containerID, wormhole->port, wormhole->proto, desired.key) == false || switchboardBuildWormholeEgressBinding(wormhole->portal->address,
                                                                                                                                                          wormhole->portal->port,
                                                                                                                                                          wormhole->proto,
                                                                                                                                                          wormhole->ownerGeneration,
                                                                                                                                                          wormhole->admissionProfile,
                                                                                                                                                          desired.binding) == false)
        {
          continue;
        }

        desiredBindings.push_back(desired);

        SwitchboardWormholeEgress4BindingEntry desired4 = {};
        if (buildWormholeEgress4Key(wormhole->portal->address,
                                    wormhole->port,
                                    wormhole->proto,
                                    desired4.key) &&
            switchboardBuildWormholeEgressBinding(wormhole->portal->address,
                                                  wormhole->portal->port,
                                                  wormhole->proto,
                                                  wormhole->ownerGeneration,
                                                  wormhole->admissionProfile,
                                                  desired4.binding))
        {
          desiredBindings4.push_back(desired4);
        }
      }
    }
  }

  bool validateWormholeTargetBinding(const SwitchboardPortal *portal,
                                      const switchboard_runtime::Wormhole *wormhole,
                                      const Wormhole& requestedWormhole,
                                      uint8_t admissionProfile) const
  {
    if (!bpf_router || !host_egress || !portal || !wormhole) return false;
    switchboard_wormhole_target_key targetKey = {};
    switchboard_wormhole_egress_key egressKey = {};
    switchboard_wormhole_egress_binding binding = {};
    return buildWormholeTargetKey(portal, wormhole->containerID, targetKey) &&
           buildWormholeEgressKey(wormhole->containerID, wormhole->port, requestedWormhole.layer4, egressKey) &&
           switchboardBuildWormholeEgressBinding(wormholeSwitchboardAddress(requestedWormhole),
                                                requestedWormhole.externalPort,
                                                requestedWormhole.layer4,
                                                wormhole->ownerGeneration, admissionProfile, binding);
  }

  void syncBoundaryMaps(void)
  {
    if (bpf_router == nullptr)
    {
      return;
    }

    appendAttachLogf("Switchboard syncBoundaryMaps ifidx=%u dpfx=%u mpfx=%u.%u.%u",
                     eth.ifidx,
                     unsigned(subnet.dpfx),
                     unsigned(subnet.mpfx[0]),
                     unsigned(subnet.mpfx[1]),
                     unsigned(subnet.mpfx[2]));

    uint32_t zeroidx = 0;

    bpf_router->openMap("lc_subnet"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing lc_subnet\n");
        appendAttachLogf("Switchboard missing lc_subnet ifidx=%u", eth.ifidx);
        return;
      }

      if (bpf_map_update_elem(map_fd, &zeroidx, &subnet, BPF_ANY) != 0)
      {
        basics_log("Switchboard lc_subnet update failed ifidx=%u errno=%d\n",
                   eth.ifidx,
                   errno);
        appendAttachLogf("Switchboard lc_subnet update failed ifidx=%u errno=%d",
                         eth.ifidx,
                         errno);
      }
      else
      {
        struct local_container_subnet6 observed = {};
        if (bpf_map_lookup_elem(map_fd, &zeroidx, &observed) != 0)
        {
          basics_log("Switchboard lc_subnet lookup failed ifidx=%u errno=%d\n", eth.ifidx, errno);
        }
        appendAttachLogf("Switchboard lc_subnet updated ifidx=%u map_id=%u wrote=%u.%u.%u.%u read=%u.%u.%u.%u",
                         eth.ifidx,
                         kernelMapIDForFD(map_fd),
                         unsigned(subnet.dpfx),
                         unsigned(subnet.mpfx[0]),
                         unsigned(subnet.mpfx[1]),
                         unsigned(subnet.mpfx[2]),
                         unsigned(observed.dpfx),
                         unsigned(observed.mpfx[0]),
                         unsigned(observed.mpfx[1]),
                         unsigned(observed.mpfx[2]));
      }
    });

    bpf_router->openMap("mac_map"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing mac_map\n");
        appendAttachLogf("Switchboard missing mac_map ifidx=%u", eth.ifidx);
        return;
      }

      if (bpf_map_update_elem(map_fd, &zeroidx, eth.mac, BPF_ANY) != 0)
      {
        basics_log("Switchboard mac_map update failed ifidx=%u errno=%d\n",
                   eth.ifidx,
                   errno);
        appendAttachLogf("Switchboard mac_map update failed ifidx=%u errno=%d",
                         eth.ifidx,
                         errno);
      }
      else
      {
        appendAttachLogf("Switchboard mac_map updated ifidx=%u map_id=%u",
                         eth.ifidx,
                         kernelMapIDForFD(map_fd));
      }
    });

    bpf_router->openMap("gw_mac_map"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing gw_mac_map\n");
        appendAttachLogf("Switchboard missing gw_mac_map ifidx=%u", eth.ifidx);
        return;
      }

      if (bpf_map_update_elem(map_fd, &zeroidx, eth.gateway_mac, BPF_ANY) != 0)
      {
        basics_log("Switchboard gw_mac_map update failed ifidx=%u errno=%d\n",
                   eth.ifidx,
                   errno);
        appendAttachLogf("Switchboard gw_mac_map update failed ifidx=%u errno=%d",
                         eth.ifidx,
                         errno);
      }
      else
      {
        appendAttachLogf("Switchboard gw_mac_map updated ifidx=%u map_id=%u",
                         eth.ifidx,
                         kernelMapIDForFD(map_fd));
      }
    });

    syncOwnedRoutablePrefixMaps();
    syncAllPortalQuicCidDecryptStates();
  }

  static void applyPortalQuicCidStateFromWormhole(SwitchboardPortal *portal, const Wormhole& wormhole)
  {
    if (portal == nullptr || wormholeUsesQuicCidEncryption(wormhole) == false || wormhole.hasQuicCidKeyState == false)
    {
      return;
    }

    portal->hasQuicCidKeyState = true;
    portal->quicCidKeyMaterialByIndex[0] = wormhole.quicCidKeyState.keyMaterialByIndex[0];
    portal->quicCidKeyMaterialByIndex[1] = wormhole.quicCidKeyState.keyMaterialByIndex[1];
  }

  static bool ownedRoutablePrefix4KeyLess(const switchboard_owned_routable_prefix4_key& lhs, const switchboard_owned_routable_prefix4_key& rhs)
  {
    if (lhs.prefixlen != rhs.prefixlen)
    {
      return lhs.prefixlen < rhs.prefixlen;
    }

    return lhs.addr < rhs.addr;
  }

  static bool ownedRoutablePrefix6KeyLess(const switchboard_owned_routable_prefix6_key& lhs, const switchboard_owned_routable_prefix6_key& rhs)
  {
    if (lhs.prefixlen != rhs.prefixlen)
    {
      return lhs.prefixlen < rhs.prefixlen;
    }

    return std::memcmp(lhs.addr, rhs.addr, sizeof(lhs.addr)) < 0;
  }

  template <typename Key, typename Less>
  void syncOwnedRoutablePrefixMap(StringType auto&& mapName, Vector<Key>& installedKeys, const Vector<Key>& desiredKeys, Less&& less)
  {
    if (bpf_router == nullptr)
    {
      return;
    }

    bool reconciled = false;
    bpf_router->openMap(mapName, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing map %s\n", mapName.c_str());
        appendAttachLogf("Switchboard missing map ifidx=%u map=%s",
                         eth.ifidx,
                         mapName.c_str());
        return;
      }

      appendAttachLogf("Switchboard syncOwnedRoutablePrefixMap ifidx=%u map=%s map_id=%u desired=%u installed=%u",
                       eth.ifidx,
                       mapName.c_str(),
                       kernelMapIDForFD(map_fd),
                       unsigned(desiredKeys.size()),
                       unsigned(installedKeys.size()));

      __u8 present = 1;
      reconciled = switchboardReconcileOwnedRoutablePrefixKeys(
          installedKeys,
          desiredKeys,
          less,
          [&](const Key& key) -> bool {
            if (bpf_map_update_elem(map_fd, &key, &present, BPF_ANY) == 0)
            {
              return true;
            }

            basics_log("Switchboard owned-routable update failed map=%s ifidx=%u errno=%d\n",
                       mapName.c_str(),
                       eth.ifidx,
                       errno);
            appendAttachLogf("Switchboard owned-routable update failed ifidx=%u map=%s errno=%d",
                             eth.ifidx,
                             mapName.c_str(),
                             errno);
            return false;
          },
          [&](const Key& key) -> bool {
            if (bpf_map_delete_elem(map_fd, &key) == 0 || errno == ENOENT)
            {
              return true;
            }

            basics_log("Switchboard owned-routable delete failed map=%s ifidx=%u errno=%d\n",
                       mapName.c_str(),
                       eth.ifidx,
                       errno);
            appendAttachLogf("Switchboard owned-routable delete failed ifidx=%u map=%s errno=%d",
                             eth.ifidx,
                             mapName.c_str(),
                             errno);
            return false;
          });
    });

    if (reconciled)
    {
      installedKeys = desiredKeys;
    }
  }

  void syncOwnedRoutablePrefixMaps(void)
  {
    Vector<IPPrefix> desiredPrefixes = {};
    desiredPrefixes.reserve(routableSubnets.size() + hostedIngressPrefixes.size());
    for (const DistributableExternalSubnet& subnet : routableSubnets)
    {
      desiredPrefixes.push_back(distributableExternalSubnetSwitchboardSubnet(subnet));
    }
    for (const IPPrefix& prefix : hostedIngressPrefixes)
    {
      desiredPrefixes.push_back(prefix);
    }

    Vector<switchboard_owned_routable_prefix4_key> desiredPrefixes4;
    Vector<switchboard_owned_routable_prefix6_key> desiredPrefixes6;
    switchboardBuildOwnedRoutablePrefixKeys(desiredPrefixes, desiredPrefixes4, desiredPrefixes6);

    syncOwnedRoutablePrefixMap("owned_pfx4"_ctv,
                               installedOwnedRoutablePrefixes4,
                               desiredPrefixes4,
                               ownedRoutablePrefix4KeyLess);

    syncOwnedRoutablePrefixMap("owned_pfx6"_ctv,
                               installedOwnedRoutablePrefixes6,
                               desiredPrefixes6,
                               ownedRoutablePrefix6KeyLess);
  }

  template <typename Equals>
  static bool whiteholeBindingKeyPresent(const Vector<portal_definition>& keys, const portal_definition& needle, Equals&& equals)
  {
    for (const portal_definition& candidate : keys)
    {
      if (equals(candidate, needle))
      {
        return true;
      }
    }

    return false;
  }

  void syncWhiteholeBindingsMap(void)
  {
    if (bpf_router == nullptr)
    {
      return;
    }

    Vector<std::pair<portal_definition, switchboard_whitehole_binding>> desiredEntries = {};
    Vector<portal_definition> desiredKeys = {};

    for (const auto& [containerID, bindings] : whiteholesByContainer)
    {
      (void)containerID;
      for (switchboard_runtime::Whitehole *binding : bindings)
      {
        if (binding == nullptr)
        {
          continue;
        }

        portal_definition key = {};
        switchboard_whitehole_binding value = {};
        Whitehole whitehole = {};
        whitehole.address = binding->address;
        whitehole.sourcePort = binding->port;
        whitehole.transport = (binding->proto == IPPROTO_UDP) ? ExternalAddressTransport::quic : ExternalAddressTransport::tcp;
        whitehole.bindingNonce = binding->nonce;
        if (switchboardBuildWhiteholeBinding(whitehole, binding->containerID, subnet, key, value) == false)
        {
          continue;
        }

        desiredEntries.emplace_back(key, value);
        desiredKeys.push_back(key);
      }
    }

    bpf_router->openMap("whiteholes"_ctv, [&](int map_fd) -> void {
      if (map_fd < 0)
      {
        basics_log("Switchboard missing whiteholes map\n");
        return;
      }

      for (const portal_definition& existing : installedWhiteholeBindingKeys)
      {
        if (whiteholeBindingKeyPresent(desiredKeys, existing, switchboardPortalDefinitionEquals) == false)
        {
          if (bpf_map_delete_elem(map_fd, &existing) != 0)
          {
            basics_log("Switchboard whiteholes delete failed ifidx=%u errno=%d\n", eth.ifidx, errno);
          }
        }
      }

      for (const auto& entry : desiredEntries)
      {
        if (bpf_map_update_elem(map_fd, &entry.first, &entry.second, BPF_ANY) != 0)
        {
          basics_log("Switchboard whiteholes update failed ifidx=%u errno=%d\n", eth.ifidx, errno);
        }
      }
    });

    installedWhiteholeBindingKeys = desiredKeys;
  }

  bool ensureBoundaryRouterConfigured(void)
  {
    if (subnet.dpfx == 0)
    {
      appendAttachLog("Switchboard missing local subnet");
      return false;
    }

    if (eth.ifidx == 0)
    {
      String boundaryDevice;
      if (resolveBoundaryDevice(boundaryDevice) == false)
      {
        basics_log("Switchboard unable to resolve boundary netdev\n");
        appendAttachLog("Switchboard resolveBoundaryDevice failed");
        return false;
      }

      eth.setDevice(boundaryDevice);
    }

    if (eth.ifidx == 0)
    {
      appendAttachLog("Switchboard eth.ifidx=0");
      return false;
    }

    if (bpf_router == nullptr)
    {
      String balancerObjectPath = resolveBalancerObjectPath();
      bool preattachedMode = usePreattachedXDPProgram();

      // Capture before attachBalancer replaces the primary XDP program. A
      // retained secondary ingress may still reference that exact program
      // after an ordinary exec; an older orphan must pass the strict family
      // proof in configureAdditionalIngress before the same CAS replacement.
      captureRetainedAdditionalIngressWitness();

      auto attachBalancer = [&](uint32_t flags) -> BPFProgram * {
        auto attachedProgramID = [&](void) -> __u32 {
          __u32 prog_id = 0;
          const uint32_t queryFlags = (flags & XDP_FLAGS_MODES);
          int queryResult = bpf_xdp_query_id(eth.ifidx, queryFlags, &prog_id);
          if (queryResult != 0)
          {
            basics_log("Switchboard bpf_xdp_query_id failed ifidx=%u flags=0x%x result=%d errno=%d\n",
                       eth.ifidx,
                       queryFlags,
                       queryResult,
                       errno);
            return 0;
          }
          if (prog_id == 0)
          {
            return 0;
          }

          return prog_id;
        };

        BPFProgram *program = eth.attachXDP(balancerObjectPath, "bal_ingress"_ctv, flags,
                                            [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
                                              switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
                                              int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(container_id), RING_SIZE, nullptr);
                                              if (inner_map_fd < 0)
                                              {
                                                basics_log("Switchboard cid_rings inner map create failed ifidx=%u errno=%d\n", eth.ifidx, errno);
                                                return;
                                              }

                                              struct bpf_map *ringsMap = bpf_object__find_map_by_name(obj, "cid_rings");
                                              if (ringsMap == nullptr)
                                              {
                                                basics_log("Switchboard missing cid_rings map while seeding balancer ifidx=%u\n", eth.ifidx);
                                                ::close(inner_map_fd);
                                                return;
                                              }
                                              if (bpf_map__set_inner_map_fd(ringsMap, inner_map_fd) != 0)
                                              {
                                                basics_log("Switchboard cid_rings inner fd setup failed ifidx=%u errno=%d\n", eth.ifidx, errno);
                                                ::close(inner_map_fd);
                                                return;
                                              }

                                              inner_map_fds.push_back(inner_map_fd);

                                              String pinPath = {};
                                              switchboardWhiteholeReplyFlowPinPath(pinPath, eth.ifidx);
                                              int pinnedWhiteholeReplyFD = bpf_obj_get(pinPath.c_str());
                                              if (pinnedWhiteholeReplyFD >= 0)
                                              {
                                                if (struct bpf_map *replyMap = bpf_object__find_map_by_name(obj, "white_replies"))
                                                {
                                                  if (bpf_map__reuse_fd(replyMap, pinnedWhiteholeReplyFD) != 0)
                                                  {
                                                    basics_log("Switchboard white_replies reuse fd failed ifidx=%u errno=%d\n", eth.ifidx, errno);
                                                    ::close(pinnedWhiteholeReplyFD);
                                                    return;
                                                  }
                                                }
                                                else
                                                {
                                                  basics_log("Switchboard missing white_replies map while seeding balancer ifidx=%u\n", eth.ifidx);
                                                  ::close(pinnedWhiteholeReplyFD);
                                                  return;
                                                }

                                                inner_map_fds.push_back(pinnedWhiteholeReplyFD);
                                              }
                                              else
                                              {
                                                basics_log("Switchboard white_replies pinned map unavailable ifidx=%u path=%s errno=%d\n",
                                                           eth.ifidx,
                                                           pinPath.c_str(),
                                                           errno);
                                              }
                                            });

        if (program == nullptr)
        {
          return attachedProgramID() ? eth.loadPreattachedProgram(BPF_XDP, balancerObjectPath) : nullptr;
        }

        // Some kernels report generic XDP only when queried with
        // XDP_FLAGS_SKB_MODE. Validate against the attach mode; otherwise a
        // successful generic attach can be mistaken for failure and leave
        // the live balancer without Switchboard-managed routing maps.
        if (attachedProgramID() == 0)
        {
          eth.detachXDP();
          return nullptr;
        }

        return program;
      };

      if (preattachedMode)
      {
        appendCurrentXDPState(eth, balancerObjectPath, "before-preattached-load");
        bpf_router = eth.loadPreattachedProgram(BPF_XDP, balancerObjectPath);
        if (bpf_router == nullptr)
        {
          basics_log("Switchboard failed to load preattached balancer XDP program ifidx=%u path=%s errno=%d\n",
                     eth.ifidx,
                     balancerObjectPath.c_str(),
                     errno);
          appendCurrentXDPState(eth, balancerObjectPath, "after-preattached-load-failure");
          appendAttachLog("Switchboard failed to load preattached balancer XDP program");
          return false;
        }
      }
      else if (bpf_router == nullptr)
      {
        ensureBPFMemlockLimit();

        appendCurrentXDPState(eth, balancerObjectPath, "before-managed-attach");
        bpf_router = attachBalancer(XDP_FLAGS_DRV_MODE);
        if (bpf_router == nullptr)
        {
          appendCurrentXDPState(eth, balancerObjectPath, "after-managed-attach-drv-failure");
          bpf_router = attachBalancer(XDP_FLAGS_SKB_MODE);
        }

        if (bpf_router == nullptr)
        {
          appendCurrentXDPState(eth, balancerObjectPath, "after-managed-attach-skb-failure");
          appendAttachLog("Switchboard failed to attach balancer XDP program");
          return false;
        }
      }

      installedOwnedRoutablePrefixes4.clear();
      installedOwnedRoutablePrefixes6.clear();
    }

    syncBoundaryMaps();
    return true;
  }

  void maybeDetachBoundaryRouter(void)
  {
    if (bpf_router == nullptr)
    {
      return;
    }

    // A configured secondary ingress is itself a boundary-router consumer.
    // Resetting portals must not leave it attached to an old program/map set
    // while a subsequent wormhole recreates only the primary router.
    if (privateBGPBoundaryConsumer || additionalIngressEth != nullptr || !portals.empty())
    {
      return;
    }

    if (whiteholesByContainer.isEmpty() == false)
    {
      return;
    }

    if (!announcingPrefixes.empty())
    {
      return;
    }

    eth.detachXDP();
    bpf_router = nullptr;
    installedOwnedRoutablePrefixes4.clear();
    installedOwnedRoutablePrefixes6.clear();
    installedWhiteholeBindingKeys.clear();
  }

  bool generateRingForPortalOnProgram(BPFProgram *program, SwitchboardPortal *portal)
  {
    if (portal == nullptr || program == nullptr || resettingRings || ringPreparationQuiescing) return false;
    std::vector<MaglevHashV2::Endpoint> endpoints;
    std::vector<uint64_t> stateFingerprints;
    endpoints.reserve(portal->wormholes.size());
    stateFingerprints.reserve(portal->wormholes.size());
    for (const auto *wormhole : portal->wormholes)
    {
      // hash() is the machine-independent Maglev identity. Owner and routing
      // changes that keep that identity are tracked by the fingerprint.
      endpoints.push_back({wormhole->containerID, wormhole->weight ? wormhole->weight : 1, wormhole->hash()});
      stateFingerprints.push_back(wormhole->ringStateFingerprint());
    }
    auto& state = portalRings[portal];
    if (state.generation == 0 || state.datacenterPrefix != subnet.dpfx ||
        !sameRingEndpoints(state.endpoints, endpoints) || state.stateFingerprints != stateFingerprints || state.failed)
    {
      state.generation = nextRingGeneration++;
      state.datacenterPrefix = subnet.dpfx;
      state.endpoints = std::move(endpoints);
      state.stateFingerprints = std::move(stateFingerprints);
      state.failed = false;
    }
    if (state.prepared && state.prepared->generation == state.generation)
    {
      requestRuntimeRoutingReconciliation();
      return true;
    }
    preparePendingRings();
    // This is admission only. Neuron waits for whenRingsReady before sending
    // an applied receipt; no incomplete inner map is ever published.
    return !state.failed;
  }

  bool generateRingForPortal(SwitchboardPortal *portal)
  {
    return generateRingForPortalOnProgram(bpf_router, portal);
  }

  void syncPeerProgramRuntimeRouting(BPFProgram *program)
  {
    if (program) requestRuntimeRoutingReconciliation();
  }

  // Every active entry point converges before whenRingsReady emits a receipt.
  void syncHostIngressPortalRouting(void)
  {
    if (host_ingress) requestRuntimeRoutingReconciliation();
  }

  void syncAllPeerProgramRuntimeRouting(void)
  { requestRuntimeRoutingReconciliation(); }

  void syncAllContainerProgramRuntimeState(void)
  { requestRuntimeRoutingReconciliation(); }

  void closeWormhole(switchboard_runtime::Wormhole *wormhole)
  {
    if (wormhole == nullptr)
    {
      return;
    }

    SwitchboardPortal *portal = wormhole->portal;
    wormholesByContainer.eraseEntry(wormhole->containerID, wormhole);
    portal->wormholes.erase(wormhole);

    if (portal->wormholes.empty())
    {
      portals.erase(portal);
      portalRings.erase(portal);
      delete portal;
      requestQuicCidReconciliation();
      if (assignDeterministicPortalSlots())
      {
        syncPeerProgramRuntimeRouting(bpf_router);
        syncAllPeerProgramRuntimeRouting();
      }
    }
    else
    {
      generateRingForPortal(portal);
    }

    syncAllContainerProgramRuntimeState();
    syncHostIngressPortalRouting();
    delete wormhole;
  }

  void replaceTrackedRoutableSubnets(const Vector<DistributableExternalSubnet>& desiredSubnets)
  {
    routableSubnets.clear();

    for (const DistributableExternalSubnet& subnet : desiredSubnets)
    {
      routableSubnets.push_back(subnet);
    }

    rebuildAnnouncingPrefixes();
  }

  void rebuildAnnouncingPrefixes(void)
  {
    announcingPrefixes.clear();

    for (const DistributableExternalSubnet& subnet : routableSubnets)
    {
      announcingPrefixes.push_back(distributableExternalSubnetSwitchboardSubnet(subnet));
    }

    for (const IPPrefix& prefix : hostedIngressPrefixes)
    {
      announcingPrefixes.push_back(prefix);
    }
  }

public:

  void whenRingsReady(uint32_t containerID, std::function<void(bool)> completion,
                      RingConsumer consumer = RingConsumer::brainReceipt)
  {
    const uint64_t key = uint64_t(containerID) | (uint64_t(consumer) << 32);
    if (ringPreparationQuiescing || resettingRings ||
        (ringWaiters.size() >= 2 * MAX_CONTAINERS_PER_PORTAL && !ringWaiters.contains(key)))
    { completion(false); return; }
    // Each consumer retains only its latest request. Application refreshes
    // must not replace the Brain's independent routing acknowledgment.
    ringWaiters.insert_or_assign(key, std::move(completion));
    requestRuntimeRoutingReconciliation();
    settleRingWaiters();
  }

  bool quiesceRingPreparationForExec()
  {
    ringPreparationQuiescing = true;
    ringWaiters.clear();
    if (QuicCidReconcileWake *wake = std::exchange(quicCidReconcileWake, nullptr)) wake->cancel();
    const bool preparationQuiesced = !ringPreparation || ringPreparation->quiesceForExec();
    return preparationQuiesced && quicCidReconcileWakeLifetime->pending == 0;
  }

  explicit Switchboard(EthDevice& thisEth)
      : eth(thisEth)
  {
    portalSlots.reserve(MAX_PORTALS);
    for (uint32_t i = 0; i < MAX_PORTALS; i++)
    {
      portalSlots.push_back(i);
    }
  }

  ~Switchboard()
  {
    detachAdditionalIngress();
    closePrivateOverlayHostRouting();
    ringPreparationLifetime.reset();
    ringPreparationQuiescing = true;
    ringWaiters.clear();
    if (QuicCidReconcileWake *wake = std::exchange(quicCidReconcileWake, nullptr)) wake->cancel();
    ringPreparation.reset();
    privateBGPBoundaryConsumer = false;
    resetState();
  }

  void setHostEgressRouter(BPFProgram *program)
  {
    host_egress = program;
    requestRuntimeRoutingReconciliation();
  }

  void setHostIngressRouter(BPFProgram *program)
  {
    host_ingress = program;
    requestRuntimeRoutingReconciliation();
  }

  void detachAdditionalIngress(void)
  {
    if (additionalIngressTCXLink >= 0)
    {
      (void)bpf_link_detach(additionalIngressTCXLink);
      ::close(additionalIngressTCXLink);
      additionalIngressTCXLink = -1;
    }
    if (additionalIngressXDPAttached && additionalIngressIfidx != 0)
    {
      __u32 currentID = 0;
      if (bpf_xdp_query_id(additionalIngressIfidx, XDP_FLAGS_SKB_MODE, &currentID) == 0 &&
          currentID == additionalIngressXDPProgramID)
      {
        const int oldProgramFD = bpf_prog_get_fd_by_id(additionalIngressXDPProgramID);
        if (oldProgramFD >= 0)
        {
          struct bpf_xdp_attach_opts options = {};
          options.sz = sizeof(options);
          options.old_prog_fd = oldProgramFD;
          (void)bpf_xdp_attach(additionalIngressIfidx, -1, XDP_FLAGS_SKB_MODE, &options);
          ::close(oldProgramFD);
        }
      }
    }
    additionalIngressXDPAttached = false;
    additionalIngressIfidx = 0;
    additionalIngressXDPProgramID = 0;
    additionalIngressTCXProgramID = 0;
    additionalIngressEth = nullptr;
  }

  // Both newly created links and exact pre-existing links are owned by this
  // Switchboard after configuration. A different pre-existing program is
  // rejected before its link FD can become part of this runtime state.
  void closePrivateOverlayHostRouting(void)
  {
    if (privateOverlayIngressTCXLink >= 0) ::close(privateOverlayIngressTCXLink);
    if (privateOverlayEgressTCXLink >= 0) ::close(privateOverlayEgressTCXLink);
    privateOverlayIngressTCXLink = -1; privateOverlayEgressTCXLink = -1;
    privateOverlayIfidx = 0; privateOverlayIngressProgramID = 0; privateOverlayEgressProgramID = 0; privateOverlayEth = nullptr;
  }

  bool configurePrivateOverlayHostRouting(EthDevice& overlay, BPFProgram *ingressProgram, BPFProgram *egressProgram, String *failureReport = nullptr)
  {
    if (overlay.ifidx == 0 || ingressProgram == nullptr || egressProgram == nullptr) { if (failureReport) failureReport->assign("private overlay host routing programs unavailable"_ctv); return false; }
    const uint32_t ingressID = kernelProgramID(ingressProgram), egressID = kernelProgramID(egressProgram);
    if (ingressID == 0 || egressID == 0) { if (failureReport) failureReport->assign("private overlay host routing program identity unavailable"_ctv); return false; }
    if (privateOverlayEth && (privateOverlayEth != &overlay || privateOverlayIfidx != overlay.ifidx)) { if (failureReport) failureReport->assign("private overlay host routing interface changed during runtime"_ctv); return false; }
    privateOverlayEth = &overlay; privateOverlayIfidx = overlay.ifidx;
    auto ensure = [&](BPFProgram *program, uint32_t programID, enum bpf_attach_type type,
                      int& owned, uint32_t& attached, bool *created) -> bool {
      if (owned >= 0) return attached == programID;
      if (created) *created = false;
      BPFProgram::TCXIdentity existing = {};
      if (BPFProgram::openTCXIdentity(overlay.ifidx, type, 0, existing)) {
        if (existing.programID != programID) { BPFProgram::closeTCXIdentity(existing); return false; }
        owned = existing.linkFD;
        existing.linkFD = -1;
        BPFProgram::closeTCXIdentity(existing);
        attached = programID;
        return true;
      }
      __u32 queriedProgramID = 0;
      struct bpf_prog_query_opts query = {};
      query.sz = sizeof(query);
      query.prog_ids = &queriedProgramID;
      query.prog_cnt = 1;
      if (bpf_prog_query_opts(overlay.ifidx, type, &query) != 0 || query.prog_cnt != 0) return false;
      owned = bpf_link_create(program->prog_fd, overlay.ifidx, type, nullptr);
      if (owned < 0) return false;
      attached = programID;
      if (created) *created = true;
      return true;
    };
    bool ingressCreated = false;
    if (!ensure(ingressProgram, ingressID, BPF_TCX_INGRESS, privateOverlayIngressTCXLink, privateOverlayIngressProgramID, &ingressCreated)) { if (failureReport) failureReport->snprintf<"private overlay ingress TCX attach failed ifidx={itoa} errno={itoa}"_ctv>(overlay.ifidx, uint32_t(errno)); return false; }
    if (!ensure(egressProgram, egressID, BPF_TCX_EGRESS, privateOverlayEgressTCXLink, privateOverlayEgressProgramID, nullptr)) {
      if (privateOverlayIngressTCXLink >= 0) {
        if (ingressCreated) (void)bpf_link_detach(privateOverlayIngressTCXLink);
        ::close(privateOverlayIngressTCXLink);
        privateOverlayIngressTCXLink = -1;
        privateOverlayIngressProgramID = 0;
      }
      if (failureReport) failureReport->snprintf<"private overlay egress TCX attach failed ifidx={itoa} errno={itoa}"_ctv>(overlay.ifidx, uint32_t(errno)); return false;
    }
    return true;
  }

  static uint32_t kernelProgramID(BPFProgram *program)
  {
    if (program == nullptr || program->prog_fd < 0) return 0;
    struct bpf_prog_info info = {};
    __u32 length = sizeof(info);
    return bpf_prog_get_info_by_fd(program->prog_fd, &info, &length) == 0 ? info.id : 0;
  }

  static bool retainedAdditionalIngressProgramInfoMatches(const RetainedAdditionalIngressXDPWitness& witness,
                                                          uint32_t programID,
                                                          const struct bpf_prog_info& info)
  {
    return witness.valid && programID != 0 && programID == witness.programID &&
           info.id == programID && info.type == BPF_PROG_TYPE_XDP &&
           info.nr_map_ids == witness.mapCount && info.nr_map_ids != 0 &&
           strncmp(reinterpret_cast<const char *>(info.name), "bal_ingress", BPF_OBJ_NAME_LEN) == 0 &&
           memcmp(info.tag, witness.tag, sizeof(witness.tag)) == 0;
  }

  static bool retainedAdditionalIngressProgramMatchesCurrentFamily(uint32_t programID,
                                                                    const struct bpf_prog_info& candidate,
                                                                    const struct bpf_prog_info& current)
  {
    return candidate.id == programID && candidate.type == BPF_PROG_TYPE_XDP &&
           current.type == BPF_PROG_TYPE_XDP && candidate.nr_map_ids != 0 &&
           candidate.nr_map_ids == current.nr_map_ids &&
           strncmp(reinterpret_cast<const char *>(candidate.name), "bal_ingress", BPF_OBJ_NAME_LEN) == 0 &&
           strncmp(reinterpret_cast<const char *>(current.name), "bal_ingress", BPF_OBJ_NAME_LEN) == 0 &&
           memcmp(candidate.tag, current.tag, sizeof(candidate.tag)) == 0;
  }

  struct RetainedAdditionalIngressMapShape {
    char name[BPF_OBJ_NAME_LEN] = {};
    __u32 type = 0;
    __u32 keySize = 0;
    __u32 valueSize = 0;
    __u32 maxEntries = 0;
    __u32 mapFlags = 0;
  };

  static bool readRetainedAdditionalIngressMapShapes(uint32_t programID,
                                                      Vector<RetainedAdditionalIngressMapShape>& shapes,
                                                      int *localSubnetFD = nullptr)
  {
    int programFD = bpf_prog_get_fd_by_id(programID);
    if (programFD < 0) return false;
    struct bpf_prog_info info = {};
    __u32 infoLength = sizeof(info);
    if (bpf_prog_get_info_by_fd(programFD, &info, &infoLength) != 0 || info.nr_map_ids == 0)
    {
      ::close(programFD);
      return false;
    }
    Vector<__u32> mapIDs = {};
    mapIDs.resize(info.nr_map_ids);
    const __u32 expectedMapCount = info.nr_map_ids;
    // bpf_prog_get_info_by_fd treats every nonzero length in the supplied
    // info struct as a request to copy through its paired pointer. The first
    // response has program instruction lengths but no instruction buffers;
    // never reuse it for the map-ID request or the kernel can reject its null
    // instruction pointers before returning map IDs.
    struct bpf_prog_info mapIDsInfo = {};
    mapIDsInfo.nr_map_ids = expectedMapCount;
    mapIDsInfo.map_ids = reinterpret_cast<__u64>(mapIDs.data());
    __u32 mapIDsInfoLength = sizeof(mapIDsInfo);
    const bool readIDs = bpf_prog_get_info_by_fd(programFD, &mapIDsInfo, &mapIDsInfoLength) == 0 &&
                         mapIDsInfo.nr_map_ids == expectedMapCount;
    ::close(programFD);
    if (readIDs == false) return false;

    int retainedLocalSubnetFD = -1;
    for (__u32 mapID : mapIDs)
    {
      int mapFD = bpf_map_get_fd_by_id(mapID);
      if (mapFD < 0)
      {
        if (retainedLocalSubnetFD >= 0) ::close(retainedLocalSubnetFD);
        return false;
      }
      struct bpf_map_info mapInfo = {};
      __u32 mapInfoLength = sizeof(mapInfo);
      if (bpf_obj_get_info_by_fd(mapFD, &mapInfo, &mapInfoLength) != 0)
      {
        ::close(mapFD);
        if (retainedLocalSubnetFD >= 0) ::close(retainedLocalSubnetFD);
        return false;
      }
      RetainedAdditionalIngressMapShape shape = {};
      memcpy(shape.name, mapInfo.name, sizeof(shape.name));
      shape.type = mapInfo.type;
      shape.keySize = mapInfo.key_size;
      shape.valueSize = mapInfo.value_size;
      shape.maxEntries = mapInfo.max_entries;
      shape.mapFlags = mapInfo.map_flags;
      shapes.push_back(shape);
      if (strncmp(reinterpret_cast<const char *>(mapInfo.name), "lc_subnet", BPF_OBJ_NAME_LEN) == 0)
      {
        if (retainedLocalSubnetFD >= 0)
        {
          ::close(mapFD);
          ::close(retainedLocalSubnetFD);
          return false;
        }
        retainedLocalSubnetFD = mapFD;
      }
      else
      {
        ::close(mapFD);
      }
    }
    std::sort(shapes.begin(), shapes.end(), [](const auto& lhs, const auto& rhs) {
      return memcmp(&lhs, &rhs, sizeof(lhs)) < 0;
    });
    if (localSubnetFD)
    {
      *localSubnetFD = retainedLocalSubnetFD;
    }
    else if (retainedLocalSubnetFD >= 0)
    {
      ::close(retainedLocalSubnetFD);
    }
    return retainedLocalSubnetFD >= 0;
  }

  bool validateRetainedAdditionalIngressProgram(uint32_t programID)
  {
    if (bpf_router == nullptr) return false;
    int candidateFD = bpf_prog_get_fd_by_id(programID);
    if (candidateFD < 0) return false;
    struct bpf_prog_info candidate = {};
    __u32 candidateLength = sizeof(candidate);
    const bool readCandidate = bpf_prog_get_info_by_fd(candidateFD, &candidate, &candidateLength) == 0;
    ::close(candidateFD);
    const uint32_t currentProgramID = kernelProgramID(bpf_router);
    int currentFD = currentProgramID ? bpf_prog_get_fd_by_id(currentProgramID) : -1;
    struct bpf_prog_info current = {};
    __u32 currentLength = sizeof(current);
    const bool readCurrent = currentFD >= 0 && bpf_prog_get_info_by_fd(currentFD, &current, &currentLength) == 0;
    if (currentFD >= 0) ::close(currentFD);
    const bool witnessedPrimary = readCandidate &&
                                  retainedAdditionalIngressProgramInfoMatches(retainedAdditionalIngressXDPWitness,
                                                                              programID, candidate);
    const bool compiledFamily = readCandidate && readCurrent &&
                                retainedAdditionalIngressProgramMatchesCurrentFamily(programID, candidate, current);
    if (witnessedPrimary == false && compiledFamily == false)
    {
      return false;
    }

    Vector<RetainedAdditionalIngressMapShape> candidateShapes = {};
    Vector<RetainedAdditionalIngressMapShape> currentShapes = {};
    int localSubnetFD = -1;
    const bool readCandidateMaps = readRetainedAdditionalIngressMapShapes(programID, candidateShapes, &localSubnetFD);
    const bool readCurrentMaps = compiledFamily && readRetainedAdditionalIngressMapShapes(currentProgramID, currentShapes);
    if (readCandidateMaps == false ||
        (compiledFamily && (readCurrentMaps == false || candidateShapes.size() != currentShapes.size() ||
                            memcmp(candidateShapes.data(), currentShapes.data(), candidateShapes.size() * sizeof(RetainedAdditionalIngressMapShape)) != 0)))
    {
      if (localSubnetFD >= 0) ::close(localSubnetFD);
      return false;
    }
    const auto localSubnetShape = std::find_if(candidateShapes.begin(), candidateShapes.end(), [](const auto& shape) {
      return strncmp(shape.name, "lc_subnet", BPF_OBJ_NAME_LEN) == 0;
    });
    if (localSubnetShape == candidateShapes.end() || localSubnetShape->type != BPF_MAP_TYPE_ARRAY ||
        localSubnetShape->keySize != sizeof(uint32_t) ||
        localSubnetShape->valueSize != sizeof(local_container_subnet6) || localSubnetShape->maxEntries < 1)
    {
      ::close(localSubnetFD);
      return false;
    }
    uint32_t zero = 0;
    struct local_container_subnet6 observed = {};
    const bool matchingSubnet = bpf_map_lookup_elem(localSubnetFD, &zero, &observed) == 0 &&
                                memcmp(&observed, &subnet, sizeof(subnet)) == 0;
    ::close(localSubnetFD);
    // The compiled-family comparison repairs a pre-existing orphan such as an
    // older exec's additional attachment.  An exact primary witness permits a
    // normal immediate-predecessor migration across a balancer code change;
    // it still proves the candidate map inventory and local subnet above.
    return matchingSubnet && (witnessedPrimary || compiledFamily);
  }

  void captureRetainedAdditionalIngressWitness(void)
  {
    retainedAdditionalIngressXDPWitness = {};
    __u32 programID = 0;
    static constexpr uint32_t xdpQueryModes[] = {
        XDP_FLAGS_DRV_MODE,
        XDP_FLAGS_SKB_MODE,
        0};
    for (uint32_t flags : xdpQueryModes)
    {
      programID = 0;
      if (bpf_xdp_query_id(eth.ifidx, flags, &programID) == 0 && programID != 0)
      {
        break;
      }
    }
    if (programID == 0)
    {
      return;
    }

    int programFD = bpf_prog_get_fd_by_id(programID);
    if (programFD < 0)
    {
      return;
    }
    struct bpf_prog_info info = {};
    __u32 infoLength = sizeof(info);
    const bool readableInfo = bpf_prog_get_info_by_fd(programFD, &info, &infoLength) == 0;
    ::close(programFD);
    if (readableInfo == false || info.type != BPF_PROG_TYPE_XDP || info.nr_map_ids == 0 ||
        strncmp(reinterpret_cast<const char *>(info.name), "bal_ingress", BPF_OBJ_NAME_LEN) != 0)
    {
      return;
    }

    retainedAdditionalIngressXDPWitness.programID = programID;
    retainedAdditionalIngressXDPWitness.mapCount = info.nr_map_ids;
    memcpy(retainedAdditionalIngressXDPWitness.tag, info.tag, sizeof(info.tag));
    retainedAdditionalIngressXDPWitness.valid = true;
  }

  bool replaceValidatedRetainedAdditionalIngressXDP(EthDevice& ingress, uint32_t retainedProgramID)
  {
    if (validateRetainedAdditionalIngressProgram(retainedProgramID) == false)
    {
      return false;
    }

    int oldProgramFD = bpf_prog_get_fd_by_id(retainedProgramID);
    if (oldProgramFD < 0)
    {
      return false;
    }
    struct bpf_xdp_attach_opts options = {};
    options.sz = sizeof(options);
    options.old_prog_fd = oldProgramFD;
    const int result = bpf_xdp_attach(ingress.ifidx, bpf_router->prog_fd, XDP_FLAGS_SKB_MODE, &options);
    ::close(oldProgramFD);
    return result == 0;
  }

  // The tunnel endpoint is an Ethernet veth peer, so the existing XDP and TCX
  // programs can process it unchanged.  Attaching the same program FDs means
  // the authoritative maps and their reconciliation stay singular.
  bool configureAdditionalIngress(EthDevice& ingress, BPFProgram *ingressProgram, String *failureReport = nullptr)
  {
    if (ingress.ifidx == 0 || ingressProgram == nullptr || ensureBoundaryRouterConfigured() == false || bpf_router == nullptr)
    {
      if (failureReport) failureReport->assign("additional ingress routing programs unavailable"_ctv);
      return false;
    }
    const uint32_t desiredXDPProgramID = kernelProgramID(bpf_router);
    const uint32_t desiredTCXProgramID = kernelProgramID(ingressProgram);
    if (desiredXDPProgramID == 0 || desiredTCXProgramID == 0)
    {
      if (failureReport) failureReport->assign("additional ingress program identity unavailable"_ctv);
      return false;
    }
    if (additionalIngressEth && (additionalIngressEth != &ingress || additionalIngressIfidx != ingress.ifidx))
    {
      detachAdditionalIngress();
    }
    additionalIngressEth = &ingress;

    if (additionalIngressXDPAttached)
    {
      __u32 currentID = 0;
      if (bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &currentID) != 0)
      {
        if (failureReport) failureReport->assign("additional ingress XDP identity query failed"_ctv);
        return false;
      }
      if (currentID != additionalIngressXDPProgramID)
      {
        if (currentID != 0)
        {
          if (failureReport) failureReport->assign("additional ingress XDP is not Switchboard-owned"_ctv);
          return false;
        }
        additionalIngressXDPAttached = false;
        additionalIngressXDPProgramID = 0;
      }
      else if (currentID != desiredXDPProgramID)
      {
        detachAdditionalIngress();
        additionalIngressEth = &ingress;
      }
    }

    if (additionalIngressXDPAttached == false)
    {
      __u32 existingID = 0;
      if (bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &existingID) != 0)
      {
        if (failureReport) failureReport->assign("additional ingress XDP identity query failed"_ctv);
        additionalIngressEth = nullptr;
        return false;
      }
      if (existingID == desiredXDPProgramID)
      {
        additionalIngressXDPAttached = true;
        additionalIngressIfidx = ingress.ifidx;
        additionalIngressXDPProgramID = desiredXDPProgramID;
      }
      else if (existingID != 0)
      {
        // Do not detach an unknown XDP program.  The sole retained-process
        // bridge is the exact primary program witnessed before this runtime
        // replaced it, and bpf_xdp_attach performs the final kernel CAS.
        if (replaceValidatedRetainedAdditionalIngressXDP(ingress, existingID) == false)
        {
          if (failureReport) failureReport->assign("additional ingress XDP is not Switchboard-owned"_ctv);
          additionalIngressEth = nullptr;
          return false;
        }
        __u32 replacedID = 0;
        if (bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &replacedID) != 0 ||
            replacedID != desiredXDPProgramID)
        {
          if (failureReport) failureReport->assign("additional ingress retained XDP replacement verification failed"_ctv);
          additionalIngressEth = nullptr;
          return false;
        }
        additionalIngressXDPAttached = true;
        additionalIngressIfidx = ingress.ifidx;
        additionalIngressXDPProgramID = desiredXDPProgramID;
      }
    }

    if (additionalIngressXDPAttached == false)
    {
      const int attachResult = bpf_xdp_attach(ingress.ifidx, bpf_router->prog_fd, XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST, nullptr);
      if (attachResult != 0 && attachResult != -EEXIST && errno != EEXIST)
      {
        if (failureReport) failureReport->snprintf<"additional ingress XDP attach failed ifidx={itoa} errno={itoa}"_ctv>(ingress.ifidx, uint32_t(errno));
        additionalIngressEth = nullptr;
        return false;
      }
      __u32 attachedID = 0;
      if (bpf_xdp_query_id(ingress.ifidx, XDP_FLAGS_SKB_MODE, &attachedID) != 0 || attachedID != desiredXDPProgramID)
      {
        if (failureReport) failureReport->assign("additional ingress XDP identity verification failed"_ctv);
        additionalIngressEth = nullptr;
        return false;
      }
      additionalIngressXDPAttached = true;
      additionalIngressIfidx = ingress.ifidx;
      additionalIngressXDPProgramID = desiredXDPProgramID;
    }

    if (additionalIngressTCXLink >= 0 && additionalIngressTCXProgramID != desiredTCXProgramID)
    {
      (void)bpf_link_detach(additionalIngressTCXLink);
      ::close(additionalIngressTCXLink);
      additionalIngressTCXLink = -1;
    }
    if (additionalIngressTCXLink < 0)
    {
      additionalIngressTCXLink = bpf_link_create(ingressProgram->prog_fd, ingress.ifidx, BPF_TCX_INGRESS, nullptr);
      if (additionalIngressTCXLink < 0)
      {
        if (failureReport) failureReport->snprintf<"additional ingress TCX attach failed ifidx={itoa} errno={itoa}"_ctv>(ingress.ifidx, uint32_t(errno));
        detachAdditionalIngress();
        return false;
      }
      additionalIngressTCXProgramID = desiredTCXProgramID;
    }
    requestRuntimeRoutingReconciliation();
    return true;
  }

  void syncContainerProgramRuntimeState(BPFProgram *peerProgram, BPFProgram *primaryProgram)
  {
    if (peerProgram || primaryProgram) requestRuntimeRoutingReconciliation();
  }

  BPFProgram *boundaryRouterProgram(void)
  {
    return bpf_router;
  }

  bool primaryBoundaryRouterAttached(void) const
  {
    const uint32_t expected = kernelProgramID(bpf_router);
    if (expected == 0 || eth.ifidx == 0) return false;
    uint32_t programID = 0;
    return (bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_DRV_MODE, &programID) == 0 && programID == expected) ||
           (bpf_xdp_query_id(eth.ifidx, XDP_FLAGS_SKB_MODE, &programID) == 0 && programID == expected);
  }

  bool setPrivateBGPBoundaryConsumer(bool required)
  {
    privateBGPBoundaryConsumer = required;
    if (required) return ensureBoundaryRouterConfigured();
    maybeDetachBoundaryRouter();
    return true;
  }

  void setLocalContainerSubnet(const struct local_container_subnet6& newSubnet)
  {
    if (std::memcmp(&subnet, &newSubnet, sizeof(subnet)) == 0) return;
    subnet = newSubnet;
    appendAttachLogf("Switchboard setLocalContainerSubnet ifidx=%u dpfx=%u mpfx=%u.%u.%u",
                     eth.ifidx,
                     unsigned(subnet.dpfx),
                     unsigned(subnet.mpfx[0]),
                     unsigned(subnet.mpfx[1]),
                     unsigned(subnet.mpfx[2]));
    syncBoundaryMaps();

    for (SwitchboardPortal *portal : portals)
    {
      if (generateRingForPortal(portal) == false)
      {
        basics_log("Switchboard setLocalContainerSubnet cid_rings refresh failed ifidx=%u slot=%u\n",
                   eth.ifidx,
                   portal ? unsigned(portal->slot) : 0);
      }
    }

    syncHostIngressPortalRouting();
    syncAllPeerProgramRuntimeRouting();
  }

  void resetState(void)
  {
    resettingRings = true;
    if (QuicCidReconcileWake *wake = std::exchange(quicCidReconcileWake, nullptr)) wake->cancel();
    runtimeMaps.clear();
    for (auto& desired : runtimeDesired) desired.clear();
    runtimeProgramIdentities.clear();
    runtimeActiveMapIDs.clear();
    runtimeProgramCursor = runtimeMapCursor = 0;
    runtimeRoutingDirty = runtimeDesiredPending = runtimeRoutingFailed = false;
    quicCidPrograms.clear();
    quicCidDiscoveryFailed = false;
    quicCidReconciliationDirty = false;
    quicCidDesired.clear();
    quicCidDesiredRefreshPending = false;
    quicCidProgramSweepCursor = 0;
    quicCidProgramSweepCount = 0;
    quicCidProgramSweepComplete = false;
    quicCidSweepActiveMapIDs.clear();
    portalRings.clear();
    auto canceled = std::move(ringWaiters);
    ringWaiters.clear();
    for (auto& [id, completion] : canceled) { (void)id; completion(false); }
    while (wormholesByContainer.size() > 0)
    {
      auto it = wormholesByContainer.begin();
      closeWormholesToContainer(it->first);
    }

    while (whiteholesByContainer.size() > 0)
    {
      auto it = whiteholesByContainer.begin();
      closeWhiteholesToContainer(it->first);
    }

    Vector<DistributableExternalSubnet> noSubnets;
    hostedIngressPrefixes.clear();
    replaceTrackedRoutableSubnets(noSubnets);
    maybeDetachBoundaryRouter();
    resettingRings = false;
  }

  void setRoutableSubnets(const Vector<DistributableExternalSubnet>& desiredSubnets)
  {
    replaceTrackedRoutableSubnets(desiredSubnets);
    appendAttachLogf("Switchboard setRoutableSubnets ifidx=%u count=%u announcing=%u",
                     eth.ifidx,
                     unsigned(routableSubnets.size()),
                     unsigned(announcingPrefixes.size()));
    syncOwnedRoutablePrefixMaps();

    maybeDetachBoundaryRouter();
  }

  void confirmedOrdinaryRoutableSubnets(Vector<IPPrefix>& confirmed) const
  {
    confirmed.clear();
    if (!primaryBoundaryRouterAttached()) return;
    for (const DistributableExternalSubnet& subnet : routableSubnets)
    {
      if (subnet.usage == ExternalSubnetUsage::interCluster || subnet.kind != RoutablePrefixKind::BGP ||
          subnet.routing != ExternalSubnetRouting::switchboardBGP || subnet.ingressScope != RoutableIngressScope::switchboardFleet ||
          subnet.machineUUID) continue;
      const auto& delivery = distributableExternalSubnetSwitchboardSubnet(subnet);
      bool installed;
      if (delivery.network.is6)
      {
        const auto key = switchboardMakeOwnedRoutablePrefix6Key(delivery);
        installed = std::any_of(installedOwnedRoutablePrefixes6.begin(), installedOwnedRoutablePrefixes6.end(),
            [&](const auto& candidate) { return switchboardOwnedRoutablePrefix6Equals(candidate, key); });
      }
      else
      {
        const auto key = switchboardMakeOwnedRoutablePrefix4Key(delivery);
        installed = std::any_of(installedOwnedRoutablePrefixes4.begin(), installedOwnedRoutablePrefixes4.end(),
            [&](const auto& candidate) { return switchboardOwnedRoutablePrefix4Equals(candidate, key); });
      }
      if (installed) confirmed.push_back(subnet.subnet);
    }
  }

  void setHostedIngressPrefixes(const Vector<IPPrefix>& desiredPrefixes)
  {
    hostedIngressPrefixes = desiredPrefixes;
    appendAttachLogf("Switchboard setHostedIngressPrefixes ifidx=%u count=%u",
                     eth.ifidx,
                     unsigned(hostedIngressPrefixes.size()));
    rebuildAnnouncingPrefixes();
    syncOwnedRoutablePrefixMaps();
    maybeDetachBoundaryRouter();
  }

  void closeWormholesToContainer(uint32_t containerID)
  {
    for (RingConsumer consumer : {RingConsumer::brainReceipt, RingConsumer::containerRefresh})
    {
      const uint64_t key = uint64_t(containerID) | (uint64_t(consumer) << 32);
      if (auto waiting = ringWaiters.find(key); waiting != ringWaiters.end())
      {
        auto completion = std::move(waiting->second);
        ringWaiters.erase(waiting);
        completion(false);
      }
    }
    wormholeRevisionByContainer.erase(containerID);
    if (auto it = wormholesByContainer.find(containerID); it != wormholesByContainer.end())
    {
      Vector<switchboard_runtime::Wormhole *> closingWormholes;
      for (switchboard_runtime::Wormhole *wormhole : it->second)
      {
        closingWormholes.push_back(wormhole);
      }

      wormholesByContainer.erase(it);

      for (switchboard_runtime::Wormhole *wormhole : closingWormholes)
      {
        closeWormhole(wormhole);
      }
    }

    maybeDetachBoundaryRouter();
  }

  void closeWhiteholesToContainer(uint32_t containerID)
  {
    if (auto it = whiteholesByContainer.find(containerID); it != whiteholesByContainer.end())
    {
      for (switchboard_runtime::Whitehole *whitehole : it->second)
      {
        delete whitehole;
      }

      whiteholesByContainer.erase(it);
      syncWhiteholeBindingsMap();
    }

    maybeDetachBoundaryRouter();
  }

  bool openWormhole(uint32_t containerID, const Wormhole& requestedWormhole, uint8_t admissionProfile,
                    bool gatewayListener = false)
  {
    if (!switchboardWormholeAdmissionProfileValid(admissionProfile) ||
        (admissionProfile == SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT &&
         (requestedWormhole.layer4 != IPPROTO_TCP || requestedWormhole.isQuic ||
          !requestedWormhole.externalAddress.is6 || requestedWormhole.externalAddress.isNull() ||
          (!requestedWormhole.deliveryAddress.isNull() &&
           !requestedWormhole.deliveryAddress.equals(requestedWormhole.externalAddress))))) return false;
    if (switchboardPacketBudgetExternalIngressUnderlayMTUValid(eth.mtu) == false)
    {
      basics_log("Switchboard openWormhole underlay mtu too small ifidx=%u mtu=%u required=%u containerID=%u\n",
                 eth.ifidx,
                 unsigned(eth.mtu),
                 unsigned(switchboardPacketBudgetExternalIngressRequiredUnderlayMTU()),
                 containerID);
      return false;
    }

    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
    {
      for (const switchboard_runtime::Wormhole *wormhole : existing->second)
      {
        if (wormhole != nullptr && wormhole->port == requestedWormhole.containerPort &&
            wormhole->proto == requestedWormhole.layer4)
        {
          return false;
        }
      }
    }

    uint64_t ownerGeneration = 0;
    if (switchboardGenerateWormholeOwnerGeneration(ownerGeneration) == false)
    {
      basics_log("Switchboard openWormhole owner generation failed containerID=%u errno=%d\n", containerID, errno);
      return false;
    }

    if (ensureBoundaryRouterConfigured() == false)
    {
      basics_log("Switchboard openWormhole boundary-router-unavailable containerID=%u port=%u proto=%u\n",
                 containerID,
                 unsigned(requestedWormhole.externalPort),
                 unsigned(requestedWormhole.layer4));
      return false;
    }

    SwitchboardPortal *portal = nullptr;
    const IPAddress& switchboardAddress = wormholeSwitchboardAddress(requestedWormhole);
    bool createdPortal = false;

    SwitchboardPortal query;
    query.address = switchboardAddress;
    query.port = requestedWormhole.externalPort;
    query.proto = requestedWormhole.layer4;
    query.isQuic = requestedWormhole.isQuic;

    // The host endpoint is exclusive even across QUIC routing modes. A
    // gateway can never join a fleet portal or acquire a second target.
    for (const SwitchboardPortal *existing : portals)
      if (existing != nullptr && existing->address.equals(query.address) &&
          existing->port == query.port && existing->proto == query.proto &&
          (gatewayListener || existing->gatewayListener)) return false;
    if (auto it = portals.find(&query); it != portals.end())
    {
      portal = *it;
      for (const switchboard_runtime::Wormhole *existing : portal->wormholes)
        if (existing != nullptr && existing->admissionProfile != admissionProfile) return false;
      applyPortalQuicCidStateFromWormhole(portal, requestedWormhole);
    }
    else
    {
      if (portalSlots.empty() || switchboardPortalCountWithinCapacity(portals.size() + 1) == false)
      {
        basics_log("Switchboard openWormhole portal capacity exhausted containerID=%u ifidx=%u capacity=%u\n",
                   containerID,
                   eth.ifidx,
                   unsigned(MAX_PORTALS));
        return false;
      }
      bool prefixAnnounced = false;
      for (const IPPrefix& prefix : announcingPrefixes)
      {
        if (prefix.containsAddress(switchboardAddress))
        {
          prefixAnnounced = true;
          break;
        }
      }

      if (prefixAnnounced == false && !gatewayListener)
      {
        basics_log("Switchboard openWormhole prefix-not-announced containerID=%u port=%u proto=%u announcing=%u\n",
                   containerID,
                   unsigned(requestedWormhole.externalPort),
                   unsigned(requestedWormhole.layer4),
                   unsigned(announcingPrefixes.size()));
        return false;
      }

      portal = new SwitchboardPortal();
      portal->address = switchboardAddress;
      portal->port = requestedWormhole.externalPort;
      portal->proto = requestedWormhole.layer4;
      portal->isQuic = requestedWormhole.isQuic;
      portal->gatewayListener = gatewayListener;
      portal->slot = portalSlots.back();
      portalSlots.pop_back();
      applyPortalQuicCidStateFromWormhole(portal, requestedWormhole);

      portals.insert(portal);
      (void)assignDeterministicPortalSlots();
      createdPortal = true;

      // The definition is published after the prepared ring and target maps,
      // by the same bounded reconciliation that gates the applied receipt.
    }

    requestQuicCidReconciliation();

    switchboard_runtime::Wormhole *wormhole = new switchboard_runtime::Wormhole();
    wormhole->containerID = containerID;
    wormhole->port = requestedWormhole.containerPort;
    wormhole->proto = requestedWormhole.layer4;
    wormhole->userCapacity = requestedWormhole.userCapacity;
    wormhole->weight = serviceUserCapacityPlanningWeight(requestedWormhole.userCapacity);
    wormhole->ownerGeneration = ownerGeneration;
    wormhole->admissionProfile = admissionProfile;
    wormhole->definition = requestedWormhole;
    wormhole->portal = portal;

    if (validateWormholeTargetBinding(portal, wormhole, requestedWormhole, admissionProfile) == false)
    {
      basics_log("Switchboard openWormhole failed target/egress admission validation ifidx=%u containerID=%u slot=%u port=%u proto=%u\n",
                 eth.ifidx,
                 containerID,
                 unsigned(portal->slot),
                 unsigned(portal->port),
                 unsigned(portal->proto));
      appendAttachLogf("Switchboard openWormhole failed target/egress admission validation ifidx=%u containerID=%u slot=%u port=%u proto=%u",
                       eth.ifidx,
                       containerID,
                       unsigned(portal->slot),
                       unsigned(portal->port),
                       unsigned(portal->proto));
      if (createdPortal)
      {
        portals.erase(portal);
        portalRings.erase(portal);
        delete portal;
        (void)assignDeterministicPortalSlots();
        syncPeerProgramRuntimeRouting(bpf_router);
        syncAllPeerProgramRuntimeRouting();
      }
      delete wormhole;
      return false;
    }

    wormholesByContainer.emplace(containerID, wormhole);
    portal->wormholes.insert(wormhole);

    if (generateRingForPortal(portal) == false)
    {
      basics_log("Switchboard openWormhole failed required cid_rings install ifidx=%u containerID=%u slot=%u port=%u proto=%u\n",
                 eth.ifidx,
                 containerID,
                 unsigned(portal->slot),
                 unsigned(portal->port),
                 unsigned(portal->proto));
      appendAttachLogf("Switchboard openWormhole failed required cid_rings install ifidx=%u containerID=%u slot=%u port=%u proto=%u",
                       eth.ifidx,
                       containerID,
                       unsigned(portal->slot),
                       unsigned(portal->port),
                       unsigned(portal->proto));
      closeWormhole(wormhole);
      return false;
    }

    if (createdPortal)
    {
      syncPeerProgramRuntimeRouting(bpf_router);
    }
    syncHostIngressPortalRouting();
    syncAllPeerProgramRuntimeRouting();
    return true;
  }

  bool wormholeAdmissionProfilesCompatible(uint32_t containerID,
                                           const SwitchboardWormholeDesiredState& desired) const
  {
    for (uint32_t index = 0; index < desired.wormholes.size(); ++index)
    {
      const Wormhole& candidate = desired.wormholes[index];
      const uint8_t profile = prodigyWormholeRequiresPairAdmission(desired, candidate.containerPort,
                                                                     candidate.layer4)
          ? SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT : SWITCHBOARD_WORMHOLE_ADMISSION_NONE;

      SwitchboardPortal query = {};
      query.address = wormholeSwitchboardAddress(candidate);
      query.port = candidate.externalPort;
      query.proto = candidate.layer4;
      query.isQuic = candidate.isQuic;
      if (auto existing = portals.find(&query); existing != portals.end())
      {
        for (const switchboard_runtime::Wormhole *wormhole : (*existing)->wormholes)
          if (wormhole != nullptr && wormhole->containerID != containerID &&
              wormhole->admissionProfile != profile)
            return false;
      }

      for (uint32_t other = 0; other < index; ++other)
      {
        const Wormhole& peer = desired.wormholes[other];
        if (!wormholeSwitchboardAddress(candidate).equals(wormholeSwitchboardAddress(peer)) ||
            candidate.externalPort != peer.externalPort || candidate.layer4 != peer.layer4 ||
            candidate.isQuic != peer.isQuic)
          continue;
        const uint8_t peerProfile = prodigyWormholeRequiresPairAdmission(desired, peer.containerPort,
                                                                           peer.layer4)
            ? SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT : SWITCHBOARD_WORMHOLE_ADMISSION_NONE;
        if (peerProfile != profile) return false;
      }
    }
    return true;
  }

  bool retainedProtectedWormholesRemainProtected(uint32_t containerID,
                                                 const SwitchboardWormholeDesiredState& desired)
  {
    auto existing = wormholesByContainer.find(containerID);
    if (existing == wormholesByContainer.end()) return true;
    for (const switchboard_runtime::Wormhole *current : existing->second)
    {
      if (current == nullptr ||
          current->admissionProfile != SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT)
        continue;
      for (const Wormhole& replacement : desired.wormholes)
      {
        if (replacement.containerPort != current->port || replacement.layer4 != current->proto)
          continue;
        if (!prodigyWormholeRequiresPairAdmission(desired, replacement.containerPort,
                                                  replacement.layer4))
          return false;
        break;
      }
    }
    return true;
  }

  SwitchboardWormholeOperationStatus openWormholes(uint32_t containerID,
                                                   const Vector<Wormhole>& wormholes)
  {
    // Legacy callers cannot express PAIR_GRANT.  Refuse an attempted refresh
    // of any existing protected fleet rather than silently publishing it as
    // ordinary ingress.
    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
      for (const switchboard_runtime::Wormhole *wormhole : existing->second)
        if (wormhole != nullptr && wormhole->admissionProfile != SWITCHBOARD_WORMHOLE_ADMISSION_NONE)
          return SwitchboardWormholeOperationStatus::rejected;
    SwitchboardWormholeDesiredState desired = {};
    desired.wormholes = wormholes;
    return openWormholes(containerID, desired);
  }

  SwitchboardWormholeOperationStatus openWormholes(uint32_t containerID,
                                                   const SwitchboardWormholeDesiredState& desired,
                                                   bool gatewayListener = false)
  {
    appendAttachLogf("Switchboard openWormholes begin ifidx=%u containerID=%u requested=%u protected=%u announcing=%u dpfx=%u",
                     eth.ifidx, containerID, unsigned(desired.wormholes.size()),
                     unsigned(desired.pairAdmissionTCPPorts.size()), unsigned(announcingPrefixes.size()),
                     unsigned(subnet.dpfx));
    if (gatewayListener && (desired.wormholes.size() != 1 ||
        !desired.pairAdmissionTCPPorts.empty() || desired.wormholes[0].layer4 != IPPROTO_UDP ||
        desired.wormholes[0].isQuic || desired.wormholes[0].externalAddress.isNull() ||
        desired.wormholes[0].externalPort == 0 ||
        desired.wormholes[0].externalPort != desired.wormholes[0].containerPort))
      return SwitchboardWormholeOperationStatus::rejected;
    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
      for (const auto *wormhole : existing->second)
        if (wormhole != nullptr && wormhole->portal->gatewayListener != gatewayListener)
          return SwitchboardWormholeOperationStatus::rejected;
    if (containerID == 0 || !prodigyWormholeDesiredStateValid(desired) ||
        !wormholeAdmissionProfilesCompatible(containerID, desired) ||
        !retainedProtectedWormholesRemainProtected(containerID, desired))
      return SwitchboardWormholeOperationStatus::rejected;
    String desiredBytes = {};
    String desiredRevision = {};
    if (!prodigyEncodeWormholeDesiredState(desired, desiredBytes) ||
        !prodigyComputeWormholeDesiredStateRevision(containerID, desiredBytes, desiredRevision))
      return SwitchboardWormholeOperationStatus::rejected;
    if (auto applied = wormholeRevisionByContainer.find(containerID);
        applied != wormholeRevisionByContainer.end() && applied->second.equals(desiredRevision))
      return SwitchboardWormholeOperationStatus::applied;

    SwitchboardWormholeDesiredState previous = {};
    if (auto existing = wormholesByContainer.find(containerID); existing != wormholesByContainer.end())
    {
      for (const switchboard_runtime::Wormhole *wormhole : existing->second)
      {
        if (wormhole == nullptr) continue;
        previous.wormholes.push_back(wormhole->definition);
        if (wormhole->admissionProfile == SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT)
          previous.pairAdmissionTCPPorts.push_back(wormhole->port);
      }
      std::sort(previous.pairAdmissionTCPPorts.begin(), previous.pairAdmissionTCPPorts.end());
    }
    if (!prodigyWormholeDesiredStateValid(previous)) return SwitchboardWormholeOperationStatus::rejected;
    // A changed listener must be withdrawn by the authority owner before a
    // replacement; rollback must never revive a superseded endpoint.
    if (gatewayListener && !previous.wormholes.empty())
    {
      String oldBytes = {};
      if (!prodigyEncodeWormholeDesiredState(previous, oldBytes) || oldBytes != desiredBytes)
        return SwitchboardWormholeOperationStatus::rejected;
    }
    String previousRevision = {};
    if (auto applied = wormholeRevisionByContainer.find(containerID); applied != wormholeRevisionByContainer.end())
      previousRevision = applied->second;
    if (previousRevision.empty())
    {
      String previousBytes = {};
      if (!prodigyEncodeWormholeDesiredState(previous, previousBytes) ||
          !prodigyComputeWormholeDesiredStateRevision(containerID, previousBytes, previousRevision))
        return SwitchboardWormholeOperationStatus::rejected;
    }

    auto openFrom = [&](const SwitchboardWormholeDesiredState& state, const Wormhole& wormhole) -> bool {
      const uint8_t profile = prodigyWormholeRequiresPairAdmission(state, wormhole.containerPort, wormhole.layer4)
          ? SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT : SWITCHBOARD_WORMHOLE_ADMISSION_NONE;
      return openWormhole(containerID, wormhole, profile, gatewayListener);
    };

    const SwitchboardWormholeOperationStatus status = switchboardReplaceWormholesTransaction(
        previous.wormholes, desired.wormholes,
        [&](const Wormhole& wormhole) -> bool { return openFrom(desired, wormhole); },
        [&](const Wormhole& wormhole) -> bool { return openFrom(previous, wormhole); },
        [&]() -> void { closeWormholesToContainer(containerID); });
    if (status != SwitchboardWormholeOperationStatus::applied)
    {
      if (status == SwitchboardWormholeOperationStatus::rejected && !previous.wormholes.empty())
        wormholeRevisionByContainer.insert_or_assign(containerID, std::move(previousRevision));
      if (status == SwitchboardWormholeOperationStatus::rollbackFailed)
        basics_log("Switchboard openWormholes rollback failed containerID=%u previous=%u ifidx=%u\n",
                   containerID, unsigned(previous.wormholes.size()), eth.ifidx);
      return status;
    }
    wormholeRevisionByContainer.insert_or_assign(containerID, std::move(desiredRevision));
    appendAttachLogf("Switchboard openWormholes done ifidx=%u containerID=%u requested=%u protected=%u",
                     eth.ifidx, containerID, unsigned(desired.wormholes.size()),
                     unsigned(desired.pairAdmissionTCPPorts.size()));
    return SwitchboardWormholeOperationStatus::applied;
  }

  bool resolveCousinAdmissionTarget(const ProdigyCousinCounterpart& counterpart,
                                    uint32_t& portalSlot, uint8_t targetContainer[5],
                                    uint32_t& targetMachineFragment)
  {
    portalSlot = 0; targetMachineFragment = 0;
    std::memset(targetContainer, 0, 5);
    if (!prodigyCousinCounterpartValid(counterpart) || counterpart.publicTCPPort == 0 ||
        counterpart.servicePort == 0 || !counterpart.publicAddress.is6) return false;
    auto revision = wormholeRevisionByContainer.find(counterpart.containerID);
    auto current = wormholesByContainer.find(counterpart.containerID);
    if (revision == wormholeRevisionByContainer.end() || current == wormholesByContainer.end() ||
        !revision->second.equals(counterpart.wormholeRevision)) return false;
    const switchboard_runtime::Wormhole *selected = nullptr;
    for (const switchboard_runtime::Wormhole *wormhole : current->second)
    {
      if (!wormhole || !wormhole->portal || wormhole->admissionProfile != SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT ||
          wormhole->port != counterpart.servicePort || wormhole->proto != IPPROTO_TCP ||
          wormhole->definition.isQuic || wormhole->definition.routablePrefixUUID != counterpart.routablePrefixUUID ||
          !wormhole->portal->address.equals(counterpart.publicAddress) ||
          wormhole->portal->port != counterpart.publicTCPPort) continue;
      if (selected) return false;
      selected = wormhole;
    }
    if (!selected || selected->portal->slot >= MAX_PORTALS) return false;
    targetContainer[0] = subnet.dpfx;
    targetContainer[1] = uint8_t((counterpart.containerID >> 16) & 0xff);
    targetContainer[2] = uint8_t((counterpart.containerID >> 8) & 0xff);
    targetContainer[3] = uint8_t(counterpart.containerID & 0xff);
    targetContainer[4] = uint8_t((counterpart.containerID >> 24) & 0xff);
    if (targetContainer[0] == 0 || targetContainer[4] == 0) { std::memset(targetContainer, 0, 5); return false; }
    targetMachineFragment = (uint32_t(targetContainer[1]) << 16) | (uint32_t(targetContainer[2]) << 8) | targetContainer[3];
    if (targetMachineFragment == 0) { std::memset(targetContainer, 0, 5); return false; }
    portalSlot = selected->portal->slot;
    return true;
  }

  bool openWhitehole(uint32_t containerID, const Whitehole& whitehole)
  {
    if (ensureBoundaryRouterConfigured() == false)
    {
      return false;
    }

    portal_definition key = {};
    switchboard_whitehole_binding binding = {};
    if (switchboardBuildWhiteholeBinding(whitehole, containerID, subnet, key, binding) == false)
    {
      return false;
    }

    bool prefixAnnounced = false;
    for (const IPPrefix& prefix : announcingPrefixes)
    {
      if (prefix.containsAddress(whitehole.address))
      {
        prefixAnnounced = true;
        break;
      }
    }

    if (prefixAnnounced == false)
    {
      return false;
    }

    switchboard_runtime::Whitehole *tracked = new switchboard_runtime::Whitehole();
    tracked->containerID = containerID;
    tracked->address = whitehole.address;
    tracked->port = whitehole.sourcePort;
    tracked->proto = switchboardTransportProtocol(whitehole.transport);
    tracked->nonce = whitehole.bindingNonce;
    whiteholesByContainer.emplace(containerID, tracked);
    syncWhiteholeBindingsMap();
    return true;
  }

  void openWhiteholes(uint32_t containerID, const Vector<Whitehole>& whiteholes)
  {
    if (whiteholesByContainer.contains(containerID))
    {
      closeWhiteholesToContainer(containerID);
    }

    for (const Whitehole& whitehole : whiteholes)
    {
      if (whitehole.hasAddress == false || whitehole.sourcePort == 0 || whitehole.bindingNonce == 0)
      {
        continue;
      }

      (void)openWhitehole(containerID, whitehole);
    }
  }
};

#undef appendCurrentXDPState
#undef appendAttachLogf
#undef appendAttachLog
