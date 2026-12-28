#pragma once

// A fleet: independent clusters that reach each other through their own slices
// of one public IPv6 /40. Mothership alone decides who is in it and signs the
// roster; every Brain of every cluster keeps a copy, so the clusters go on
// working together while Mothership is away.
//
// Addresses. A cluster's datacenter tag names its /48 of the fleet's /40 (byte
// 5) and is byte 11 of every container address in it. Tag 0 is never a
// cluster: its /48 is the shared slice that every serving cluster advertises
// for clients. The last /64 of each cluster's /48 is reserved here:
//   <slice>:ffff::1   the gateway, which every Switchboard router accepts
//                     (switchboard/common/fleet.wrap.h)
//   <slice>:ffff::2   the fleet link, held by the master Brain's machine
//                     (prodigy/fleet.link.h)
// Nothing else may be leased from it.
//
// No cluster owns anything. Every cluster can do all of the fleet's work alone,
// nothing waits for a cluster that is missing, and losing one, or having it
// back, needs no person. The roster states what the operator wants; what a
// cluster does about it depends only on itself and on the peers it can reach.
//
// Tags are never reused. A removed cluster's tag stays in container addresses,
// connection IDs and the origins of stored writes.
//
// Keys. Each cluster has one X25519 key for the fleet. Two clusters share the
// X25519 agreement of their keys, so the roster holds no secret. Everything a
// pair needs is derived from that agreement below.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <prodigy/types.h>
#include <prodigy/mothership.management.h>
#include <switchboard/common/fleet.wrap.h>

enum class ProdigyFleetClusterState : uint8_t {
  // Held back by the operator: advertises its own slice, runs what is deployed
  // to it and copies data, but takes no traffic at the shared client addresses.
  joining = 1,
  // Also advertises the shared client addresses, by itself, whenever its
  // applications there are healthy and it is not behind: it starts once it has
  // copied everything, and pauses when it returns from a long absence until it
  // has caught up. A cluster that can reach no serving peer never waits for
  // one.
  serving = 2,
  // Has withdrawn the shared client addresses for good or for now. Its own
  // slice stays advertised, so connections finish and replication continues.
  draining = 3
};

static inline bool prodigyFleetClusterStateValid(ProdigyFleetClusterState state)
{
  return state >= ProdigyFleetClusterState::joining && state <= ProdigyFleetClusterState::draining;
}

static inline const char *prodigyFleetClusterStateName(ProdigyFleetClusterState state)
{
  switch (state)
  {
    case ProdigyFleetClusterState::joining: return "joining";
    case ProdigyFleetClusterState::serving: return "serving";
    case ProdigyFleetClusterState::draining: return "draining";
  }
  return "unknown";
}

class ProdigyFleetCluster {
public:

  // The largest outer packet that reaches this cluster from outside. A path
  // between two clusters uses the smaller of their two values.
  static constexpr uint16_t defaultPathMTU = 1500;
  static constexpr uint16_t minimumPathMTU = 1280 + SWITCHBOARD_FLEET_WRAP_OVERHEAD;
  static constexpr uint32_t nameLimit = 128;

  uint8_t tag = 0;
  uint128_t clusterUUID = 0;
  String name;
  ProdigyFleetClusterState state = ProdigyFleetClusterState::joining;
  uint16_t pathMTU = defaultPathMTU;
  std::array<uint8_t, 32> publicKey = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetCluster& cluster)
{
  serializer.value1b(cluster.tag);
  serializer.value16b(cluster.clusterUUID);
  serializer.text1b(cluster.name, ProdigyFleetCluster::nameLimit);
  serializer.value1b(cluster.state);
  serializer.value2b(cluster.pathMTU);
  for (uint8_t& byte : cluster.publicKey) serializer.value1b(byte);
}

class ProdigyFleetRoster {
public:

  // To raise it: "Formats that clusters of a fleet share" in AGENTS.md.
  static constexpr uint32_t currentVersion = 1;

  uint32_t version = currentVersion;
  uint128_t fleetUUID = 0;
  uint64_t generation = 0;
  IPPrefix aggregate = {};
  // The IPv4 prefix every serving cluster advertises for clients; cidr 0 when
  // the fleet has none.
  IPPrefix sharedIPv4 = {};
  Vector<ProdigyFleetCluster> clusters; // ascending by tag
  // One bit for each tag that belonged to a cluster that left.
  std::array<uint8_t, 32> retiredTags = {};

  bool retired(uint8_t tag) const
  {
    return (retiredTags[tag >> 3] & uint8_t(1u << (tag & 7))) != 0;
  }

  void retire(uint8_t tag)
  {
    retiredTags[tag >> 3] |= uint8_t(1u << (tag & 7));
  }

  const ProdigyFleetCluster *find(uint8_t tag) const
  {
    for (const ProdigyFleetCluster& cluster : clusters)
      if (cluster.tag == tag && tag != 0) return &cluster;
    return nullptr;
  }

  const ProdigyFleetCluster *findUUID(uint128_t clusterUUID) const
  {
    for (const ProdigyFleetCluster& cluster : clusters)
      if (cluster.clusterUUID == clusterUUID && clusterUUID != 0) return &cluster;
    return nullptr;
  }

  // The lowest tag that no cluster has or had, or 0 when all 255 were used.
  uint8_t nextTag(void) const
  {
    for (uint32_t tag = 1; tag <= UINT8_MAX; ++tag)
      if (!retired(uint8_t(tag)) && find(uint8_t(tag)) == nullptr) return uint8_t(tag);
    return 0;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetRoster& roster)
{
  serializer.value4b(roster.version);
  serializer.value16b(roster.fleetUUID);
  serializer.value8b(roster.generation);
  serializer.object(roster.aggregate);
  serializer.object(roster.sharedIPv4);
  serializer.container(roster.clusters, UINT8_MAX, [](auto& nested, ProdigyFleetCluster& cluster) { nested.object(cluster); });
  for (uint8_t& byte : roster.retiredTags) serializer.value1b(byte);
}

// Only a canonical global unicast /40 can hold the 256 slices.
static inline bool prodigyFleetAggregateValid(const IPPrefix& aggregate)
{
  return aggregate.network.is6 && aggregate.cidr == 40 && (aggregate.network.v6[0] & 0xe0u) == 0x20u &&
         aggregate.equals(aggregate.canonicalized());
}

// The /48 of one cluster, or with tag 0 the shared client slice.
static inline bool prodigyFleetSlice(const IPPrefix& aggregate, uint8_t tag, IPPrefix& slice)
{
  if (!prodigyFleetAggregateValid(aggregate)) return false;
  slice = aggregate;
  slice.network.v6[5] = tag;
  slice.cidr = 48;
  return true;
}

// The last /64 of a cluster's slice, which holds the addresses below.
static inline bool prodigyFleetReservedSubnet(const IPPrefix& aggregate, uint8_t tag, IPPrefix& subnet)
{
  if (tag == 0 || !prodigyFleetSlice(aggregate, tag, subnet)) return false;
  subnet.network.v6[6] = 0xff;
  subnet.network.v6[7] = 0xff;
  subnet.cidr = 64;
  return true;
}

// Client addresses specific to this cluster occupy :ffff:0:1::/96.
// The gateway and fleet link remain in :ffff:0:0::/96.
static inline bool prodigyFleetOwnSubnet(const IPPrefix& aggregate, uint8_t tag, IPPrefix& subnet)
{
  if (!prodigyFleetReservedSubnet(aggregate, tag, subnet)) return false;
  subnet.network.v6[11] = 1;
  subnet.cidr = 96;
  return true;
}

static inline bool prodigyFleetGatewayAddress(const IPPrefix& aggregate, uint8_t tag, IPAddress& address)
{
  IPPrefix subnet = {};
  if (!prodigyFleetReservedSubnet(aggregate, tag, subnet)) return false;
  address = subnet.network;
  address.v6[15] = 1;
  return true;
}

static inline bool prodigyFleetLinkAddress(const IPPrefix& aggregate, uint8_t tag, IPAddress& address)
{
  IPPrefix subnet = {};
  if (!prodigyFleetReservedSubnet(aggregate, tag, subnet)) return false;
  address = subnet.network;
  address.v6[15] = 2;
  return true;
}

// The largest container packet between two clusters.
static inline uint16_t prodigyFleetInnerMTU(const ProdigyFleetCluster& from, const ProdigyFleetCluster& to)
{
  return uint16_t(std::min(from.pathMTU, to.pathMTU) - SWITCHBOARD_FLEET_WRAP_OVERHEAD);
}

static inline bool prodigyFleetRosterValid(const ProdigyFleetRoster& roster, String *failure = nullptr)
{
  auto fail = [&](const char *reason) {
    if (failure != nullptr) failure->assign(reason);
    return false;
  };
  if (roster.version != ProdigyFleetRoster::currentVersion) return fail("the fleet roster has an unknown version");
  if (roster.fleetUUID == 0 || roster.generation == 0) return fail("the fleet roster has no identity or generation");
  if (!prodigyFleetAggregateValid(roster.aggregate)) return fail("the fleet's public IPv6 prefix is not a canonical global /40");
  if (roster.sharedIPv4.cidr != 0 && (roster.sharedIPv4.network.is6 || roster.sharedIPv4.cidr > 24 ||
      !roster.sharedIPv4.equals(roster.sharedIPv4.canonicalized())))
    return fail("the fleet's shared IPv4 prefix is not a canonical /24 or larger");
  if (roster.clusters.size() > UINT8_MAX) return fail("the fleet has too many clusters");
  if (roster.retired(0)) return fail("the fleet retired tag 0, which no cluster can have");
  for (uint32_t index = 0; index < roster.clusters.size(); ++index)
  {
    const ProdigyFleetCluster& cluster = roster.clusters[index];
    if (cluster.tag == 0 || (index != 0 && cluster.tag <= roster.clusters[index - 1].tag))
      return fail("the fleet's clusters are not in ascending tag order");
    if (roster.retired(cluster.tag)) return fail("a cluster of the fleet has a retired tag");
    if (cluster.clusterUUID == 0 || cluster.name.empty() || cluster.name.size() > ProdigyFleetCluster::nameLimit)
      return fail("a cluster of the fleet has no UUID or a bad name");
    if (!prodigyFleetClusterStateValid(cluster.state)) return fail("a cluster of the fleet has an unknown state");
    if (cluster.pathMTU < ProdigyFleetCluster::minimumPathMTU) return fail("a cluster of the fleet has too small a path MTU");
    if (!prodigyManagementNonZero(cluster.publicKey.data(), 32)) return fail("a cluster of the fleet has no public key");
    for (uint32_t earlier = 0; earlier < index; ++earlier)
    {
      const ProdigyFleetCluster& other = roster.clusters[earlier];
      if (other.clusterUUID == cluster.clusterUUID || other.name.equals(cluster.name) || other.publicKey == cluster.publicKey)
        return fail("two clusters of the fleet share a UUID, name or public key");
    }
  }
  return true;
}

// Whether `next` may replace `current`: the same fleet, newer, with no tag
// moved to another cluster and no retired tag forgotten.
static inline bool prodigyFleetRosterSucceeds(const ProdigyFleetRoster& current, const ProdigyFleetRoster& next,
                                              String *failure = nullptr)
{
  auto fail = [&](const char *reason) {
    if (failure != nullptr) failure->assign(reason);
    return false;
  };
  if (!prodigyFleetRosterValid(next, failure)) return false;
  if (current.fleetUUID != next.fleetUUID) return fail("the roster is of another fleet");
  if (next.generation <= current.generation) return fail("the roster is not newer than the one held");
  if (!current.aggregate.equals(next.aggregate)) return fail("a fleet's public IPv6 prefix cannot change");
  for (uint32_t byte = 0; byte < current.retiredTags.size(); ++byte)
    if ((current.retiredTags[byte] & uint8_t(~next.retiredTags[byte])) != 0) return fail("the roster brings back a retired tag");
  for (const ProdigyFleetCluster& cluster : current.clusters)
  {
    const ProdigyFleetCluster *kept = next.find(cluster.tag);
    if (kept == nullptr && !next.retired(cluster.tag)) return fail("a cluster left the roster without retiring its tag");
    if (kept != nullptr && kept->clusterUUID != cluster.clusterUUID) return fail("the roster gives a tag to another cluster");
    if (kept != nullptr && cluster.state != ProdigyFleetClusterState::joining && kept->state == ProdigyFleetClusterState::joining)
      return fail("a cluster that has served cannot join again");
  }
  return true;
}

// The roster as it travels: its exact bytes and Mothership's Ed25519
// signature over the domain label and those bytes. A cluster accepts one only
// under the fleet key Mothership gave it, also when another cluster passes it
// on, so no cluster can change the fleet.
class ProdigySignedFleetRoster {
public:

  static constexpr uint32_t maximumBytes = 64 * 1024;

  String bytes;
  std::array<uint8_t, 64> signature = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigySignedFleetRoster& roster)
{
  serializer.text1b(roster.bytes, ProdigySignedFleetRoster::maximumBytes);
  for (uint8_t& byte : roster.signature) serializer.value1b(byte);
}

static inline bool prodigyFleetGenerateSigningKey(std::array<uint8_t, 32>& privateKey, std::array<uint8_t, 32>& publicKey)
{
  publicKey.fill(0);
  EVP_PKEY *key = nullptr;
  size_t bytes = 32;
  if (RAND_priv_bytes(privateKey.data(), 32) == 1) key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, privateKey.data(), 32);
  const bool ok = key != nullptr && EVP_PKEY_get_raw_public_key(key, publicKey.data(), &bytes) > 0 && bytes == 32;
  if (key != nullptr) EVP_PKEY_free(key);
  if (!ok) OPENSSL_cleanse(privateKey.data(), privateKey.size());
  return ok;
}

// What Mothership signs with the fleet key: bytes under the label of what they
// are, so a signature of one kind never passes for another.
static constexpr uint32_t prodigyFleetDomainLimit = 64;

static inline bool prodigyFleetSignedMessage(const char *domain, const String& bytes, String& message)
{
  message.clear();
  const size_t label = std::strlen(domain) + 1;
  if (label == 1 || label > prodigyFleetDomainLimit || bytes.empty() || !message.reserve(label + bytes.size())) return false;
  message.append(reinterpret_cast<const uint8_t *>(domain), label);
  message.append(bytes);
  return true;
}

static inline bool prodigyFleetSign(const char *domain, const String& bytes, const std::array<uint8_t, 32>& signingKey,
                                    std::array<uint8_t, 64>& signature)
{
  signature.fill(0);
  String message = {};
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, signingKey.data(), 32);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t size = signature.size();
  const bool ok = prodigyFleetSignedMessage(domain, bytes, message) && key != nullptr && ctx != nullptr &&
                  EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key) > 0 &&
                  EVP_DigestSign(ctx, signature.data(), &size, message.data(), message.size()) > 0 && size == signature.size();
  if (ctx != nullptr) EVP_MD_CTX_free(ctx);
  if (key != nullptr) EVP_PKEY_free(key);
  if (!ok) signature.fill(0);
  return ok;
}

static inline bool prodigyFleetVerify(const char *domain, const String& bytes, const std::array<uint8_t, 32>& fleetPublicKey,
                                      const std::array<uint8_t, 64>& signature)
{
  String message = {};
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, fleetPublicKey.data(), 32);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  const bool ok = prodigyFleetSignedMessage(domain, bytes, message) && key != nullptr && ctx != nullptr &&
                  EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, key) > 0 &&
                  EVP_DigestVerify(ctx, signature.data(), signature.size(), message.data(), message.size()) == 1;
  if (ctx != nullptr) EVP_MD_CTX_free(ctx);
  if (key != nullptr) EVP_PKEY_free(key);
  return ok;
}

static constexpr char prodigyFleetRosterDomain[] = "prodigy/fleet/roster/v1";

static inline bool prodigySignFleetRoster(const ProdigyFleetRoster& roster, const std::array<uint8_t, 32>& signingKey,
                                          ProdigySignedFleetRoster& output, String *failure = nullptr)
{
  output = {};
  if (!prodigyFleetRosterValid(roster, failure)) return false;
  ProdigyFleetRoster copy = roster;
  BitseryEngine::serialize(output.bytes, copy);
  if (output.bytes.size() <= ProdigySignedFleetRoster::maximumBytes &&
      prodigyFleetSign(prodigyFleetRosterDomain, output.bytes, signingKey, output.signature)) return true;
  output = {};
  if (failure != nullptr) failure->assign("the fleet roster could not be signed");
  return false;
}

static inline bool prodigyVerifyFleetRoster(const ProdigySignedFleetRoster& input, const std::array<uint8_t, 32>& fleetPublicKey,
                                            ProdigyFleetRoster& roster, String *failure = nullptr)
{
  roster = {};
  if (input.bytes.size() > ProdigySignedFleetRoster::maximumBytes ||
      !prodigyFleetVerify(prodigyFleetRosterDomain, input.bytes, fleetPublicKey, input.signature))
  {
    if (failure != nullptr) failure->assign("the fleet roster is not signed by this fleet's Mothership");
    return false;
  }
  if (!BitseryEngine::deserializeSafe(input.bytes, roster))
  {
    roster = {};
    if (failure != nullptr) failure->assign("the fleet roster could not be read");
    return false;
  }
  return prodigyFleetRosterValid(roster, failure);
}

// What a cluster holds of its fleet. The master replicates it whole on
// BrainTopic::replicateFleetState, and every Brain persists it. The newer
// configuration generation wins; the private key is a secret at rest.
class ProdigyFleetState {
public:

  uint64_t configurationGeneration = 0;
  std::array<uint8_t, 32> fleetPublicKey = {};
  std::array<uint8_t, 32> clusterPrivateKey = {};
  ProdigySignedFleetRoster roster;

  bool empty(void) const
  {
    return configurationGeneration == 0;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetState& state)
{
  serializer.value8b(state.configurationGeneration);
  for (uint8_t& byte : state.fleetPublicKey) serializer.value1b(byte);
  for (uint8_t& byte : state.clusterPrivateKey) serializer.value1b(byte);
  serializer.object(state.roster);
}

// MothershipTopic::configureFleet. The first configuration of a cluster names
// its keys; a later one carries only a newer roster and leaves them zero. An
// empty roster takes the cluster out, once no other cluster lists it.
struct ProdigyFleetConfigure {
  static constexpr uint32_t maximumRequestBytes = ProdigySignedFleetRoster::maximumBytes + 1024;

  std::array<uint8_t, 32> fleetPublicKey = {};
  std::array<uint8_t, 32> clusterPrivateKey = {};
  ProdigySignedFleetRoster roster;
  // Reply: the roster generation that every Brain of the cluster holds.
  bool success = false;
  uint64_t appliedGeneration = 0;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetConfigure& request)
{
  for (uint8_t& byte : request.fleetPublicKey) serializer.value1b(byte);
  for (uint8_t& byte : request.clusterPrivateKey) serializer.value1b(byte);
  serializer.object(request.roster);
  serializer.value1b(request.success);
  serializer.value8b(request.appliedGeneration);
  serializer.text1b(request.failure, 1024);
}

enum class ProdigyCousinStreamState : uint8_t {
  waiting = 1,   // no cousin of that cluster is connected
  copying = 2,   // taking or giving a full copy
  streaming = 3, // following writes
  behind = 4     // past its history: the cousin must take a fresh copy
};

// How far one shard group's stream from cluster `fromTag` to `toTag` has got.
// The sending store reports its own backlog; a receiving store reports only
// its state.
struct ProdigyFleetReplicationProgress {
  uint16_t applicationID = 0;
  uint32_t shardGroup = 0;
  uint8_t fromTag = 0;
  uint8_t toTag = 0;
  ProdigyCousinStreamState state = ProdigyCousinStreamState::waiting;
  uint64_t bytesBehind = 0;
  uint64_t oldestWaitingMs = 0; // the other cluster confirmed all that the sender held so long ago

  // Whether cluster `toTag` had, at this report, every write that the sender
  // held `agoMs` before. Something is always on its way while clients write
  // anywhere, so nothing may wait for a report without a backlog. A backlog
  // of unknown age says nothing.
  bool confirmedUntil(uint64_t agoMs) const
  {
    return state == ProdigyCousinStreamState::streaming && (bytesBehind == 0 || (oldestWaitingMs != 0 && oldestWaitingMs <= agoMs));
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetReplicationProgress& progress)
{
  serializer.value2b(progress.applicationID);
  serializer.value4b(progress.shardGroup);
  serializer.value1b(progress.fromTag);
  serializer.value1b(progress.toTag);
  serializer.value1b(progress.state);
  serializer.value8b(progress.bytesBehind);
  serializer.value8b(progress.oldestWaitingMs);
}

struct ProdigyFleetPeerStatus {
  uint8_t tag = 0;
  bool linkUp = false;
  uint64_t rosterGeneration = 0;
  int64_t lastHeardMs = 0; // milliseconds since the last frame, or -1 for never
  uint32_t pairings = 0;
  uint32_t pairingsWaiting = 0;
  String lastFailure;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetPeerStatus& peer)
{
  serializer.value1b(peer.tag);
  serializer.value1b(peer.linkUp);
  serializer.value8b(peer.rosterGeneration);
  serializer.value8b(peer.lastHeardMs);
  serializer.value4b(peer.pairings);
  serializer.value4b(peer.pairingsWaiting);
  serializer.text1b(peer.lastFailure, 1024);
}

// MothershipTopic::pullFleetStatus.
struct ProdigyFleetStatus {
  static constexpr uint32_t progressLimit = 1u << 20;

  uint8_t tag = 0;
  uint64_t rosterGeneration = 0;
  ProdigyFleetClusterState state = ProdigyFleetClusterState::joining;
  bool advertisingSlice = false;
  bool advertisingShared = false;
  String sharedReason; // why the shared prefixes are advertised or not
  Vector<ProdigyFleetPeerStatus> peers;
  Vector<ProdigyFleetReplicationProgress> progress;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetStatus& status)
{
  serializer.value1b(status.tag);
  serializer.value8b(status.rosterGeneration);
  serializer.value1b(status.state);
  serializer.value1b(status.advertisingSlice);
  serializer.value1b(status.advertisingShared);
  serializer.text1b(status.sharedReason, 1024);
  serializer.container(status.peers, UINT8_MAX, [](auto& nested, ProdigyFleetPeerStatus& peer) { nested.object(peer); });
  serializer.container(status.progress, ProdigyFleetStatus::progressLimit,
                       [](auto& nested, ProdigyFleetReplicationProgress& progress) { nested.object(progress); });
}

// The secret two clusters share. Both sides get the same bytes; no other
// cluster can compute them.
static inline bool prodigyFleetPairSecret(const std::array<uint8_t, 32>& localPrivateKey, const std::array<uint8_t, 32>& peerPublicKey,
                                          std::array<uint8_t, 32>& secret)
{
  return prodigyManagementStaticAgreement(localPrivateKey.data(), peerPublicKey.data(), secret);
}

static inline bool prodigyFleetDerive(const std::array<uint8_t, 32>& secret, const char *label, uint32_t labelBytes,
                                      const uint8_t *context, uint32_t contextBytes, uint8_t *output, size_t outputBytes)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  size_t bytes = outputBytes;
  const bool ok = ctx != nullptr && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
                  EVP_PKEY_CTX_set1_hkdf_salt(ctx, reinterpret_cast<const uint8_t *>(label), int(labelBytes)) > 0 &&
                  EVP_PKEY_CTX_set1_hkdf_key(ctx, secret.data(), int(secret.size())) > 0 &&
                  EVP_PKEY_CTX_add1_hkdf_info(ctx, context, int(contextBytes)) > 0 &&
                  EVP_PKEY_derive(ctx, output, &bytes) > 0 && bytes == outputBytes;
  if (ctx != nullptr) EVP_PKEY_CTX_free(ctx);
  if (!ok) OPENSSL_cleanse(output, outputBytes);
  return ok;
}

// The secret behind the wrapper keys of one direction. The Brain gives each
// machine only these, never the pair secret, and the machine derives the keys
// itself, so the packet path does not depend on a Brain being up.
static inline bool prodigyFleetWrapSecret(const std::array<uint8_t, 32>& pairSecret, uint8_t fromTag, uint8_t toTag,
                                          std::array<uint8_t, 32>& wrapSecret)
{
  constexpr char label[] = "prodigy/fleet/wrap-secret/v1";
  const uint8_t context[2] = {fromTag, toTag};
  return fromTag != 0 && toTag != 0 && fromTag != toTag &&
         prodigyFleetDerive(pairSecret, label, sizeof(label), context, sizeof(context), wrapSecret.data(), wrapSecret.size());
}

// Wrapper keys change every hour of Unix time. A sender uses the current
// epoch; a receiver also accepts the one before and the one after, so clocks
// may differ by up to an hour.
static constexpr int64_t prodigyFleetWrapEpochMs = 60 * 60 * 1000;

static inline uint64_t prodigyFleetWrapEpoch(int64_t unixMs)
{
  return unixMs <= 0 ? 0 : uint64_t(unixMs / prodigyFleetWrapEpochMs);
}

static inline bool prodigyFleetWrapKey(const std::array<uint8_t, 32>& wrapSecret, uint64_t epoch,
                                       std::array<uint8_t, SWITCHBOARD_FLEET_WRAP_KEY_BYTES>& key)
{
  constexpr char label[] = "prodigy/fleet/wrap-key/v1";
  uint8_t context[8] = {};
  prodigyManagementPut64(context, epoch);
  return prodigyFleetDerive(wrapSecret, label, sizeof(label), context, sizeof(context), key.data(), key.size());
}

// NeuronTopic::fleetRouting: everything one machine needs to exchange packets
// with other clusters. Whole each time; tag 0 clears it.
struct ProdigyFleetRoute {
  uint8_t tag = 0;
  IPAddress gateway = {};
  uint16_t innerMTU = 0;
  std::array<uint8_t, 32> sendSecret = {};
  std::array<uint8_t, 32> receiveSecret = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetRoute& route)
{
  serializer.value1b(route.tag);
  serializer.object(route.gateway);
  serializer.value2b(route.innerMTU);
  for (uint8_t& byte : route.sendSecret) serializer.value1b(byte);
  for (uint8_t& byte : route.receiveSecret) serializer.value1b(byte);
}

struct ProdigyFleetRouting {
  uint64_t generation = 0;
  uint8_t tag = 0;
  IPAddress gateway = {}; // accepted by every machine that routes for the cluster
  IPAddress link = {};    // held by this machine, or null: only the master's machine holds it
  // False while a new master does not know yet whether this cluster should
  // serve: the machine then goes on announcing exactly what it does.
  bool sharedDecided = false;
  // The shared client prefixes this cluster advertises now; empty unless it serves.
  Vector<IPPrefix> sharedPrefixes;
  Vector<ProdigyFleetRoute> routes; // every other cluster, ascending by tag
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetRouting& routing)
{
  serializer.value8b(routing.generation);
  serializer.value1b(routing.tag);
  serializer.object(routing.gateway);
  serializer.object(routing.link);
  serializer.value1b(routing.sharedDecided);
  serializer.container(routing.sharedPrefixes, 8);
  serializer.container(routing.routes, UINT8_MAX, [](auto& nested, ProdigyFleetRoute& route) { nested.object(route); });
}

// Fills everything but the generation, the link and what concerns the shared
// prefixes.
static inline bool prodigyBuildFleetRouting(const ProdigyFleetRoster& roster, uint8_t localTag, const std::array<uint8_t, 32>& localPrivateKey,
                                            ProdigyFleetRouting& routing)
{
  routing = {};
  const ProdigyFleetCluster *local = roster.find(localTag);
  if (local == nullptr || !prodigyFleetGatewayAddress(roster.aggregate, localTag, routing.gateway)) return false;
  routing.tag = localTag;
  for (const ProdigyFleetCluster& cluster : roster.clusters)
  {
    if (cluster.tag == localTag) continue;
    ProdigyFleetRoute route = {};
    std::array<uint8_t, 32> secret = {};
    route.tag = cluster.tag;
    route.innerMTU = prodigyFleetInnerMTU(*local, cluster);
    const bool ok = prodigyFleetGatewayAddress(roster.aggregate, cluster.tag, route.gateway) &&
                    prodigyFleetPairSecret(localPrivateKey, cluster.publicKey, secret) &&
                    prodigyFleetWrapSecret(secret, localTag, cluster.tag, route.sendSecret) &&
                    prodigyFleetWrapSecret(secret, cluster.tag, localTag, route.receiveSecret);
    OPENSSL_cleanse(secret.data(), secret.size());
    if (!ok)
    {
      routing = {};
      return false;
    }
    routing.routes.push_back(route);
  }
  return true;
}
