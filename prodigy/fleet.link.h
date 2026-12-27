#pragma once

// The fleet link: one TCP connection between the master Brains of two clusters
// of a fleet, on ReservedPorts::fleet at the fleet link address of the slice
// (prodigy/fleet.h). The cluster with the lower tag dials. It carries control
// and, in small pieces, the images of releases that a cluster missed; never
// application data. Losing it changes nothing that works: pairings, routes and
// replication go on, and only new pairings and releases wait.
//
// Handshake. The record layer is ProdigyAegisSession, keyed as the Mothership
// management channel is (prodigy/mothership.management.h):
//   hello = "PFLK" | version(1)=1 | from tag(1) | to tag(1) | reserved(1)=0 |
//           timestampMs(8 BE) | Noise message 1 (48)                = 64 bytes
//   reply = Noise message 2 (48)
//   then one AEGIS confirmation record each way, then application records that
//   carry Message frames whose topic is a ProdigyFleetTopic.
// The PSK is derived from the two clusters' X25519 agreement and the context
// binds the fleet, both tags, both keys and the timestamp, so only the two
// clusters named in the roster can complete it. The management channel's
// freshness and handshake limits apply.
//
// Asking for the roster. A cluster that was removed or given a new key while it
// was away can complete no handshake, because its peers no longer list it. So
// a cluster that has no link to a peer also asks it, whichever tag is lower:
//   query  = "PFLQ" | version(1)=1 | from tag(1) | to tag(1) | reserved(1)=0 |
//            roster generation held(8 BE)                            = 16 bytes
//   answer = bytes(4 BE) | ProdigySignedFleetRoster, or 4 zero bytes when the
//            answering cluster has nothing newer
// The answer needs no secrecy but goes only to the link address of the asking
// tag, which proves that the asker holds that slice. Mothership's signature
// makes it trustworthy. A cluster that learns that its own tag is retired has
// left: it stops using the shared client addresses and makes no more pairings.
//
// Messages. Each side first sends `hello`, then its whole `directory` and its
// whole `wanted`, and afterwards only changes. Every message states the
// generation it builds on; 0 means "this is everything". The stream is
// ordered, so a base other than the generation held is a protocol error and
// closes the link, which then starts over.
//
// One pairing with a remote cluster:
//   1. The advertiser's cluster lists its member in `directory`.
//   2. The subscriber's cluster picks an advertiser by the ordinary mesh rules,
//      makes the pairing secret and lists the pairing in `wanted`.
//   3. The advertiser's cluster checks that both ends run a plan that shares
//      the service, installs the route and the grant on the advertiser's
//      machine, tells the advertiser, and answers in `granted`.
//   4. Only then does the subscriber's cluster do the same on its side, so a
//      subscriber never dials an advertiser that would refuse it.
// Leaving `wanted` or `directory` revokes the pairing on the other side.
// When the link is down, neither side revokes anything because of it.

#include <prodigy/fleet.h>

enum class ProdigyFleetTopic : uint16_t {
  // Values are on the wire: append only.
  hello = 1,     // ProdigyFleetHello
  roster = 2,    // ProdigySignedFleetRoster, to a peer whose hello has an older one
  directory = 3, // ProdigyFleetDirectory
  wanted = 4,    // ProdigyFleetWanted
  granted = 5,   // ProdigyFleetGranted
  heartbeat = 6, // empty, each way, every heartbeatMs without another frame
  // Releases (prodigy/fleet.release.h). An image travels in chunks of at most
  // 1 MiB with one outstanding, so nothing else waits long behind it.
  catalogueHave = 7,
  catalogueEntries = 8,
  releaseProgress = 9,
  artifactRequest = 10,
  artifactChunk = 11,
  // Whether the sender serves clients, and how much its stores still owe the
  // receiver (prodigy/fleet.client.h).
  clients = 12,
  // Clusters that copy an application grow it together
  // (prodigy/brain/fleet.growth.h).
  growth = 13
};

static constexpr uint16_t prodigyFleetTopicLast = uint16_t(ProdigyFleetTopic::growth);

static constexpr int64_t prodigyFleetLinkHeartbeatMs = 5'000;
static constexpr int64_t prodigyFleetLinkTimeoutMs = 20'000;
static constexpr uint32_t prodigyFleetLinkMaximumFrameBytes = 16u << 20;

static constexpr uint8_t prodigyFleetLinkMagic[4] = {'P', 'F', 'L', 'K'};
static constexpr uint8_t prodigyFleetQueryMagic[4] = {'P', 'F', 'L', 'Q'};
static constexpr uint32_t prodigyFleetQueryBytes = 16;
static constexpr uint8_t prodigyFleetLinkVersion = 1;
static constexpr uint32_t prodigyFleetLinkHelloBytes = 16 + PRODIGY_NOISE_HANDSHAKE_BYTES;

struct ProdigyFleetHello {
  uint8_t tag = 0;
  uint128_t clusterUUID = 0;
  uint64_t rosterGeneration = 0;
  uint64_t binaryVersion = 0;
  uint128_t masterUUID = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetHello& hello)
{
  serializer.value1b(hello.tag);
  serializer.value16b(hello.clusterUUID);
  serializer.value8b(hello.rosterGeneration);
  serializer.value8b(hello.binaryVersion);
  serializer.value16b(hello.masterUUID);
}

struct ProdigyFleetAdvertisement {
  uint64_t service = 0;
  uint16_t port = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetAdvertisement& advertisement)
{
  serializer.value8b(advertisement.service);
  serializer.value2b(advertisement.port);
}

// A container of the sender that members in the receiver's cluster may pair
// with. Only services its plan shares with that cluster are listed.
struct ProdigyFleetMember {
  static constexpr uint32_t advertisementLimit = 64;

  uint128_t containerUUID = 0;
  uint128_t address = 0;
  uint16_t applicationID = 0;
  uint32_t shardGroup = ProdigySDK::NoShardGroup;
  // Shard groups of its application below this number hold all their keys; a
  // higher one is still being filled by growth, so its parent stays paired too.
  uint32_t settledShardGroups = 0;
  uint64_t deploymentID = 0;
  bool leaving = false; // about to stop: pair with another member if there is one
  Vector<ProdigyFleetAdvertisement> advertisements;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetMember& member)
{
  serializer.value16b(member.containerUUID);
  serializer.value16b(member.address);
  serializer.value2b(member.applicationID);
  serializer.value4b(member.shardGroup);
  serializer.value4b(member.settledShardGroups);
  serializer.value8b(member.deploymentID);
  serializer.value1b(member.leaving);
  serializer.container(member.advertisements, ProdigyFleetMember::advertisementLimit,
                       [](auto& nested, ProdigyFleetAdvertisement& advertisement) { nested.object(advertisement); });
}

// A pairing one of the sender's subscribers wants with one of the receiver's
// advertisers. The secret is its identity.
struct ProdigyFleetPairing {
  uint128_t secret = 0;
  uint64_t service = 0;
  uint128_t advertiserUUID = 0;
  uint128_t subscriberUUID = 0;
  uint128_t subscriberAddress = 0;
  uint16_t subscriberApplicationID = 0;
  uint32_t subscriberShardGroup = ProdigySDK::NoShardGroup;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetPairing& pairing)
{
  serializer.value16b(pairing.secret);
  serializer.value8b(pairing.service);
  serializer.value16b(pairing.advertiserUUID);
  serializer.value16b(pairing.subscriberUUID);
  serializer.value16b(pairing.subscriberAddress);
  serializer.value2b(pairing.subscriberApplicationID);
  serializer.value4b(pairing.subscriberShardGroup);
}

enum class ProdigyFleetGrantResult : uint8_t {
  installed = 1,        // the advertiser can be dialled
  unknownAdvertiser = 2, // gone since the directory it was chosen from; choose again
  notShared = 3,        // the plan there does not share this service with the asking cluster
  failed = 4            // could not be installed; the asking side retries with backoff
};

struct ProdigyFleetGrant {
  uint128_t secret = 0;
  ProdigyFleetGrantResult result = ProdigyFleetGrantResult::failed;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetGrant& grant)
{
  serializer.value16b(grant.secret);
  serializer.value1b(grant.result);
}

static inline uint128_t prodigyFleetEntryKey(const ProdigyFleetMember& member) { return member.containerUUID; }
static inline uint128_t prodigyFleetEntryKey(const ProdigyFleetPairing& pairing) { return pairing.secret; }

// Changes to a keyed set: `base` 0 replaces it, otherwise removals apply
// before upserts to the set of generation `base`.
template <typename Entry>
struct ProdigyFleetDelta {
  static constexpr uint32_t limit = 1u << 20;

  uint64_t base = 0;
  uint64_t generation = 0;
  bool more = false; // the rest of this change follows: act on the set only then
  Vector<uint128_t> removals;
  Vector<Entry> upserts;
};

template <typename S, typename Entry>
static void serialize(S&& serializer, ProdigyFleetDelta<Entry>& delta)
{
  serializer.value8b(delta.base);
  serializer.value8b(delta.generation);
  serializer.value1b(delta.more);
  serializer.container(delta.removals, ProdigyFleetDelta<Entry>::limit, [](auto& nested, uint128_t& key) { nested.value16b(key); });
  serializer.container(delta.upserts, ProdigyFleetDelta<Entry>::limit, [](auto& nested, Entry& entry) { nested.object(entry); });
}

using ProdigyFleetDirectory = ProdigyFleetDelta<ProdigyFleetMember>;
using ProdigyFleetWanted = ProdigyFleetDelta<ProdigyFleetPairing>;

// The answers to one `wanted` message, in any number of parts.
struct ProdigyFleetGranted {
  uint64_t wantedGeneration = 0;
  Vector<ProdigyFleetGrant> grants;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetGranted& granted)
{
  serializer.value8b(granted.wantedGeneration);
  serializer.container(granted.grants, ProdigyFleetWanted::limit, [](auto& nested, ProdigyFleetGrant& grant) { nested.object(grant); });
}

// One side's copy of a keyed set the other side sends.
template <typename Entry>
class ProdigyFleetMirror {
public:

  uint64_t generation = 0;
  bool complete = false; // false until the last part of a change has arrived
  bytell_hash_map<uint128_t, Entry> entries;

  // Applies a message, or returns false on a protocol error and changes
  // nothing.
  bool apply(const ProdigyFleetDelta<Entry>& delta)
  {
    if (delta.generation == 0 || delta.base != (delta.base == 0 ? 0 : generation) || (delta.base != 0 && delta.generation <= delta.base) ||
        (delta.base == 0 && !delta.removals.empty())) return false;
    for (const Entry& entry : delta.upserts)
      if (prodigyFleetEntryKey(entry) == 0) return false;
    if (delta.base == 0) entries.clear();
    for (uint128_t key : delta.removals) entries.erase(key);
    for (const Entry& entry : delta.upserts) entries.insert_or_assign(prodigyFleetEntryKey(entry), entry);
    generation = delta.generation;
    complete = !delta.more;
    return true;
  }
};

// The sending side of a keyed set. The owner states the whole set it wants the
// peer to hold whenever it changes; this keeps what the peer has been sent and
// yields only the difference. Make a new one for each connection. A set too
// large for one frame goes out as several deltas in order, all but the last
// marked `more`.
template <typename Entry>
class ProdigyFleetPublisher {
public:

  explicit ProdigyFleetPublisher(uint64_t frameBytes = prodigyFleetLinkMaximumFrameBytes / 2) : frameBytes(frameBytes) {}

  uint64_t generation(void) const { return sentGeneration; }

  // Calls emit(ProdigyFleetDelta<Entry>&) for each message to send, in order:
  // at least one for the first set, none when nothing changed. Keys must be
  // unique and nonzero.
  template <typename Emit>
  void publish(const Vector<Entry>& entries, Emit&& emit)
  {
    ProdigyFleetDelta<Entry> delta = {};
    uint64_t bytes = 0;
    auto flush = [&](bool more) {
      delta.more = more;
      delta.base = sentGeneration;
      delta.generation = ++sentGeneration;
      emit(delta);
      delta = {};
      bytes = 0;
    };
    bytell_hash_set<uint128_t> kept;
    for (const Entry& entry : entries) kept.insert(prodigyFleetEntryKey(entry));
    Vector<uint128_t> gone;
    for (const auto& [key, _] : held)
      if (!kept.contains(key)) gone.push_back(key);
    for (uint128_t key : gone)
    {
      if (bytes >= frameBytes) flush(true);
      held.erase(key);
      delta.removals.push_back(key);
      bytes += sizeof(uint128_t);
    }
    for (const Entry& entry : entries)
    {
      Entry copy = entry;
      String encoded = {};
      BitseryEngine::serialize(encoded, copy);
      const uint128_t key = prodigyFleetEntryKey(entry);
      auto known = held.find(key);
      if (known != held.end() && known->second.equals(encoded)) continue;
      if (bytes != 0 && bytes + encoded.size() > frameBytes) flush(true);
      bytes += encoded.size();
      delta.upserts.push_back(entry);
      held.insert_or_assign(key, std::move(encoded));
    }
    if (bytes != 0 || sentGeneration == 0) flush(false);
  }

private:

  uint64_t frameBytes;
  uint64_t sentGeneration = 0;
  bytell_hash_map<uint128_t, String> held;
};

// Who is at the two ends, as the roster names them.
struct ProdigyFleetLinkBinding {
  uint128_t fleetUUID = 0;
  uint8_t dialerTag = 0;
  uint8_t listenerTag = 0;
  std::array<uint8_t, 32> dialerPublicKey = {};
  std::array<uint8_t, 32> listenerPublicKey = {};
  std::array<uint8_t, 32> pairSecret = {};
};

static inline bool prodigyFleetLinkBind(const ProdigyFleetRoster& roster, uint8_t localTag, uint8_t peerTag,
                                        const std::array<uint8_t, 32>& localPrivateKey, ProdigyFleetLinkBinding& binding)
{
  binding = {};
  const ProdigyFleetCluster *local = roster.find(localTag);
  const ProdigyFleetCluster *peer = roster.find(peerTag);
  std::array<uint8_t, 32> localPublic = {};
  if (local == nullptr || peer == nullptr || local == peer ||
      !prodigyManagementPublicFromPrivate(localPrivateKey.data(), localPublic.data()) || localPublic != local->publicKey ||
      !prodigyFleetPairSecret(localPrivateKey, peer->publicKey, binding.pairSecret)) return false;
  const bool dials = localTag < peerTag;
  binding.fleetUUID = roster.fleetUUID;
  binding.dialerTag = dials ? localTag : peerTag;
  binding.listenerTag = dials ? peerTag : localTag;
  binding.dialerPublicKey = dials ? local->publicKey : peer->publicKey;
  binding.listenerPublicKey = dials ? peer->publicKey : local->publicKey;
  return true;
}

static inline bool prodigyFleetLinkBegin(ProdigyAegisSession& session, const ProdigyFleetLinkBinding& binding, uint64_t timestampMs, bool dialer)
{
  constexpr char label[] = "prodigy/fleet/link/v1";
  std::array<uint8_t, 32> psk = {};
  uint8_t identity[16 + 2 + 32 + 32 + 8] = {};
  prodigyManagementPut128(identity, binding.fleetUUID);
  identity[16] = binding.dialerTag;
  identity[17] = binding.listenerTag;
  std::memcpy(identity + 18, binding.dialerPublicKey.data(), 32);
  std::memcpy(identity + 50, binding.listenerPublicKey.data(), 32);
  prodigyManagementPut64(identity + 82, timestampMs);
  String context = {};
  bool ok = prodigyFleetDerive(binding.pairSecret, label, sizeof(label), identity, 82, psk.data(), psk.size()) &&
            context.reserve(sizeof(label) + sizeof(identity));
  if (ok)
  {
    context.append(reinterpret_cast<const uint8_t *>(label), sizeof(label));
    context.append(identity, sizeof(identity));
    ok = session.begin(psk.data(), context, dialer);
  }
  OPENSSL_cleanse(psk.data(), psk.size());
  return ok;
}

// Dialer: the first message.
static inline bool prodigyFleetLinkClientHello(ProdigyAegisSession& session, const ProdigyFleetLinkBinding& binding, uint64_t nowMs,
                                               std::array<uint8_t, prodigyFleetLinkHelloBytes>& hello)
{
  hello.fill(0);
  std::array<uint8_t, PRODIGY_NOISE_HANDSHAKE_BYTES> first = {};
  if (!prodigyFleetLinkBegin(session, binding, nowMs, true) || !session.writeHandshake(first)) return false;
  std::memcpy(hello.data(), prodigyFleetLinkMagic, 4);
  hello[4] = prodigyFleetLinkVersion;
  hello[5] = binding.dialerTag;
  hello[6] = binding.listenerTag;
  prodigyManagementPut64(hello.data() + 8, nowMs);
  std::memcpy(hello.data() + 16, first.data(), first.size());
  return true;
}

// Listener: the tag a first message claims, or 0 when it is malformed, stale
// or not for this cluster. Costs no key work.
static inline uint8_t prodigyFleetLinkClaimedTag(const uint8_t *hello, uint32_t size, uint8_t localTag, uint64_t nowMs)
{
  if (hello == nullptr || size != prodigyFleetLinkHelloBytes || std::memcmp(hello, prodigyFleetLinkMagic, 4) != 0 ||
      hello[4] != prodigyFleetLinkVersion || hello[7] != 0 || hello[6] != localTag || hello[5] >= localTag) return 0;
  const uint64_t timestampMs = prodigyManagementGet64(hello + 8);
  const uint64_t distance = timestampMs > nowMs ? timestampMs - nowMs : nowMs - timestampMs;
  return distance > uint64_t(prodigyManagementHelloFreshnessMs) ? 0 : hello[5];
}

// Listener: authenticates the first message and writes the reply. The caller
// has bound the claimed tag.
static inline bool prodigyFleetLinkServerAccept(ProdigyAegisSession& session, const ProdigyFleetLinkBinding& binding, const uint8_t *hello,
                                                uint32_t size, uint64_t nowMs, std::array<uint8_t, PRODIGY_NOISE_HANDSHAKE_BYTES>& reply)
{
  reply.fill(0);
  if (binding.dialerTag == 0 || prodigyFleetLinkClaimedTag(hello, size, binding.listenerTag, nowMs) != binding.dialerTag) return false;
  return prodigyFleetLinkBegin(session, binding, prodigyManagementGet64(hello + 8), false) &&
         session.readHandshake(hello + 16, PRODIGY_NOISE_HANDSHAKE_BYTES) && session.writeHandshake(reply) && session.handshakeComplete();
}

static inline void prodigyFleetWriteQuery(uint8_t fromTag, uint8_t toTag, uint64_t rosterGeneration,
                                          std::array<uint8_t, prodigyFleetQueryBytes>& query)
{
  query.fill(0);
  std::memcpy(query.data(), prodigyFleetQueryMagic, 4);
  query[4] = prodigyFleetLinkVersion;
  query[5] = fromTag;
  query[6] = toTag;
  prodigyManagementPut64(query.data() + 8, rosterGeneration);
}

// The asking tag, or 0 when the query is malformed or not for this cluster.
static inline uint8_t prodigyFleetReadQuery(const uint8_t *query, uint32_t size, uint8_t localTag, uint64_t& rosterGeneration)
{
  rosterGeneration = 0;
  if (query == nullptr || size != prodigyFleetQueryBytes || std::memcmp(query, prodigyFleetQueryMagic, 4) != 0 ||
      query[4] != prodigyFleetLinkVersion || query[6] != localTag || query[7] != 0 || query[5] == localTag) return 0;
  rosterGeneration = prodigyManagementGet64(query + 8);
  return query[5];
}
