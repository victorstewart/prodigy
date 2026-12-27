#pragma once

// What the clusters of a fleet run, and how a release spreads through them
// without Mothership.
//
// Mothership writes one entry for each application's release, one for its API
// credentials and one for its TLS authority. Each has a generation and is
// signed with the fleet key, so a cluster can pass an entry on but never make
// one. Every Brain keeps the newest it has seen (the catalogue), and clusters
// trade what the other lacks whenever their link is up. A cluster that was away
// therefore catches up from any other one, whether or not Mothership is there.
//
// An entry's generation is the release's identity in the fleet. Version IDs stay
// a cluster's own: it reserves one when it applies the entry, as it does for
// any other release.
//
// Secrets. A credential or authority entry goes only to clusters in the scope of
// the application's release. A cluster without that release cannot tell who
// those are and passes nothing on.
//
// Order. prodigyFleetReleaseTurn below decides, from what each cluster says of
// itself, when this one may start. Nobody coordinates, and a cluster that is out
// of reach is passed over. A cluster that leaves an application's scope stops it
// last (prodigyFleetMayLeave), once those that stay run it and have its writes.

#include <algorithm>
#include <map>
#include <memory>

#include <prodigy/fleet.link.h>

enum class ProdigyFleetEntryKind : uint8_t {
  release = 1,     // ProdigyFleetRelease
  credentials = 2, // ProdigyFleetCredentials
  authority = 3    // ProdigyFleetAuthority
};

static inline bool prodigyFleetEntryKindValid(ProdigyFleetEntryKind kind)
{
  return kind >= ProdigyFleetEntryKind::release && kind <= ProdigyFleetEntryKind::authority;
}

// The signed bytes of an entry.
struct ProdigyFleetEntry {
  // To raise it: "Formats that clusters of a fleet share" in AGENTS.md.
  static constexpr uint32_t currentVersion = 1;
  static constexpr uint32_t maximumPayloadBytes = 2u << 20;

  uint32_t version = currentVersion;
  uint128_t fleetUUID = 0;
  ProdigyFleetEntryKind kind = ProdigyFleetEntryKind::release;
  uint16_t applicationID = 0;
  uint64_t generation = 0;
  String payload;

  uint32_t key(void) const
  {
    return (uint32_t(kind) << 16) | applicationID;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetEntry& entry)
{
  serializer.value4b(entry.version);
  serializer.value16b(entry.fleetUUID);
  serializer.value1b(entry.kind);
  serializer.value2b(entry.applicationID);
  serializer.value8b(entry.generation);
  serializer.text1b(entry.payload, ProdigyFleetEntry::maximumPayloadBytes);
}

struct ProdigySignedFleetEntry {
  static constexpr uint32_t maximumBytes = ProdigyFleetEntry::maximumPayloadBytes + 64;

  String bytes;
  std::array<uint8_t, 64> signature = {};
};

template <typename S>
static void serialize(S&& serializer, ProdigySignedFleetEntry& entry)
{
  serializer.text1b(entry.bytes, ProdigySignedFleetEntry::maximumBytes);
  for (uint8_t& byte : entry.signature) serializer.value1b(byte);
}

struct ProdigyFleetRelease {
  String applicationName;
  // True once the application is withdrawn from the whole fleet: every cluster
  // that runs it stops it. The rest is then empty.
  bool withdrawn = false;
  // As it was submitted, with every name resolved to its fleet-wide ID and no
  // version ID or image identity.
  DeploymentPlan plan;
  String artifactSHA256;
  uint64_t artifactBytes = 0;
  // The first release of this image and plan. A later one that names it changes
  // only the clusters, so one that already runs it has nothing to do.
  uint64_t contentGeneration = 0;
  // The credentials and the authority it was written with: a cluster has at
  // least these before it starts.
  uint64_t credentialsGeneration = 0;
  uint64_t authorityGeneration = 0;
  // How many clusters it is to run in, when the plan asks for a number. The
  // scope has fewer while no other one has room.
  uint8_t clusterCount = 0;
  // Its data may be lost with a cluster that leaves the scope. Without this, a
  // cluster keeps data that no other one has.
  bool discardsData = false;
  // The clusters Mothership listed first to last. One that is not listed, such
  // as one that joined later, comes after them by tag.
  Vector<uint8_t> order;
  // Clusters outside the scope that may still run an earlier release, ascending.
  // They go on replicating with the scope until they have stopped it.
  Vector<uint8_t> leaving;

  bool runsIn(uint8_t tag) const
  {
    return !withdrawn && plan.fleet.includes(tag);
  }

  bool leaves(uint8_t tag) const
  {
    return std::binary_search(leaving.begin(), leaving.end(), tag);
  }

  // Whether cluster `tag` may hold the application's secrets and, when it
  // replicates, pair with the clusters of the scope.
  bool sharedWith(uint8_t tag) const
  {
    return runsIn(tag) || leaves(tag);
  }

  bool replicatesWith(uint8_t tag) const
  {
    return !withdrawn && plan.fleet.replicate && sharedWith(tag);
  }

  bool before(uint8_t first, uint8_t second) const
  {
    auto rank = [&](uint8_t tag) {
      for (uint32_t index = 0; index < order.size(); ++index)
        if (order[index] == tag) return index;
      return uint32_t(256) + tag;
    };
    return rank(first) < rank(second);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetRelease& release)
{
  serializer.text1b(release.applicationName, 256);
  serializer.value1b(release.withdrawn);
  serializer.container1b(release.leaving, UINT8_MAX);
  if (release.withdrawn) return;
  serializer.object(release.plan);
  serializer.text1b(release.artifactSHA256, 64);
  serializer.value8b(release.artifactBytes);
  serializer.value8b(release.contentGeneration);
  serializer.value8b(release.credentialsGeneration);
  serializer.value8b(release.authorityGeneration);
  serializer.value1b(release.clusterCount);
  serializer.value1b(release.discardsData);
  serializer.container1b(release.order, UINT8_MAX);
}

// Every current credential of the application. One that is missing here is
// removed. The replaced generation is each cluster's own to keep, as it is for
// any other rotation, and covers the time until all of them have the new one.
struct ProdigyFleetCredentials {
  static constexpr uint32_t limit = 1024;

  Vector<ApiCredential> credentials;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetCredentials& credentials)
{
  serializer.container(credentials.credentials, ProdigyFleetCredentials::limit,
                       [](auto& nested, ApiCredential& credential) { nested.object(credential); });
}

// The authority that signs the application's certificates in every cluster.
struct ProdigyFleetAuthority {
  uint8_t scheme = 0; // CryptoScheme
  String rootCertPem;
  String rootKeyPem;
  String intermediateCertPem;
  String intermediateKeyPem;
  uint32_t defaultLeafValidityDays = 15;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetAuthority& authority)
{
  serializer.value1b(authority.scheme);
  serializer.text1b(authority.rootCertPem, 256 * 1024);
  serializer.text1b(authority.rootKeyPem, 256 * 1024);
  serializer.text1b(authority.intermediateCertPem, 256 * 1024);
  serializer.text1b(authority.intermediateKeyPem, 256 * 1024);
  serializer.value4b(authority.defaultLeafValidityDays);
}

static constexpr char prodigyFleetEntryDomain[] = "prodigy/fleet/entry/v1";

template <typename Payload>
static bool prodigySignFleetEntry(uint128_t fleetUUID, ProdigyFleetEntryKind kind, uint16_t applicationID, uint64_t generation, Payload& payload,
                                  const std::array<uint8_t, 32>& signingKey, ProdigySignedFleetEntry& output)
{
  output = {};
  ProdigyFleetEntry entry = {};
  entry.fleetUUID = fleetUUID;
  entry.kind = kind;
  entry.applicationID = applicationID;
  entry.generation = generation;
  BitseryEngine::serialize(entry.payload, payload);
  if (fleetUUID == 0 || applicationID == 0 || generation == 0 || entry.payload.empty() ||
      entry.payload.size() > ProdigyFleetEntry::maximumPayloadBytes) return false;
  BitseryEngine::serialize(output.bytes, entry);
  const bool ok = prodigyFleetSign(prodigyFleetEntryDomain, output.bytes, signingKey, output.signature);
  if (!ok) output = {};
  return ok;
}

// Reads an entry that Mothership signed for this fleet. The payload is checked
// where it is used.
static inline bool prodigyVerifyFleetEntry(const ProdigySignedFleetEntry& input, uint128_t fleetUUID,
                                           const std::array<uint8_t, 32>& fleetPublicKey, ProdigyFleetEntry& entry)
{
  entry = {};
  const bool authentic = input.bytes.size() <= ProdigySignedFleetEntry::maximumBytes &&
                         prodigyFleetVerify(prodigyFleetEntryDomain, input.bytes, fleetPublicKey, input.signature);
  if (authentic && BitseryEngine::deserializeSafe(input.bytes, entry) && entry.version == ProdigyFleetEntry::currentVersion &&
      entry.fleetUUID == fleetUUID && fleetUUID != 0 && prodigyFleetEntryKindValid(entry.kind) && entry.applicationID != 0 &&
      entry.generation != 0 && !entry.payload.empty()) return true;
  entry = {};
  return false;
}

template <typename Payload>
static bool prodigyReadFleetEntry(const ProdigyFleetEntry& entry, Payload& payload)
{
  payload = {};
  return BitseryEngine::deserializeSafe(entry.payload, payload);
}

static inline bool prodigyFleetReleaseValid(const ProdigyFleetRelease& release, uint16_t applicationID, uint64_t generation,
                                            String *failure = nullptr)
{
  auto fail = [&](const char *reason) {
    if (failure != nullptr) failure->assign(reason);
    return false;
  };
  if (release.applicationName.empty()) return fail("the fleet release has no application name");
  for (uint32_t index = 0; index < release.leaving.size(); ++index)
  {
    const uint8_t tag = release.leaving[index];
    if (tag == 0 || (index != 0 && tag <= release.leaving[index - 1])) return fail("the fleet release lists its leaving clusters out of order");
    if (release.runsIn(tag)) return fail("the fleet release lists a cluster of its scope as leaving");
  }
  if (release.withdrawn) return true;
  if (release.plan.config.applicationID != applicationID) return fail("the fleet release is of another application");
  if (release.plan.config.versionID != 0) return fail("the fleet release names a version ID, which each cluster assigns");
  if (release.plan.fleet.scope == DeploymentFleetScope::cluster || !release.plan.fleet.valid())
    return fail("the fleet release has no valid choice of clusters");
  if (!prodigyIsSHA256HexDigest(release.artifactSHA256) || release.artifactBytes == 0) return fail("the fleet release names no container image");
  if (release.contentGeneration == 0 || release.contentGeneration > generation) return fail("the fleet release does not say since when its content is the same");
  if (release.plan.fleet.replicate && !release.plan.isStateful) return fail("only a stateful application replicates between clusters");
  for (uint32_t index = 0; index < release.order.size(); ++index)
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (release.order[earlier] == release.order[index]) return fail("the fleet release lists a cluster twice");
  return true;
}

// Which generation of an entry a cluster holds.
struct ProdigyFleetEntryVersion {
  uint32_t key = 0;
  uint64_t generation = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetEntryVersion& version)
{
  serializer.value4b(version.key);
  serializer.value8b(version.generation);
}

enum class ProdigyFleetReleaseState : uint8_t {
  waiting = 1,   // knows the release; it is not this cluster's turn
  fetching = 2,  // copying the container image from another cluster
  rolling = 3,   // admitted here and not finished
  healthy = 4,   // finished: this cluster runs it
  unhealthy = 5, // failed here, and starts in no other cluster
  refused = 6,   // this cluster has no room or cannot run it; it tries again by itself and holds up nobody
  leaving = 7,   // stops the application, which no longer belongs here, once the others have its last writes
  stopping = 8   // is stopping it, from which there is no way back: it ends here even if the release comes to include it again
};

static inline const char *prodigyFleetReleaseStateName(ProdigyFleetReleaseState state)
{
  switch (state)
  {
    case ProdigyFleetReleaseState::waiting: return "waiting";
    case ProdigyFleetReleaseState::fetching: return "fetching";
    case ProdigyFleetReleaseState::rolling: return "rolling";
    case ProdigyFleetReleaseState::healthy: return "healthy";
    case ProdigyFleetReleaseState::unhealthy: return "unhealthy";
    case ProdigyFleetReleaseState::refused: return "refused";
    case ProdigyFleetReleaseState::leaving: return "leaving";
    case ProdigyFleetReleaseState::stopping: return "stopping";
  }
  return "unknown";
}

// What one cluster says of one application. Only that cluster ever writes it.
struct ProdigyFleetReleaseProgress {
  static constexpr uint32_t detailLimit = 1024;

  uint16_t applicationID = 0;
  uint64_t generation = 0; // the release it is working on or has finished
  ProdigyFleetReleaseState state = ProdigyFleetReleaseState::waiting;
  uint64_t runningGeneration = 0;     // the last one that finished here, or 0 when it runs none
  uint64_t credentialsGeneration = 0; // applied here
  uint64_t authorityGeneration = 0;   // applied here
  uint64_t deploymentID = 0;          // this cluster's own, of `generation` once admitted
  String detail;

  bool operator==(const ProdigyFleetReleaseProgress& other) const
  {
    return applicationID == other.applicationID && generation == other.generation && state == other.state &&
           runningGeneration == other.runningGeneration && credentialsGeneration == other.credentialsGeneration &&
           authorityGeneration == other.authorityGeneration && deploymentID == other.deploymentID && detail.equals(other.detail);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetReleaseProgress& progress)
{
  serializer.value2b(progress.applicationID);
  serializer.value8b(progress.generation);
  serializer.value1b(progress.state);
  serializer.value8b(progress.runningGeneration);
  serializer.value8b(progress.credentialsGeneration);
  serializer.value8b(progress.authorityGeneration);
  serializer.value8b(progress.deploymentID);
  serializer.text1b(progress.detail, ProdigyFleetReleaseProgress::detailLimit);
}

static constexpr uint32_t prodigyFleetCatalogueLimit = 3u * 4096;

// Fleet link messages (ProdigyFleetTopic).

// catalogueHave: every entry the sender holds. Sent when the link comes up and
// after a change. The receiver answers with the entries that are newer in its
// own catalogue, and with a catalogueHave of its own when the sender has newer
// ones.
struct ProdigyFleetCatalogueHave {
  Vector<ProdigyFleetEntryVersion> versions;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetCatalogueHave& have)
{
  serializer.container(have.versions, prodigyFleetCatalogueLimit, [](auto& nested, ProdigyFleetEntryVersion& version) { nested.object(version); });
}

// catalogueEntries: in any number of messages, each within the link's frame.
struct ProdigyFleetCatalogueEntries {
  static constexpr uint32_t softBytes = 4u << 20;

  Vector<ProdigySignedFleetEntry> entries;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetCatalogueEntries& entries)
{
  serializer.container(entries.entries, prodigyFleetCatalogueLimit, [](auto& nested, ProdigySignedFleetEntry& entry) { nested.object(entry); });
}

// releaseProgress: ProdigyFleetDelta<ProdigyFleetReleaseProgress>, what the
// sender says of itself.
static inline uint128_t prodigyFleetEntryKey(const ProdigyFleetReleaseProgress& progress)
{
  return progress.applicationID;
}

// artifactRequest and artifactChunk: one part of a container image, by digest.
// A cluster asks for one part at a time, so control frames never wait behind an
// image. A chunk without bytes says that the sender does not hold the image.
struct ProdigyFleetArtifactRequest {
  String sha256;
  uint64_t offset = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetArtifactRequest& request)
{
  serializer.text1b(request.sha256, 64);
  serializer.value8b(request.offset);
}

struct ProdigyFleetArtifactChunk {
  static constexpr uint32_t maximumBytes = 1u << 20;

  String sha256;
  uint64_t offset = 0;
  String bytes;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetArtifactChunk& chunk)
{
  serializer.text1b(chunk.sha256, 64);
  serializer.value8b(chunk.offset);
  serializer.text1b(chunk.bytes, ProdigyFleetArtifactChunk::maximumBytes);
}

// What this cluster knows of another when it decides whether to start.
struct ProdigyFleetPeerRelease {
  uint8_t tag = 0;
  bool reachable = false;
  int64_t unreachableForMs = 0;
  // How long this cluster has waited for that one, for this release.
  int64_t waitedForMs = 0;
  // The peer's own words on this application, the last heard if it is out of reach.
  bool known = false;
  ProdigyFleetReleaseProgress progress;
};

enum class ProdigyFleetTurn : uint8_t {
  start = 1,
  wait = 2,
  stop = 3 // the release failed in another cluster
};

// A link that has just broken usually comes back at once, so a cluster is only
// passed over after this long.
static constexpr int64_t prodigyFleetPassOverMs = 60'000;

// Nor may one that can be reached hold up the others for ever, whatever keeps it
// from finishing. Silence passes the turn on after this long; only the word
// `unhealthy` stops a release.
static constexpr int64_t prodigyFleetMaximumWaitMs = 30 * 60'000;

static inline bool prodigyFleetPassedOver(const ProdigyFleetPeerRelease& peer)
{
  return (!peer.reachable && peer.unreachableForMs >= prodigyFleetPassOverMs) || peer.waitedForMs >= prodigyFleetMaximumWaitMs;
}

// Whether cluster `localTag`, in the release's scope, may start `generation`
// now. `blocker` names the cluster that stopped the release, or the first one in
// the order that it waits for.
static inline ProdigyFleetTurn prodigyFleetReleaseTurn(const ProdigyFleetRelease& release, uint64_t generation, uint8_t localTag,
                                                       const Vector<ProdigyFleetPeerRelease>& peers, uint8_t& blocker)
{
  blocker = 0;
  for (const ProdigyFleetPeerRelease& peer : peers)
  {
    if (peer.tag == localTag || !release.runsIn(peer.tag)) continue;
    const bool same = peer.known && peer.progress.generation == generation;
    // Also from a cluster that is out of reach now: a release known to be bad
    // stays stopped until a newer one replaces it.
    if (same && peer.progress.state == ProdigyFleetReleaseState::unhealthy)
    {
      blocker = peer.tag;
      return ProdigyFleetTurn::stop;
    }
    if (prodigyFleetPassedOver(peer) || !release.before(peer.tag, localTag) ||
        (same && (peer.progress.state == ProdigyFleetReleaseState::healthy || peer.progress.state == ProdigyFleetReleaseState::refused))) continue;
    if (blocker == 0 || release.before(peer.tag, blocker)) blocker = peer.tag;
  }
  return blocker == 0 ? ProdigyFleetTurn::start : ProdigyFleetTurn::wait;
}

// Whether a cluster outside the scope may stop the application, as far as the
// rollout goes: at least one cluster of the scope that can be reached runs the
// release, and every other one runs it or is passed over. Without this,
// narrowing a scope to a cluster that never got its copy would destroy the only
// one. `blocker` names the first one waited for, or is 0 when no cluster of the
// scope can be reached.
static inline bool prodigyFleetMayLeave(const ProdigyFleetRelease& release, uint64_t generation, uint8_t localTag,
                                        const Vector<ProdigyFleetPeerRelease>& peers, uint8_t& blocker)
{
  blocker = 0;
  if (release.withdrawn) return true;
  bool taken = false;
  for (const ProdigyFleetPeerRelease& peer : peers)
  {
    if (peer.tag == localTag || !release.runsIn(peer.tag)) continue;
    if (peer.known && peer.progress.runningGeneration == generation) taken = taken || peer.reachable;
    else if (!prodigyFleetPassedOver(peer) && (blocker == 0 || release.before(peer.tag, blocker))) blocker = peer.tag;
  }
  return taken && blocker == 0;
}

// MothershipTopic::publishFleetRelease: new entries, and the container image of
// a release unless the cluster is to copy it from another one. The cluster
// answers once a majority of its Brains hold them.
struct ProdigyFleetPublish {
  Vector<ProdigySignedFleetEntry> entries;
  String artifact;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetPublish& request)
{
  serializer.container(request.entries, prodigyFleetCatalogueLimit, [](auto& nested, ProdigySignedFleetEntry& entry) { nested.object(entry); });
  serializer.text1b(request.artifact, UINT32_MAX);
}

struct ProdigyFleetPublishReply {
  bool success = false;
  String failure;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetPublishReply& reply)
{
  serializer.value1b(reply.success);
  serializer.text1b(reply.failure, 1024);
}

// MothershipTopic::pullFleetReleases: this cluster's catalogue and what it knows
// of every cluster's progress.
struct ProdigyFleetPull {
  uint16_t applicationID = 0; // or 0 for all
  bool includeEntries = false;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetPull& request)
{
  serializer.value2b(request.applicationID);
  serializer.value1b(request.includeEntries);
}

struct ProdigyFleetClusterReleases {
  uint8_t tag = 0;
  bool reachable = false; // from the cluster that answers, which is reachable itself
  Vector<ProdigyFleetReleaseProgress> applications;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetClusterReleases& cluster)
{
  serializer.value1b(cluster.tag);
  serializer.value1b(cluster.reachable);
  serializer.container(cluster.applications, prodigyFleetCatalogueLimit,
                       [](auto& nested, ProdigyFleetReleaseProgress& progress) { nested.object(progress); });
}

struct ProdigyFleetPullReply {
  bool success = false;
  String failure;
  uint8_t tag = 0;
  uint64_t rosterGeneration = 0;
  Vector<ProdigyFleetEntryVersion> versions;
  Vector<ProdigySignedFleetEntry> entries;
  Vector<ProdigyFleetClusterReleases> clusters; // this one first
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetPullReply& reply)
{
  serializer.value1b(reply.success);
  serializer.text1b(reply.failure, 1024);
  serializer.value1b(reply.tag);
  serializer.value8b(reply.rosterGeneration);
  serializer.container(reply.versions, prodigyFleetCatalogueLimit, [](auto& nested, ProdigyFleetEntryVersion& version) { nested.object(version); });
  serializer.container(reply.entries, prodigyFleetCatalogueLimit, [](auto& nested, ProdigySignedFleetEntry& entry) { nested.object(entry); });
  serializer.container(reply.clusters, UINT8_MAX, [](auto& nested, ProdigyFleetClusterReleases& cluster) { nested.object(cluster); });
}

// The entries one Brain or Mothership holds, newest of each key. The same merge
// serves the link, a cluster's own Brains and a cluster's store.
class ProdigyFleetCatalogue {
public:

  struct Held {
    ProdigySignedFleetEntry sealed;
    ProdigyFleetEntry entry;
    std::shared_ptr<const ProdigyFleetRelease> release; // of a release entry
  };

  // Shared, so that work on an entry goes on when a newer one replaces it.
  using Shared = std::shared_ptr<const Held>;

  std::map<uint32_t, Shared> entries;

  Shared find(ProdigyFleetEntryKind kind, uint16_t applicationID) const
  {
    auto it = entries.find((uint32_t(kind) << 16) | applicationID);
    return it == entries.end() ? nullptr : it->second;
  }

  const ProdigyFleetRelease *release(uint16_t applicationID) const
  {
    const Shared held = find(ProdigyFleetEntryKind::release, applicationID);
    return held == nullptr ? nullptr : held->release.get();
  }

  uint64_t generation(ProdigyFleetEntryKind kind, uint16_t applicationID) const
  {
    const Shared held = find(kind, applicationID);
    return held == nullptr ? 0 : held->entry.generation;
  }

  // Takes an entry that is authentic, readable and newer than the one held.
  // Returns whether it changed anything.
  bool take(const ProdigySignedFleetEntry& sealed, uint128_t fleetUUID, const std::array<uint8_t, 32>& fleetPublicKey, String *failure = nullptr)
  {
    if (failure != nullptr) failure->clear();
    auto fail = [&](const char *reason) {
      if (failure != nullptr) failure->assign(reason);
      return false;
    };
    auto taken = std::make_shared<Held>();
    Held& held = *taken;
    if (!prodigyVerifyFleetEntry(sealed, fleetUUID, fleetPublicKey, held.entry)) return fail("the fleet entry is not signed by this fleet's Mothership");
    auto current = entries.find(held.entry.key());
    if (current != entries.end() && current->second->entry.generation >= held.entry.generation) return false;
    if (current == entries.end() && entries.size() >= prodigyFleetCatalogueLimit) return fail("the fleet catalogue is full");
    if (held.entry.kind == ProdigyFleetEntryKind::release)
    {
      auto release = std::make_shared<ProdigyFleetRelease>();
      String reason = {};
      if (!prodigyReadFleetEntry(held.entry, *release)) return fail("the fleet release could not be read");
      if (!prodigyFleetReleaseValid(*release, held.entry.applicationID, held.entry.generation, &reason))
      {
        if (failure != nullptr) *failure = reason;
        return false;
      }
      held.release = std::move(release);
    }
    held.sealed = sealed;
    entries.insert_or_assign(held.entry.key(), std::move(taken));
    return true;
  }

  // Whether cluster `tag` may hold this entry. A release names no secret and
  // goes to every cluster, so that any of them can pass it on.
  bool shareable(const ProdigyFleetEntry& entry, uint8_t tag) const
  {
    if (entry.kind == ProdigyFleetEntryKind::release) return true;
    const ProdigyFleetRelease *held = release(entry.applicationID);
    return held != nullptr && held->sharedWith(tag);
  }

  void versions(Vector<ProdigyFleetEntryVersion>& output) const
  {
    output.clear();
    for (const auto& [key, held] : entries) output.push_back(ProdigyFleetEntryVersion {key, held->entry.generation});
  }

  // What a cluster that holds `have` lacks and may be given.
  void missing(const Vector<ProdigyFleetEntryVersion>& have, uint8_t tag, Vector<ProdigySignedFleetEntry>& output) const
  {
    output.clear();
    std::map<uint32_t, uint64_t> theirs;
    for (const ProdigyFleetEntryVersion& version : have) theirs[version.key] = version.generation;
    for (const auto& [key, held] : entries)
    {
      auto it = theirs.find(key);
      if ((it == theirs.end() || it->second < held->entry.generation) && shareable(held->entry, tag)) output.push_back(held->sealed);
    }
  }

  // Forgets an application's secrets, once it has left this cluster.
  bool forgetSecrets(uint16_t applicationID)
  {
    bool forgot = false;
    for (ProdigyFleetEntryKind kind : {ProdigyFleetEntryKind::credentials, ProdigyFleetEntryKind::authority})
      forgot = entries.erase((uint32_t(kind) << 16) | applicationID) != 0 || forgot;
    return forgot;
  }
};
