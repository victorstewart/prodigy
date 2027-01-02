#pragma once

// The client addresses that every serving cluster of a fleet shares, and the
// rule by which each cluster alone decides whether to advertise them.
//
// Addresses. The shared slice (tag 0 of the fleet's /40) and the shared IPv4
// prefix are ExternalSubnetUsage::fleetShared entries that every Brain derives
// from the roster under the fixed UUIDs below, so one deployment plan names
// them alike everywhere. A wormhole that asks for no particular address gets
// one computed from its application ID, which the fleet reserves once for
// all, so every cluster arrives at the same address without asking another. An
// application may ask for up to 16 of them, told apart by an index that the
// UUID in the plan carries.
//
// Advertising. ProdigyFleetClientControl holds one cluster's view and is fed
// by the Brain. A cluster advertises while the roster says it serves, some
// machine of it can announce, an application here answers at a shared address,
// and it is ready: all of those applications are healthy and no serving peer
// in reach still holds writes this cluster lacks. A cluster that is not ready
// nevertheless advertises when no peer in reach is ready and advertising: a
// partial or older answer beats none. So nothing ever waits for a missing
// cluster, and two clusters in trouble cannot both step aside for long.
//
// Peers exchange ProdigyFleetClientReport over the fleet link
// (ProdigyFleetTopic::clients). A report is a fact the receiver may use, never
// a vote. Losing the link, or a peer too old to send one, only removes facts.

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>

#include <prodigy/fleet.container.wire.h>
#include <prodigy/fleet.h>
#include <prodigy/fleet.quic.keys.h>
#include <prodigy/fleet.shared.uuid.h>

static inline DistributableExternalSubnet prodigyFleetSharedSubnet(const IPPrefix& prefix)
{
  DistributableExternalSubnet subnet = {};
  subnet.uuid = prefix.network.is6 ? prodigyFleetSharedIPv6UUID : prodigyFleetSharedIPv4UUID;
  subnet.name.assign(prefix.network.is6 ? "fleet-shared-ipv6" : "fleet-shared-ipv4");
  subnet.kind = RoutablePrefixKind::BGP;
  subnet.subnet = prefix;
  subnet.routing = ExternalSubnetRouting::switchboardBGP;
  subnet.usage = ExternalSubnetUsage::fleetShared;
  subnet.ingressScope = RoutableIngressScope::switchboardFleet;
  return subnet;
}

static inline DistributableExternalSubnet prodigyFleetOwnSubnetEntry(const IPPrefix& prefix)
{
  DistributableExternalSubnet subnet = prodigyFleetSharedSubnet(prefix);
  subnet.uuid = prodigyFleetOwnIPv6UUID;
  subnet.name.assign("fleet-own-ipv6"_ctv);
  subnet.usage = ExternalSubnetUsage::fleetOwn;
  return subnet;
}

// The shared client prefixes of a fleet: its tag 0 slice, and its IPv4 prefix
// if it has one.
static inline void prodigyFleetSharedPrefixes(const ProdigyFleetRoster& roster, Vector<IPPrefix>& prefixes)
{
  prefixes.clear();
  IPPrefix slice = {};
  if (prodigyFleetSlice(roster.aggregate, 0, slice)) prefixes.push_back(slice);
  if (roster.sharedIPv4.cidr != 0) prefixes.push_back(roster.sharedIPv4);
}

static constexpr auto prodigyFleetSharedAddressNeedsEveryCluster = "a wormhole at a shared fleet address requires a deployment to every cluster"_ctv;

// Whether clients reach the application at an address that every cluster has.
static inline bool prodigyFleetPlanUsesSharedAddress(const DeploymentPlan& plan, const ProdigyFleetRoster& roster)
{
  Vector<IPPrefix> prefixes;
  prodigyFleetSharedPrefixes(roster, prefixes);
  for (const Wormhole& wormhole : plan.wormholes)
  {
    if (wormhole.source == ExternalAddressSource::registeredRoutablePrefix)
    {
      if (prodigyFleetSharedPrefixUUID(wormhole.routablePrefixUUID)) return true;
      continue;
    }
    for (const IPPrefix& prefix : prefixes)
      if (prefix.network.is6 == wormhole.externalAddress.is6 && prefix.containsAddress(wormhole.externalAddress)) return true;
  }
  return false;
}

// Brings the fleet entries of a cluster's routable prefixes in step with the
// roster; null for a cluster in no fleet. Returns whether `subnets` changed.
//
// `leased` says whether an address of an entry is in use. An entry in use stays
// when it leaves the roster, and no machine announces it then. A prefix that
// the cluster itself registered before it joined becomes the shared one, with
// its UUID, so that the addresses in use there stay as they are.
//
// `usable` tells whether at least one shared prefix is in place, and `problem`
// what keeps one out.
template <typename Leased>
static inline bool prodigyReconcileFleetSharedSubnets(const ProdigyFleetRoster *roster, Vector<DistributableExternalSubnet>& subnets,
                                                      Leased&& leased, bool& usable, String& problem, uint8_t tag = 0)
{
  usable = false;
  problem.clear();
  Vector<IPPrefix> wanted;
  if (roster) prodigyFleetSharedPrefixes(*roster, wanted);
  IPPrefix own = {};
  const bool wantOwn = roster && prodigyFleetOwnSubnet(roster->aggregate, tag, own);
  bool haveOwn = false;
  bool changed = false;
  for (auto it = subnets.begin(); it != subnets.end();)
  {
    bool stays = true;
    if (it->usage == ExternalSubnetUsage::fleetOwn)
    {
      stays = (wantOwn && it->subnet.equals(own)) || leased(it->uuid);
      haveOwn = haveOwn || stays;
    }
    else if (it->usage == ExternalSubnetUsage::fleetShared)
      stays = leased(it->uuid) || std::any_of(wanted.begin(), wanted.end(), [&](const IPPrefix& prefix) { return prefix.equals(it->subnet); });
    changed = changed || !stays;
    it = stays ? it + 1 : subnets.erase(it);
  }
  for (const IPPrefix& prefix : wanted)
  {
    DistributableExternalSubnet shared = prodigyFleetSharedSubnet(prefix);
    DistributableExternalSubnet *same = nullptr;
    const DistributableExternalSubnet *other = nullptr;
    for (DistributableExternalSubnet& existing : subnets)
    {
      if (existing.usage == ExternalSubnetUsage::fleetOwn) continue;
      if (existing.subnet.equals(prefix)) same = &existing;
      else if (existing.uuid == shared.uuid || existing.name.equals(shared.name) || ipPrefixesOverlap(existing.subnet, prefix)) other = &existing;
    }
    if (other == nullptr && same != nullptr && same->usage != ExternalSubnetUsage::fleetShared)
    {
      if (same->usage == ExternalSubnetUsage::wormholes && same->kind == RoutablePrefixKind::BGP &&
          same->routing == ExternalSubnetRouting::switchboardBGP && same->ingressScope == RoutableIngressScope::switchboardFleet &&
          same->machineUUID == 0)
      {
        same->usage = ExternalSubnetUsage::fleetShared;
        changed = true;
      }
      else other = same;
    }
    if (other != nullptr)
    {
      problem.snprintf<"the registered routable prefix '{}' is in the way of the fleet's shared {} prefix; unregister it"_ctv>(
          other->name, String(prefix.network.is6 ? "IPv6" : "IPv4"));
      continue;
    }
    if (same == nullptr)
    {
      subnets.push_back(std::move(shared));
      changed = true;
    }
    usable = true;
  }
  // This entry lies inside the advertised slice. It does not make a shared
  // prefix usable and it can overlap an operator's prefix.
  if (wantOwn && !haveOwn)
  {
    subnets.push_back(prodigyFleetOwnSubnetEntry(own));
    changed = true;
  }
  return changed;
}

// What one machine announces to an established upstream BGP peer, on
// NeuronTopic::fleetAnnouncing. Whole each time.
struct ProdigyFleetAnnouncing {
  bool slice = false;
  Vector<IPPrefix> sharedPrefixes;

  bool valid(void) const
  {
    for (const IPPrefix& prefix : sharedPrefixes)
      if (prefix.cidr == 0 || prefix.cidr > (prefix.network.is6 ? 128 : 32) || !prefix.equals(prefix.canonicalized())) return false;
    return true;
  }

  bool operator==(const ProdigyFleetAnnouncing& other) const
  {
    return slice == other.slice &&
           std::equal(sharedPrefixes.begin(), sharedPrefixes.end(), other.sharedPrefixes.begin(), other.sharedPrefixes.end(),
                      [](const IPPrefix& a, const IPPrefix& b) { return a.equals(b); });
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetAnnouncing& announcing)
{
  serializer.value1b(announcing.slice);
  serializer.container(announcing.sharedPrefixes, 8);
}

static constexpr uint32_t prodigyFleetAnnouncingMaxBytes = 1024;

struct ProdigyFleetClientApplication {
  uint16_t applicationID = 0;
  bool healthy = false;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetClientApplication& application)
{
  serializer.value2b(application.applicationID);
  serializer.value1b(application.healthy);
}

// ProdigyFleetTopic::clients: one cluster to one peer, on change and every
// reportMs.
struct ProdigyFleetClientReport {
  static constexpr uint32_t applicationLimit = UINT16_MAX;

  // Its shared applications are healthy and it is not behind.
  bool ready = false;
  // A router of it really announces a shared prefix.
  bool advertising = false;
  // How far the sender's stores are from having given the receiver everything.
  // `streaming` when each of its shard groups that replicates with the receiver
  // follows writes, or when there is none.
  ProdigyCousinStreamState handover = ProdigyCousinStreamState::waiting;
  uint64_t oldestWaitingMs = 0;
  // Everything deployed there at a shared address, ascending.
  Vector<ProdigyFleetClientApplication> applications;
  // The connection ID keys of those that the receiver runs too.
  Vector<ProdigyFleetQuicKeys> quicKeys;

  const ProdigyFleetClientApplication *find(uint16_t applicationID) const
  {
    for (const ProdigyFleetClientApplication& application : applications)
      if (application.applicationID == applicationID) return &application;
    return nullptr;
  }

  bool valid(void) const
  {
    return handover >= ProdigyCousinStreamState::waiting && handover <= ProdigyCousinStreamState::behind &&
           std::all_of(quicKeys.begin(), quicKeys.end(), [](const ProdigyFleetQuicKeys& keys) { return keys.valid(); });
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetClientReport& report)
{
  serializer.value1b(report.ready);
  serializer.value1b(report.advertising);
  serializer.value1b(report.handover);
  serializer.value8b(report.oldestWaitingMs);
  serializer.container(report.applications, ProdigyFleetClientReport::applicationLimit,
                       [](auto& nested, ProdigyFleetClientApplication& application) { nested.object(application); });
  serializer.container(report.quicKeys, ProdigyFleetClientReport::applicationLimit,
                       [](auto& nested, ProdigyFleetQuicKeys& keys) { nested.object(keys); });
}

// What a store is to the applications that use it, from the best to the worst.
enum class StatefulStoreState : uint8_t {
  serves = 0, // a majority serves in each group it needs
  starting,   // its first rollout has yet to reach that
  lost        // a group that clients may have written to has no majority
};

// An application of this cluster as the Brain sees it now.
struct ProdigyFleetClientLocalApplication {
  uint16_t applicationID = 0;
  bool shared = false;       // has a wormhole at a shared address
  bool healthy = false;      // an instance of it can take a client
  bool served = false;       // one could, by the word of the master before, but that machine does not answer
  uint32_t shardGroups = 0;  // of a stateful application whose plan replicates, otherwise 0
  StatefulStoreState stores = StatefulStoreState::serves; // the worst of those it uses
  DeploymentFleet fleet;
  Vector<ProdigyFleetQuicKeys> quicKeys; // one for each shared address and port
};

enum class ProdigyFleetClientReason : uint8_t {
  notInFleet = 0,
  notServing,         // the roster says joining or draining
  cannotAnnounce,     // no shared prefix is registered here
  nothingHealthy,     // no application here answers at a shared address
  settling,           // a new master: goes on with what the routers do
  ready,
  lastResort,         // not ready, but no peer in reach would serve instead
  applicationUnhealthy,
  applicationMissing, // a peer serves one that this cluster does not have yet
  behind,             // a peer still holds writes for this cluster
  resuming,           // ready, and waits to see that it stays so
  storeUnavailable,
  storeStarting
};

static inline const char *prodigyFleetClientReasonName(ProdigyFleetClientReason reason)
{
  switch (reason)
  {
    case ProdigyFleetClientReason::notInFleet: return "not in a fleet";
    case ProdigyFleetClientReason::notServing: return "the fleet does not have this cluster serving";
    case ProdigyFleetClientReason::cannotAnnounce: return "no shared prefix can be announced here";
    case ProdigyFleetClientReason::nothingHealthy: return "no application here answers at a shared address";
    case ProdigyFleetClientReason::settling: return "a new master is learning the state of the fleet";
    case ProdigyFleetClientReason::ready: return "ready";
    case ProdigyFleetClientReason::lastResort: return "not ready, but no other cluster in reach would serve";
    case ProdigyFleetClientReason::applicationUnhealthy: return "an application at a shared address is unhealthy";
    case ProdigyFleetClientReason::applicationMissing: return "an application that another cluster serves is not healthy here yet";
    case ProdigyFleetClientReason::behind: return "another cluster still holds writes for this one";
    case ProdigyFleetClientReason::resuming: return "ready, and waiting to see that it stays so";
    case ProdigyFleetClientReason::storeUnavailable: return "a store that an application at a shared address uses has lost the majority of a shard group";
    case ProdigyFleetClientReason::storeStarting: return "a store that an application at a shared address uses has no majority yet";
  }
  return "unknown";
}

enum class ProdigyFleetSharedDNS : uint8_t {
  remove, // no other cluster has the application
  forget, // another cluster keeps the record, or this cluster left the fleet
  wait    // a cluster out of reach may still need it
};

class ProdigyFleetClientControl {
public:

  static constexpr int64_t reportMs = 5'000;
  static constexpr int64_t reportStaleMs = 30'000;
  // How long a new master, once every peer was tried, waits for the first
  // report of a connected one.
  static constexpr int64_t settleMs = 15'000;
  static constexpr int64_t unhealthyGraceMs = 5'000;
  static constexpr int64_t storesLostGraceMs = 15'000;
  // A serving cluster pauses only once it is this far behind, and starts or
  // resumes only below the lower mark. A store confirms every few seconds, so
  // the oldest write it waits for is up to 10 seconds old when all is well.
  static constexpr uint64_t behindMs = 60'000;
  static constexpr uint64_t caughtUpMs = 15'000;
  // Each withdrawal within an hour doubles the time a cluster must stay ready
  // before it returns, so that a cluster in trouble does not keep moving
  // clients. It never delays a cluster when nobody else serves.
  static constexpr int64_t resumeMs = 30'000;
  static constexpr int64_t maximumResumeMs = 600'000;
  static constexpr int64_t withdrawalMemoryMs = 3'600'000;
  static constexpr int64_t progressStaleMs = 90'000;
  // Longer than a removal that was already under way takes.
  static constexpr int64_t reassertMs = 60'000;
  static constexpr uint32_t progressLimit = ProdigyFleetStatus::progressLimit;

  struct Outgoing {
    uint8_t tag = 0;
    ProdigyFleetClientReport report;
  };

  // --- What the Brain tells it. Times are monotonic milliseconds. ---

  // This Brain became the master. Everything learned in an earlier term is
  // gone; the roster is given again.
  void begin(void)
  {
    *this = {};
  }

  // Tag 0, or a roster without the tag, takes the cluster out.
  void setRoster(const ProdigyFleetRoster& next, uint8_t tag)
  {
    rosterKnown = true;
    if (next.find(tag) == nullptr)
    {
      roster = {};
      localTag = 0;
      peers.clear();
      progress.clear();
      return;
    }
    roster = next;
    localTag = tag;
    peers.erase(std::remove_if(peers.begin(), peers.end(), [&](const Peer& peer) { return roster.find(peer.tag) == nullptr; }), peers.end());
    for (auto it = progress.begin(); it != progress.end();)
      it = roster.find(it->second.value.fromTag) == nullptr || roster.find(it->second.value.toTag) == nullptr ? progress.erase(it) : std::next(it);
  }

  void peerUp(uint8_t tag)
  {
    if (tag == localTag || roster.find(tag) == nullptr) return;
    Peer& peer = findOrAddPeer(tag);
    peer = {};
    peer.tag = tag;
  }

  void peerDown(uint8_t tag)
  {
    peers.erase(std::remove_if(peers.begin(), peers.end(), [&](const Peer& peer) { return peer.tag == tag; }), peers.end());
  }

  // False for a message that breaks the protocol.
  bool peerReport(uint8_t tag, const ProdigyFleetClientReport& report, int64_t nowMs)
  {
    if (!report.valid()) return false;
    if (tag == localTag || roster.find(tag) == nullptr) return true;
    Peer& peer = findOrAddPeer(tag);
    for (const ProdigyFleetClientApplication& before : peer.received.applications)
      if (report.find(before.applicationID) == nullptr) reassertions.insert_or_assign(before.applicationID, nowMs + reassertMs);
    peer.received = report;
    peer.receivedMs = nowMs;
    peer.heard = true;
    return true;
  }

  void cousinProgress(const ProdigyFleetReplicationProgress& value, int64_t nowMs)
  {
    if (localTag == 0 || (value.fromTag != localTag && value.toTag != localTag) || roster.find(value.fromTag) == nullptr ||
        roster.find(value.toTag) == nullptr) return;
    const uint64_t key = progressKey(value.applicationID, value.shardGroup, value.fromTag, value.toTag);
    if (progress.find(key) == progress.end() && progress.size() >= progressLimit) return;
    progress.insert_or_assign(key, Progress {value, nowMs});
  }

  // ProdigyFleetLinks::fleetPeersTried(). Before it is true this cluster may
  // have been removed from the fleet without knowing it.
  void setPeersTried(bool value)
  {
    peersTried = value;
  }

  // Whether the Brain registered a shared prefix of this fleet.
  void setAnnounceable(bool value)
  {
    announceable = value;
  }

  // A shared prefix is announced by some machine now.
  void setAnnounced(bool value)
  {
    announced = value;
  }

  // Every deployed application, once the machines have said what they run.
  void setApplications(const Vector<ProdigyFleetClientLocalApplication>& next, int64_t nowMs)
  {
    applicationsKnown = true;
    Vector<Application> updated;
    updated.reserve(next.size());
    for (const ProdigyFleetClientLocalApplication& value : next)
    {
      Application application = {};
      for (const Application& previous : applications)
        if (previous.value.applicationID == value.applicationID) application = previous;
      application.value = value;
      if (value.healthy)
      {
        application.everHealthy = true;
        application.unhealthySinceMs = -1;
      }
      else if (value.served && !application.everHealthy)
      {
        // It was lost before this master came, which has waited for it already.
        application.everHealthy = true;
        application.unhealthySinceMs = nowMs - unhealthyGraceMs;
      }
      else if (application.unhealthySinceMs < 0) application.unhealthySinceMs = nowMs;
      if (value.stores != StatefulStoreState::lost) application.storesLostSinceMs = -1;
      else if (application.storesLostSinceMs < 0) application.storesLostSinceMs = nowMs;
      updated.push_back(std::move(application));
    }
    std::sort(updated.begin(), updated.end(),
              [](const Application& a, const Application& b) { return a.value.applicationID < b.value.applicationID; });
    applications = std::move(updated);
  }

  // --- What it decides. ---

  // Brings the decision up to date. True when the routing of the machines has
  // to be sent again.
  bool tick(int64_t nowMs)
  {
    const bool wasDecided = decided();
    for (auto it = progress.begin(); it != progress.end();) it = nowMs - it->second.heardMs > progressStaleMs ? progress.erase(it) : std::next(it);
    const bool was = advertising;
    ProdigyFleetClientReason unready = ProdigyFleetClientReason::ready;
    const bool isReady = localTag != 0 && announceable && computeReady(nowMs, unready);
    if (!isReady) readySinceMs = -1;
    else if (readySinceMs < 0) readySinceMs = nowMs;
    ready = isReady;
    advertising = decide(nowMs, unready);
    lenient = advertising && ready;
    if (was && !advertising && currentReason != ProdigyFleetClientReason::notServing && currentReason != ProdigyFleetClientReason::notInFleet)
    {
      recentWithdrawals = lastWithdrawalMs >= 0 && nowMs - lastWithdrawalMs <= withdrawalMemoryMs ? std::min<uint32_t>(recentWithdrawals + 1, 16) : 1;
      lastWithdrawalMs = nowMs;
    }
    return was != advertising || wasDecided != decided();
  }

  bool advertises(void) const
  {
    return advertising;
  }

  // False while a new master is still learning: every machine then goes on
  // with what it announces (ProdigyFleetRouting::sharedDecided).
  bool decided(void) const
  {
    return currentReason != ProdigyFleetClientReason::settling;
  }

  bool inFleet(void) const
  {
    return localTag != 0;
  }

  uint8_t tag(void) const
  {
    return localTag;
  }

  ProdigyFleetClientReason reason(void) const
  {
    return currentReason;
  }

  // The client part of the routing of every machine.
  void fillRouting(ProdigyFleetRouting& routing) const
  {
    routing.sharedDecided = decided();
    routing.sharedPrefixes.clear();
    if (routing.sharedDecided && advertising) prodigyFleetSharedPrefixes(roster, routing.sharedPrefixes);
  }

  void fillStatus(ProdigyFleetStatus& status) const
  {
    status.advertisingShared = announced;
  }

  // The reports that are due, to peers whose link is up. Call after tick().
  void takeReports(int64_t nowMs, Vector<Outgoing>& outgoing)
  {
    outgoing.clear();
    // Until then a report would say that nothing runs here. A peer could take
    // that for a fact and remove a DNS record that this cluster still serves.
    if (!applicationsKnown) return;
    for (Peer& peer : peers)
    {
      ProdigyFleetClientReport report = reportFor(peer.tag);
      if (peer.sentMs >= 0 && nowMs - peer.sentMs < reportMs && !changed(peer.sent, report)) continue;
      peer.sent = report;
      peer.sentMs = nowMs;
      outgoing.push_back({peer.tag, std::move(report)});
    }
  }

  // The keys that every cluster keeps for a shared address, of those that peers
  // have told since their links came up. Null when none has any.
  const ProdigyFleetQuicKeys *quicKeys(uint16_t applicationID, const IPAddress& address, uint16_t port) const
  {
    const ProdigyFleetQuicKeys *best = nullptr;
    for (const Peer& peer : peers)
      for (const ProdigyFleetQuicKeys& keys : peer.received.quicKeys)
        if (keys.serves(applicationID, address, port) && (best == nullptr || keys.chain.precedes(best->chain))) best = &keys;
    return best;
  }

  // The applications whose shared DNS records this cluster writes again. A peer
  // that retired one may have removed the record before it learned that this
  // cluster has the application too.
  void takeDNSReassertions(int64_t nowMs, Vector<uint16_t>& applicationIDs)
  {
    applicationIDs.clear();
    for (auto it = reassertions.begin(); it != reassertions.end();)
    {
      if (nowMs < it->second)
      {
        ++it;
        continue;
      }
      applicationIDs.push_back(it->first);
      it = reassertions.erase(it);
    }
  }

  // Every cluster keeps the same DNS records for the shared addresses. One
  // that stops running an application leaves the record to the others, and
  // only the last one removes it.
  ProdigyFleetSharedDNS retireDNS(uint16_t applicationID, int64_t nowMs) const
  {
    if (!rosterKnown) return ProdigyFleetSharedDNS::wait;
    // A record too many does less harm than the loss of one that the clusters
    // of the fleet still serve.
    if (localTag == 0) return ProdigyFleetSharedDNS::forget;
    bool unknown = false;
    for (const ProdigyFleetCluster& cluster : roster.clusters)
    {
      if (cluster.tag == localTag) continue;
      const Peer *peer = fresh(cluster.tag, nowMs);
      if (peer == nullptr) unknown = true;
      else if (peer->received.find(applicationID) != nullptr) return ProdigyFleetSharedDNS::forget;
    }
    return unknown ? ProdigyFleetSharedDNS::wait : ProdigyFleetSharedDNS::remove;
  }

private:

  struct Peer {
    uint8_t tag = 0;
    bool heard = false;
    int64_t receivedMs = 0;
    int64_t sentMs = -1;
    ProdigyFleetClientReport received;
    ProdigyFleetClientReport sent;
  };

  struct Application {
    ProdigyFleetClientLocalApplication value;
    // An application that never worked here is still being rolled out, which
    // is no reason to send the clients of all the others away.
    bool everHealthy = false;
    int64_t unhealthySinceMs = -1;
    int64_t storesLostSinceMs = -1;
  };

  struct Progress {
    ProdigyFleetReplicationProgress value;
    int64_t heardMs = 0;
  };

  ProdigyFleetRoster roster;
  uint8_t localTag = 0;
  bool rosterKnown = false;
  bool announceable = false;
  bool announced = false;
  bool advertising = false;
  bool peersTried = false;
  bool applicationsKnown = false;
  bool settled = false;
  bool ready = false;
  // It serves because it was ready, so small troubles do not end that. One that
  // serves only for want of another has to become ready like any other first.
  bool lenient = false;
  int64_t triedMs = -1;
  int64_t readySinceMs = -1;
  int64_t lastWithdrawalMs = -1;
  uint32_t recentWithdrawals = 0;
  ProdigyFleetClientReason currentReason = ProdigyFleetClientReason::notInFleet;
  Vector<Peer> peers;
  Vector<Application> applications;
  bytell_hash_map<uint64_t, Progress> progress;
  std::map<uint16_t, int64_t> reassertions; // when each is due

  static uint64_t progressKey(uint16_t applicationID, uint32_t shardGroup, uint8_t fromTag, uint8_t toTag)
  {
    return uint64_t(applicationID) << 48 | uint64_t(fromTag) << 40 | uint64_t(toTag) << 32 | uint64_t(shardGroup);
  }

  Peer& findOrAddPeer(uint8_t tag)
  {
    for (Peer& peer : peers)
      if (peer.tag == tag) return peer;
    Peer& peer = peers.emplace_back();
    peer.tag = tag;
    return peer;
  }

  // A peer in reach: its link is up and it reported lately.
  const Peer *fresh(uint8_t tag, int64_t nowMs) const
  {
    for (const Peer& peer : peers)
      if (peer.tag == tag) return peer.heard && nowMs - peer.receivedMs <= reportStaleMs ? &peer : nullptr;
    return nullptr;
  }

  ProdigyFleetClusterState stateOf(uint8_t tag) const
  {
    const ProdigyFleetCluster *cluster = roster.find(tag);
    return cluster == nullptr ? ProdigyFleetClusterState::joining : cluster->state;
  }

  // A peer that takes clients now and is better placed to than a cluster that
  // is not ready.
  bool servedElsewhere(int64_t nowMs) const
  {
    for (const Peer& peer : peers)
      if (stateOf(peer.tag) == ProdigyFleetClusterState::serving && fresh(peer.tag, nowMs) != nullptr && peer.received.ready &&
          peer.received.advertising) return true;
    return false;
  }

  bool somethingHealthy(int64_t nowMs) const
  {
    for (const Application& application : applications)
      if (application.value.shared && (application.value.healthy || (lenient && application.everHealthy &&
                                                                     nowMs - application.unhealthySinceMs < unhealthyGraceMs))) return true;
    return false;
  }

  bool computeReady(int64_t nowMs, ProdigyFleetClientReason& reason) const
  {
    for (const Application& application : applications)
    {
      if (!application.value.shared || application.value.healthy) continue;
      if (lenient && (!application.everHealthy || nowMs - application.unhealthySinceMs < unhealthyGraceMs)) continue;
      reason = ProdigyFleetClientReason::applicationUnhealthy;
      return false;
    }
    // An answering application can still serve as a last resort.
    for (const Application& application : applications)
    {
      if (!application.value.shared || !application.value.healthy || application.value.stores == StatefulStoreState::serves) continue;
      // A store that is starting moves no clients away, but a cluster that
      // does not serve yet waits for it.
      const bool starting = application.value.stores == StatefulStoreState::starting;
      if (lenient && (starting || nowMs - application.storesLostSinceMs < storesLostGraceMs)) continue;
      reason = starting ? ProdigyFleetClientReason::storeStarting : ProdigyFleetClientReason::storeUnavailable;
      return false;
    }
    for (const Peer& peer : peers)
    {
      // A joining cluster has nothing that the others lack.
      if (fresh(peer.tag, nowMs) == nullptr || stateOf(peer.tag) == ProdigyFleetClusterState::joining) continue;
      const ProdigyFleetClientReport& report = peer.received;
      const bool copying = report.handover == ProdigyCousinStreamState::copying || report.handover == ProdigyCousinStreamState::behind ||
                           receiving(peer.tag);
      const bool late = lenient ? report.oldestWaitingMs > behindMs :
                                      report.handover != ProdigyCousinStreamState::streaming || report.oldestWaitingMs > caughtUpMs;
      if (copying || late)
      {
        reason = ProdigyFleetClientReason::behind;
        return false;
      }
      // Not a reason to stop: a new application reaches one cluster first.
      if (lenient || stateOf(peer.tag) != ProdigyFleetClusterState::serving || !report.advertising) continue;
      for (const ProdigyFleetClientApplication& theirs : report.applications)
      {
        if (!theirs.healthy) continue;
        const bool here = std::any_of(applications.begin(), applications.end(), [&](const Application& ours) {
          return ours.value.applicationID == theirs.applicationID && ours.value.shared && ours.value.healthy;
        });
        if (here) continue;
        reason = ProdigyFleetClientReason::applicationMissing;
        return false;
      }
    }
    return true;
  }

  // A store here takes a full copy from that cluster.
  bool receiving(uint8_t fromTag) const
  {
    for (const auto& [key, entry] : progress)
    {
      (void)key;
      if (entry.value.fromTag == fromTag && entry.value.toTag == localTag &&
          (entry.value.state == ProdigyCousinStreamState::copying || entry.value.state == ProdigyCousinStreamState::behind)) return true;
    }
    return false;
  }

  bool decide(int64_t nowMs, ProdigyFleetClientReason unready)
  {
    auto because = [&](ProdigyFleetClientReason reason, bool value) {
      currentReason = reason;
      return value;
    };
    if (localTag == 0) return because(ProdigyFleetClientReason::notInFleet, false);
    if (stateOf(localTag) != ProdigyFleetClusterState::serving) return because(ProdigyFleetClientReason::notServing, false);
    if (!settled)
    {
      if (!settle(nowMs))
      {
        // Clients that nothing here can answer need not wait for that while
        // another cluster would take them.
        if (applicationsKnown && !somethingHealthy(nowMs) && servedElsewhere(nowMs)) return because(ProdigyFleetClientReason::nothingHealthy, false);
        return because(ProdigyFleetClientReason::settling, advertising || announced);
      }
      // Judge what it already does by the rules for a cluster that serves.
      advertising = lenient = advertising || announced;
      unready = ProdigyFleetClientReason::ready;
      ready = announceable && computeReady(nowMs, unready);
      readySinceMs = ready ? nowMs : -1;
    }
    if (!announceable) return because(ProdigyFleetClientReason::cannotAnnounce, false);
    if (!somethingHealthy(nowMs)) return because(ProdigyFleetClientReason::nothingHealthy, false);
    const bool elsewhere = servedElsewhere(nowMs);
    if (!ready) return elsewhere ? because(unready, false) : because(ProdigyFleetClientReason::lastResort, true);
    if (!advertising && elsewhere && nowMs - readySinceMs < resumeDelayMs(nowMs)) return because(ProdigyFleetClientReason::resuming, false);
    return because(ProdigyFleetClientReason::ready, true);
  }

  bool settle(int64_t nowMs)
  {
    if (!peersTried) return false;
    if (triedMs < 0) triedMs = nowMs;
    // Without its applications it cannot tell whether anything answers here.
    if (!applicationsKnown) return false;
    settled = nowMs - triedMs >= settleMs || std::all_of(peers.begin(), peers.end(), [](const Peer& peer) { return peer.heard; });
    return settled;
  }

  int64_t resumeDelayMs(int64_t nowMs) const
  {
    if (lastWithdrawalMs < 0 || nowMs - lastWithdrawalMs > withdrawalMemoryMs) return resumeMs;
    return std::min<int64_t>(resumeMs << std::min<uint32_t>(recentWithdrawals, 5), maximumResumeMs);
  }

  ProdigyFleetClientReport reportFor(uint8_t tag) const
  {
    ProdigyFleetClientReport report = {};
    report.ready = ready;
    report.advertising = advertising && announced;
    report.handover = ProdigyCousinStreamState::streaming;
    // From the least to the most that is missing there.
    auto rank = [](ProdigyCousinStreamState state) -> uint32_t {
      switch (state)
      {
        case ProdigyCousinStreamState::streaming: return 0;
        case ProdigyCousinStreamState::waiting: return 1;
        case ProdigyCousinStreamState::copying: return 2;
        case ProdigyCousinStreamState::behind: return 3;
      }
      return 1;
    };
    for (const Application& application : applications)
    {
      if (application.value.shared) report.applications.push_back({application.value.applicationID, application.value.healthy});
      // Only a cluster that shares the application may hold its secrets.
      if (application.value.fleet.includes(tag))
        for (const ProdigyFleetQuicKeys& keys : application.value.quicKeys)
          if (report.quicKeys.size() < ProdigyFleetClientReport::applicationLimit) report.quicKeys.push_back(keys);
      if (!application.value.fleet.replicatesWith(tag)) continue;
      for (uint32_t group = 0; group < application.value.shardGroups; ++group)
      {
        const auto found = progress.find(progressKey(application.value.applicationID, group, localTag, tag));
        // A group that has not reported about that cluster has given it nothing
        // that this one can vouch for.
        const ProdigyCousinStreamState state = found == progress.end() ? ProdigyCousinStreamState::waiting : found->second.value.state;
        if (rank(state) > rank(report.handover)) report.handover = state;
        if (found != progress.end()) report.oldestWaitingMs = std::max(report.oldestWaitingMs, found->second.value.oldestWaitingMs);
      }
    }
    return report;
  }

  // The age of a backlog always moves; only crossing a mark is news.
  static bool changed(const ProdigyFleetClientReport& before, const ProdigyFleetClientReport& after)
  {
    return before.ready != after.ready || before.advertising != after.advertising || before.handover != after.handover ||
           (before.oldestWaitingMs > behindMs) != (after.oldestWaitingMs > behindMs) ||
           (before.oldestWaitingMs > caughtUpMs) != (after.oldestWaitingMs > caughtUpMs) ||
           !std::equal(before.applications.begin(), before.applications.end(), after.applications.begin(), after.applications.end(),
                       [](const ProdigyFleetClientApplication& a, const ProdigyFleetClientApplication& b) {
                         return a.applicationID == b.applicationID && a.healthy == b.healthy;
                       }) ||
           !std::equal(before.quicKeys.begin(), before.quicKeys.end(), after.quicKeys.begin(), after.quicKeys.end(),
                       [](const ProdigyFleetQuicKeys& a, const ProdigyFleetQuicKeys& b) {
                         return a.serves(b.applicationID, b.externalAddress, b.externalPort) && a.chain.same(b.chain);
                       });
  }
};
