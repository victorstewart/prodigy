#pragma once

// Pairs the shard groups of a store with their cousins in the other clusters
// of its deployment plan (prodigy/deployment.fleet.h, `replicate`).
//
// A pairing carries writes one way, from its advertiser to its subscriber. So
// for each cluster and each of that cluster's groups that a local group
// exchanges keys with (prodigyCousinGroupsPair), the local group holds one
// subscription, by one of its members to one member there. The other cluster
// does the same in the other direction. The two members pass the writes on to
// their siblings. Nothing else pairs across clusters: a client subscription
// never leaves its cluster.
//
// Everything here is worked out again from what is true now: the members, the
// pairings their processes hold, and the last messages of the other clusters.
// So a lost link, a new master here or there, or a machine that comes back
// needs no special path, and nothing is stored.
//
//   Link down.   What is paired stays paired. Only a new pairing waits.
//   New master.  It adopts the pairings that the Neuron inventories report. It
//                says nothing to the other clusters until every inventory is
//                in, so none of them mistakes a part for the whole.
//   Failover.    A member that is gone is replaced at once. One that is about
//                to leave, or that crashed, hands over: the new pairing is
//                made first and the old one goes after a short overlap.
//   Growth.      A new shard group pairs with every group that its keys come
//                from. The old pairings go only when the copy is over and the
//                other cluster has all writes from before (settledShardGroups).
//   New copy.    An empty store first adds the shard groups that the others
//                have, and pairs after that.
//
// The order of one pairing is in prodigy/fleet.link.h: the advertiser is told
// first, then the subscriber; the subscriber is told first when it ends.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <tuple>

#include <prodigy/brain/fleet.links.h>
#include <services/prodigy.h>
#include <switchboard/common/local_container_subnet.h>

// How long both pairings of a handover are kept once the new one is told.
static constexpr int64_t prodigyFleetPairingOverlapMs = 10 * 1000;
// How long a pairing may stay unanswered, and a member that could not be
// paired is passed over, while there is another.
static constexpr int64_t prodigyFleetPairingRetryMs = 30 * 1000;
// A store's report counts for a moment only when it came this much later.
static constexpr int64_t prodigyFleetPairingReportDelayMs = 5 * 1000;

// Whether two shard groups of one application in two clusters exchange writes.
// Groups with the same number always do. The clusters grow together
// (prodigy/brain/fleet.growth.h), but not in the same moment, and one that was
// away grows after it returns. A new group takes its keys from all groups
// before it. So a group beyond the settled count of the other cluster holds
// keys that any of the groups there may hold, and pairs with each. A store sends a cousin only the keys that the
// cousin's group owns, so no write is sent twice.
static inline bool prodigyCousinGroupsPair(uint32_t group, uint32_t settledGroups, uint32_t otherGroup, uint32_t otherSettledGroups)
{
  return group == otherGroup || otherGroup >= settledGroups || group >= otherSettledGroups;
}

// The tag of the cluster that a container address belongs to, or 0 when it is
// not a container's.
static inline uint8_t prodigyFleetAddressTag(uint128_t address)
{
  uint8_t bytes[16];
  std::memcpy(bytes, &address, sizeof(bytes));
  return switchboardContainerNetworkPrefixMatchesIPv6(bytes) ? bytes[11] : 0;
}

// Whether a pairing address belongs to another cluster than `localTag`.
static inline bool prodigyFleetRemoteAddress(uint128_t address, uint8_t localTag)
{
  const uint8_t tag = prodigyFleetAddressTag(address);
  return localTag != 0 && tag != 0 && tag != localTag;
}

// One half of a pairing with another cluster, as a process holds it.
struct FleetHeldPairing {
  uint128_t secret = 0;
  uint128_t address = 0; // the peer's
  uint64_t service = 0;
  uint16_t port = 0; // the advertiser's; only in a subscription
  uint32_t peerShardGroup = ProdigySDK::NoShardGroup;
};

// A local member of a store that replicates between clusters.
struct FleetPairingMember {
  void *handle = nullptr; // the host's own
  uint128_t uuid = 0;
  uint128_t address = 0;
  uint128_t machineUUID = 0;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  uint32_t shardGroup = 0;
  uint32_t settledShardGroups = 0;
  uint64_t cousinPrefix = 0;
  uint16_t cousinPort = 0;
  const DeploymentFleet *fleet = nullptr;
  bool alive = false;      // its process runs, or is being restarted
  bool healthy = false;
  bool crashed = false;
  bool leaving = false;    // about to stop for good or for an update
  bool subscribes = false; // can be told of a new subscription now
  bool advertises = false; // can be dialled
  Vector<FleetHeldPairing> subscriptions;
  Vector<FleetHeldPairing> advertisements;

  uint64_t cousin(void) const
  {
    return MeshServices::constrainPrefixToGroup(cousinPrefix, shardGroup);
  }
};

enum class FleetPairingStanding : uint8_t {
  none,       // not the master
  recovering, // the master, with inventories still to come
  settled
};

// What the pairing needs from the Brain.
class FleetPairingHost {
public:

  virtual ~FleetPairingHost() = default;

  virtual FleetPairingStanding standing(void) const = 0;
  virtual int64_t nowMs(void) const = 0;
  // The datacenter tag in the addresses of this cluster's containers.
  virtual uint8_t localTag(void) const = 0;
  virtual void members(Vector<FleetPairingMember>& members) = 0;
  // Hands a pairing to the member's process or takes it back. False when it
  // could not be sent; it is tried again.
  virtual bool subscription(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate) = 0;
  virtual bool advertisement(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate) = 0;
  // Whether this store is still adding shard groups that the other clusters
  // have. One that has never paired adds them first, while it is empty: its
  // first groups may be too small for all of the data.
  virtual bool addsMissingGroups(uint16_t applicationID) const
  {
    (void)applicationID;
    return false;
  }
};

class FleetPairing final : public ProdigyFleetLinkUser {
public:

  explicit FleetPairing(FleetPairingHost& _host) : host(_host) {}

  ~FleetPairing()
  {
    use(nullptr);
  }

  FleetPairing(const FleetPairing&) = delete;
  FleetPairing& operator=(const FleetPairing&) = delete;

  void use(ProdigyFleetLinks *_links)
  {
    if (links == _links) return;
    for (ProdigyFleetLinks *each : {links, _links})
      if (each != nullptr)
        for (ProdigyFleetTopic topic : {ProdigyFleetTopic::directory, ProdigyFleetTopic::wanted, ProdigyFleetTopic::granted})
          each->useFleetTopic(topic, each == _links ? this : nullptr);
    links = _links;
  }

  void fleetPeerUp(uint8_t tag) override
  {
    peers[tag].newSession(tag);
    drive(host.nowMs());
  }

  void fleetPeerDown(uint8_t tag) override
  {
    if (auto it = peers.find(tag); it != peers.end()) it->second.up = it->second.directoryFresh = it->second.wantedFresh = false;
  }

  bool fleetMessage(uint8_t tag, ProdigyFleetTopic topic, const String& body) override
  {
    auto it = peers.find(tag);
    if (it == peers.end() || !it->second.up) return false;
    const auto read = [&](auto message) {
      return ProdigyFleetLinks::readFleet(body, message) && received(it->second, message);
    };
    bool ok = false;
    if (topic == ProdigyFleetTopic::directory) ok = read(ProdigyFleetDirectory {});
    if (topic == ProdigyFleetTopic::wanted) ok = read(ProdigyFleetWanted {});
    if (topic == ProdigyFleetTopic::granted) ok = read(ProdigyFleetGranted {});
    if (ok) drive(host.nowMs());
    return ok;
  }

  void fleetChanged(void) override { drive(host.nowMs()); }
  void fleetTick(int64_t nowMs) override { drive(nowMs); }
  void fleetMachineRouted(uint128_t) override { drive(host.nowMs()); }

  void fleetPeerStatus(ProdigyFleetPeerStatus& status) const override
  {
    status.pairings = status.pairingsWaiting = 0;
    for (const auto& [secret, stream] : streams)
      if (stream.tag == status.tag) stream.held ? ++status.pairings : ++status.pairingsWaiting;
    if (auto it = peers.find(status.tag); it != peers.end()) status.pairings += it->second.advertising;
  }

  // A Neuron refused to hand a pairing to a member. True when it was one of
  // these.
  bool refused(uint128_t memberUUID, uint64_t service, bool advertisement, int64_t nowMs)
  {
    bool ours = false;
    if (advertisement)
    {
      for (auto& [tag, peer] : peers)
        for (const auto& [secret, pairing] : peer.wanted.entries)
          ours |= pairing.advertiserUUID == memberUUID && pairing.service == service;
    }
    else
    {
      for (auto& [secret, stream] : streams)
        if (stream.subscriberUUID == memberUUID && stream.service == service) ours = stream.drop = true;
    }
    if (ours) (advertisement ? refusedAdvertisers : passedOver)[memberUUID] = nowMs + prodigyFleetPairingRetryMs;
    return ours;
  }

  // Brings the pairings to what the members, the links and the roster ask
  // for. Called about once a second, and after each message.
  void drive(int64_t nowMs)
  {
    const FleetPairingStanding standing = host.standing();
    if (standing == FleetPairingStanding::none) forget();
    if (standing != FleetPairingStanding::settled || links == nullptr) return;
    localTag = host.localTag();
    // Without a roster, this cluster is in no fleet any more.
    Vector<uint8_t> tags = {};
    if (const ProdigyFleetRoster *roster = links->fleetRoster())
      for (const ProdigyFleetCluster& cluster : roster->clusters)
        if (cluster.tag != localTag) tags.push_back(cluster.tag);
    // Outside a fleet there is nothing to do once every pairing is gone.
    if (localTag == 0 || (tags.empty() && idle)) return;
    idle = tags.empty();

    followRoster(tags);
    std::erase_if(passedOver, [&](const auto& entry) { return entry.second <= nowMs; });
    std::erase_if(refusedAdvertisers, [&](const auto& entry) { return entry.second <= nowMs; });
    Members members = {};
    host.members(members.all);
    for (FleetPairingMember& member : members.all) members.byUUID[member.uuid] = &member;

    observeSubscriptions(members, nowMs);
    findEmptyStores(members);
    settleShardGroups(members, nowMs);
    checkStreams(members);
    chooseStreams(members, nowMs);
    deliverSubscriptions(members, nowMs);
    deliverAdvertisements(members);
    for (auto& [tag, peer] : peers) report(peer, members, nowMs);
    idle = idle && streams.empty() && !leftovers;
  }

private:

  // A subscription of a local member to a member in another cluster.
  struct Stream {
    uint128_t secret = 0;
    uint8_t tag = 0;
    uint16_t applicationID = 0;
    uint64_t service = 0; // the advertiser's group's
    uint32_t group = 0;
    uint32_t otherGroup = 0;
    uint128_t subscriberUUID = 0;
    uint128_t subscriberAddress = 0;
    uint128_t advertiserUUID = 0; // 0 until a directory names an adopted one
    uint128_t advertiserAddress = 0;
    uint16_t port = 0;
    bool granted = false;
    bool held = false; // the subscriber's process has it
    bool drop = false; // to be taken back, then forgotten
    int64_t heldSinceMs = 0;
    int64_t askedAtMs = 0; // when it was first sent in this session
  };

  struct SettledGroups {
    uint32_t groups = 0;
    uint32_t next = 0; // the count to state once the other cluster caught up
    int64_t nextSinceMs = 0;
  };

  struct Peer {
    uint8_t tag = 0;
    bool up = false;
    // Whether the set arrived whole in this session. An earlier session's is
    // still good for keeping what works. A set that is `complete` is whole.
    bool directoryFresh = false, wantedFresh = false;
    bool directoryStarted = false, wantedStarted = false;
    ProdigyFleetMirror<ProdigyFleetMember> directory;
    ProdigyFleetMirror<ProdigyFleetPairing> wanted;
    ProdigyFleetPublisher<ProdigyFleetMember> directoryOut;
    ProdigyFleetPublisher<ProdigyFleetPairing> wantedOut;
    std::set<uint128_t> asked;
    std::map<uint128_t, ProdigyFleetGrantResult> answered;
    std::map<uint128_t, ProdigyFleetGrantResult> results;
    std::map<uint16_t, SettledGroups> settled;
    uint32_t advertising = 0;

    void newSession(uint8_t _tag)
    {
      tag = _tag;
      up = true;
      directoryFresh = wantedFresh = directoryStarted = wantedStarted = false;
      directoryOut = ProdigyFleetPublisher<ProdigyFleetMember> {};
      wantedOut = ProdigyFleetPublisher<ProdigyFleetPairing> {};
      asked.clear();
      answered.clear();
    }
  };

  struct Members {
    Vector<FleetPairingMember> all;
    std::map<uint128_t, FleetPairingMember *> byUUID;

    FleetPairingMember *find(uint128_t uuid) const
    {
      auto it = byUUID.find(uuid);
      return it == byUUID.end() ? nullptr : it->second;
    }
  };

  FleetPairingHost& host;
  ProdigyFleetLinks *links = nullptr;
  uint8_t localTag = 0;
  bool idle = false;
  bool leftovers = false;
  std::set<uint16_t> empty;    // stores that add shard groups before they pair
  std::set<uint16_t> unpaired; // those, until their first pairing
  std::map<uint8_t, Peer> peers;
  std::map<uint128_t, Stream> streams;
  // Members, here or there, that could not be paired just now, and until when
  // another is preferred.
  std::map<uint128_t, int64_t> passedOver;
  std::map<uint128_t, int64_t> refusedAdvertisers;

  // ---- messages in

  // A session starts with a whole set.
  template <typename Entry>
  static bool apply(ProdigyFleetMirror<Entry>& mirror, bool& started, bool& fresh, const ProdigyFleetDelta<Entry>& delta)
  {
    if ((!started && delta.base != 0) || !mirror.apply(delta)) return false;
    started = true;
    fresh |= mirror.complete;
    return true;
  }

  bool received(Peer& peer, const ProdigyFleetDirectory& directory)
  {
    return apply(peer.directory, peer.directoryStarted, peer.directoryFresh, directory);
  }

  bool received(Peer& peer, const ProdigyFleetWanted& wanted)
  {
    if (!apply(peer.wanted, peer.wantedStarted, peer.wantedFresh, wanted)) return false;
    // An entry that is stated again is answered again.
    for (uint128_t secret : wanted.removals) peer.answered.erase(secret);
    for (const ProdigyFleetPairing& pairing : wanted.upserts) peer.answered.erase(pairing.secret);
    return true;
  }

  bool received(Peer& peer, const ProdigyFleetGranted& granted)
  {
    if (granted.wantedGeneration == 0 || granted.wantedGeneration > peer.wantedOut.generation()) return false;
    for (const ProdigyFleetGrant& grant : granted.grants)
      if (grant.result < ProdigyFleetGrantResult::installed || grant.result > ProdigyFleetGrantResult::failed) return false;
    for (const ProdigyFleetGrant& grant : granted.grants)
    {
      auto found = streams.find(grant.secret);
      if (found == streams.end() || found->second.tag != peer.tag) continue;
      Stream& stream = found->second;
      if (grant.result == ProdigyFleetGrantResult::installed)
      {
        stream.granted = true;
        passedOver.erase(stream.advertiserUUID);
        continue;
      }
      // One that works is not given up because it could not be told again.
      if (grant.result == ProdigyFleetGrantResult::failed && stream.held) continue;
      stream.granted = false;
      if (stream.held) stream.drop = true;
      passedOver[stream.advertiserUUID] = host.nowMs() + prodigyFleetPairingRetryMs;
    }
    return true;
  }

  void forget(void)
  {
    peers.clear();
    streams.clear();
    empty.clear();
    unpaired.clear();
    passedOver.clear();
    refusedAdvertisers.clear();
    idle = false;
  }

  void followRoster(const Vector<uint8_t>& tags)
  {
    std::erase_if(peers, [&](const auto& entry) {
      return std::find(tags.begin(), tags.end(), entry.first) == tags.end();
    });
    for (uint8_t tag : tags)
    {
      auto [it, first] = peers.try_emplace(tag);
      it->second.tag = tag;
      if (first && links->fleetPeerConnected(tag)) it->second.newSession(tag);
    }
  }

  Peer *peerOf(uint8_t tag)
  {
    auto it = peers.find(tag);
    return it == peers.end() ? nullptr : &it->second;
  }

  static bool replicates(const FleetPairingMember& member, uint8_t tag)
  {
    return member.cousinPrefix != 0 && member.fleet != nullptr && member.fleet->replicatesWith(tag);
  }

  // The port at which a member there can be dialled for its cousins, or 0.
  // Another cluster can name only its own members, in their own group's role.
  static uint16_t cousinPort(const ProdigyFleetMember& member, uint8_t tag, uint64_t cousinPrefix)
  {
    if (prodigyFleetAddressTag(member.address) != tag || member.shardGroup >= maxStatefulShardGroups) return 0;
    const uint64_t service = MeshServices::constrainPrefixToGroup(cousinPrefix, member.shardGroup);
    for (const ProdigyFleetAdvertisement& advertisement : member.advertisements)
      if (advertisement.service == service) return advertisement.port;
    return 0;
  }

  static const FleetHeldPairing *heldBy(const Vector<FleetHeldPairing>& held, uint128_t secret)
  {
    for (const FleetHeldPairing& pairing : held)
      if (pairing.secret == secret) return &pairing;
    return nullptr;
  }

  // ---- shard group counts

  void findEmptyStores(const Members& members)
  {
    empty.clear();
    std::set<uint16_t> paired = {};
    for (const auto& [secret, stream] : streams) paired.insert(stream.applicationID);
    for (const FleetPairingMember& member : members.all)
      if (!member.advertisements.empty()) paired.insert(member.applicationID);
    for (const FleetPairingMember& member : members.all)
      if (!paired.contains(member.applicationID) && host.addsMissingGroups(member.applicationID)) empty.insert(member.applicationID);
    unpaired.insert(empty.begin(), empty.end());
    std::erase_if(unpaired, [&](uint16_t applicationID) { return paired.contains(applicationID); });
  }

  // The count each cluster is told, for each application. A larger one waits
  // until that cluster has all writes of the groups before, because it then
  // leaves the pairings that carried them.
  void settleShardGroups(const Members& members, int64_t nowMs)
  {
    std::map<uint16_t, uint32_t> settled = {};
    for (const FleetPairingMember& member : members.all)
    {
      if (!member.alive || member.settledShardGroups == 0) continue;
      auto [it, first] = settled.emplace(member.applicationID, member.settledShardGroups);
      if (!first) it->second = std::min(it->second, member.settledShardGroups);
    }
    for (auto& [tag, peer] : peers)
    {
      std::erase_if(peer.settled, [&](const auto& entry) { return !settled.contains(entry.first); });
      for (const auto& [applicationID, groups] : settled)
      {
        auto [it, first] = peer.settled.try_emplace(applicationID);
        SettledGroups& stated = it->second;
        if (first) stated.groups = countBeforeTakeover(members, applicationID, tag, groups);
        // Nothing was written through a pairing yet, so nothing is on its way.
        if (groups <= stated.groups || unpaired.contains(applicationID))
        {
          stated = {groups, 0, 0};
          continue;
        }
        if (stated.next != groups)
        {
          stated.next = groups;
          stated.nextSinceMs = nowMs;
        }
        bool caughtUp = true;
        for (uint32_t group = 0; caughtUp && group < stated.groups; ++group)
          caughtUp = this->caughtUp(applicationID, group, tag, stated.nextSinceMs);
        if (caughtUp) stated = {groups, 0, 0};
      }
    }
  }

  // Whether that cluster had every write of this group at some time since then.
  bool caughtUp(uint16_t applicationID, uint32_t group, uint8_t tag, int64_t sinceMs) const
  {
    const ProdigyFleetReportedProgress *said = links->fleetProgress(applicationID, group, localTag, tag);
    return said != nullptr && said->reportedAtMs >= sinceMs + prodigyFleetPairingReportDelayMs &&
           said->progress.state == ProdigyCousinStreamState::streaming && said->progress.bytesBehind == 0;
  }

  bool routed(const FleetPairingMember& member, uint8_t tag) const
  {
    return links->fleetMachineReaches(member.machineUUID, tag);
  }

  // A new master was not told which count its predecessor had stated. A group
  // here that a later group there still follows shows that growth past it had
  // not been stated.
  static uint32_t countBeforeTakeover(const Members& members, uint16_t applicationID, uint8_t tag, uint32_t groups)
  {
    for (const FleetPairingMember& member : members.all)
    {
      if (member.applicationID != applicationID) continue;
      for (const FleetHeldPairing& pairing : member.advertisements)
        if (prodigyFleetAddressTag(pairing.address) == tag && pairing.peerShardGroup > member.shardGroup)
          groups = std::min(groups, pairing.peerShardGroup);
    }
    return groups;
  }

  uint32_t statedCount(const Peer& peer, uint16_t applicationID) const
  {
    auto it = peer.settled.find(applicationID);
    return it == peer.settled.end() ? 0 : it->second.groups;
  }

  // ---- subscriptions of local members

  bool slotHeld(uint8_t tag, const FleetPairingMember& member, uint64_t service) const
  {
    for (const auto& [secret, stream] : streams)
      if (stream.tag == tag && stream.service == service && stream.group == member.shardGroup && !stream.drop) return true;
    return false;
  }

  // Compares the streams with what the processes hold. One that nothing here
  // knows was made by an earlier master, or before its machine went away: it
  // is adopted where its group has none, and taken back otherwise.
  void observeSubscriptions(const Members& members, int64_t nowMs)
  {
    leftovers = false;
    for (auto& [secret, stream] : streams)
    {
      const FleetPairingMember *member = members.find(stream.subscriberUUID);
      const FleetHeldPairing *held = member ? heldBy(member->subscriptions, secret) : nullptr;
      const bool holds = held != nullptr && held->address == stream.advertiserAddress && held->port == stream.port;
      if (holds && !stream.held) stream.heldSinceMs = nowMs;
      stream.held = holds;
    }
    for (const FleetPairingMember& member : members.all)
    {
      for (const FleetHeldPairing& held : member.subscriptions)
      {
        const uint8_t tag = prodigyFleetAddressTag(held.address);
        if (auto known = streams.find(held.secret); known != streams.end() && known->second.subscriberUUID == member.uuid) continue;
        if (member.alive && held.secret != 0 && !streams.contains(held.secret) && peerOf(tag) != nullptr && replicates(member, tag) &&
            MeshServices::isShard(held.service) && MeshServices::convertShardToPrefix(held.service) == member.cousinPrefix &&
            !slotHeld(tag, member, held.service))
        {
          Stream stream = {};
          stream.secret = held.secret;
          stream.tag = tag;
          stream.applicationID = member.applicationID;
          stream.service = held.service;
          stream.group = member.shardGroup;
          stream.otherGroup = MeshServices::getGroup(held.service);
          stream.subscriberUUID = member.uuid;
          stream.subscriberAddress = member.address;
          stream.advertiserAddress = held.address;
          stream.port = held.port;
          stream.granted = stream.held = true;
          stream.heldSinceMs = nowMs;
          streams.emplace(stream.secret, stream);
          continue;
        }
        if (!host.subscription(member, held, false)) leftovers = true;
      }
    }
  }

  // Drops the streams whose ends are gone or no longer replicate with each
  // other. Without a directory the other end is taken to be there.
  void checkStreams(const Members& members)
  {
    for (auto& [secret, stream] : streams)
    {
      if (stream.drop) continue;
      const FleetPairingMember *member = members.find(stream.subscriberUUID);
      const Peer *peer = peerOf(stream.tag);
      if (member == nullptr || !member->alive || member->address != stream.subscriberAddress || peer == nullptr ||
          !replicates(*member, stream.tag))
      {
        stream.drop = true;
        continue;
      }
      if (!peer->directory.complete) continue;
      const ProdigyFleetMember *advertiser = nullptr;
      if (stream.advertiserUUID != 0)
      {
        if (auto it = peer->directory.entries.find(stream.advertiserUUID); it != peer->directory.entries.end()) advertiser = &it->second;
      }
      else
      {
        for (const auto& [uuid, entry] : peer->directory.entries)
          if (entry.address == stream.advertiserAddress && entry.applicationID == stream.applicationID) advertiser = &entry;
      }
      if (advertiser == nullptr || advertiser->address != stream.advertiserAddress || advertiser->shardGroup != stream.otherGroup ||
          advertiser->applicationID != stream.applicationID || cousinPort(*advertiser, stream.tag, member->cousinPrefix) != stream.port)
      {
        stream.drop = true;
        continue;
      }
      stream.advertiserUUID = advertiser->containerUUID;
    }
  }

  // A pair is the better the lower its rank. Of equal members, a hash picks one
  // for each cluster: the streams of one cluster meet at one member, which
  // then knows how far that cluster is, and different clusters are spread.
  uint32_t rankHere(const FleetPairingMember& member, bool holdsNow) const
  {
    uint32_t rank = member.leaving ? 3 : member.crashed ? 2 : member.healthy || holdsNow ? 0 : 1;
    return rank + (passedOver.contains(member.uuid) ? 4 : 0);
  }

  uint32_t rankThere(const ProdigyFleetMember& member) const
  {
    return (member.leaving ? 3 : 0) + (passedOver.contains(member.containerUUID) ? 4 : 0);
  }

  static uint64_t spread(uint128_t uuid, uint8_t tag)
  {
    uint64_t value = uint64_t(uuid) ^ (uint64_t(uuid >> 64) * 0x9e3779b97f4a7c15ull) ^ (uint64_t(tag) << 32);
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ull;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebull;
    return value ^ (value >> 31);
  }

  void chooseStreams(const Members& members, int64_t nowMs)
  {
    // Application and group, with the members that may subscribe or do.
    std::map<std::pair<uint16_t, uint32_t>, Vector<const FleetPairingMember *>> here = {};
    for (const FleetPairingMember& member : members.all)
      if (member.alive && member.cousinPrefix != 0 && !empty.contains(member.applicationID)) here[{member.applicationID, member.shardGroup}].push_back(&member);

    for (auto& [tag, peer] : peers)
    {
      if (!peer.directory.complete) continue;
      std::map<uint16_t, std::map<uint32_t, Vector<const ProdigyFleetMember *>>> there = {};
      std::map<uint16_t, uint32_t> settledThere = {};
      for (const auto& [uuid, member] : peer.directory.entries)
      {
        there[member.applicationID][member.shardGroup].push_back(&member);
        auto [it, first] = settledThere.emplace(member.applicationID, member.settledShardGroups);
        if (!first) it->second = std::min(it->second, member.settledShardGroups);
      }
      std::set<uint128_t> kept = {};
      for (const auto& [key, group] : here)
      {
        const auto& [applicationID, shardGroup] = key;
        auto other = there.find(applicationID);
        if (other == there.end()) continue;
        for (const auto& [otherGroup, advertisers] : other->second)
          if (prodigyCousinGroupsPair(shardGroup, statedCount(peer, applicationID), otherGroup, settledThere[applicationID]))
            chooseStream(peer, group, otherGroup, advertisers, members, kept, nowMs);
      }
      for (auto& [secret, stream] : streams)
        if (stream.tag == tag && !kept.contains(secret)) stream.drop = true;
    }
  }

  // One local group and one group there: keeps the best stream, makes a
  // better one where there is one, and ends the others after the overlap.
  void chooseStream(Peer& peer, const Vector<const FleetPairingMember *>& group, uint32_t otherGroup,
                    const Vector<const ProdigyFleetMember *>& advertisers, const Members& members, std::set<uint128_t>& kept, int64_t nowMs)
  {
    const FleetPairingMember& any = *group[0];
    const uint64_t service = MeshServices::constrainPrefixToGroup(any.cousinPrefix, otherGroup);
    Vector<Stream *> held = {};
    Stream *best = nullptr;
    auto rank = [&](const Stream& stream) {
      return rankHere(*members.find(stream.subscriberUUID), true) + rankThere(peer.directory.entries.find(stream.advertiserUUID)->second);
    };
    auto order = [&](const Stream& stream) { return std::make_tuple(rank(stream), !stream.held, !stream.granted, stream.secret); };
    for (auto& [secret, stream] : streams)
    {
      if (stream.tag != peer.tag || stream.applicationID != any.applicationID || stream.group != any.shardGroup ||
          stream.otherGroup != otherGroup || stream.drop) continue;
      if (!stream.granted && peer.asked.contains(secret) && nowMs - stream.askedAtMs >= prodigyFleetPairingRetryMs)
      {
        passedOver.emplace(stream.advertiserUUID, nowMs + prodigyFleetPairingRetryMs);
        stream.askedAtMs = nowMs;
      }
      held.push_back(&stream);
    }
    for (Stream *stream : held)
      if (best == nullptr || order(*stream) < order(*best)) best = stream;

    // A new pairing needs the other side, so it waits for the link.
    if (peer.up && peer.directoryFresh && (best == nullptr || rank(*best) != 0))
    {
      const FleetPairingMember *subscriber = nullptr;
      const ProdigyFleetMember *advertiser = nullptr;
      auto hereOrder = [&](const FleetPairingMember& member) {
        const bool holdsNow = best != nullptr && best->subscriberUUID == member.uuid;
        return std::make_tuple(rankHere(member, holdsNow), !holdsNow, spread(member.uuid, peer.tag));
      };
      auto thereOrder = [&](const ProdigyFleetMember& member) {
        const bool holdsNow = best != nullptr && best->advertiserUUID == member.containerUUID;
        return std::make_tuple(rankThere(member), !holdsNow, spread(member.containerUUID, localTag));
      };
      for (const FleetPairingMember *member : group)
        if (member->subscribes && replicates(*member, peer.tag) && routed(*member, peer.tag) &&
            (subscriber == nullptr || hereOrder(*member) < hereOrder(*subscriber))) subscriber = member;
      for (const ProdigyFleetMember *member : advertisers)
        if (cousinPort(*member, peer.tag, any.cousinPrefix) != 0 &&
            (advertiser == nullptr || thereOrder(*member) < thereOrder(*advertiser))) advertiser = member;
      if (subscriber != nullptr && advertiser != nullptr &&
          (best == nullptr || rankHere(*subscriber, best->subscriberUUID == subscriber->uuid) + rankThere(*advertiser) < rank(*best)))
      {
        Stream stream = {};
        do stream.secret = Random::generateNumberWithNBits<128, uint128_t>(); while (stream.secret == 0 || streams.contains(stream.secret));
        stream.tag = peer.tag;
        stream.applicationID = any.applicationID;
        stream.service = service;
        stream.group = any.shardGroup;
        stream.otherGroup = otherGroup;
        stream.subscriberUUID = subscriber->uuid;
        stream.subscriberAddress = subscriber->address;
        stream.advertiserUUID = advertiser->containerUUID;
        stream.advertiserAddress = advertiser->address;
        stream.port = cousinPort(*advertiser, peer.tag, any.cousinPrefix);
        // A process holds one pairing for each peer and service: the new one
        // replaces an old one that could not be taken back yet.
        std::erase_if(streams, [&](const auto& entry) {
          return entry.second.drop && entry.second.subscriberUUID == stream.subscriberUUID &&
                 entry.second.advertiserAddress == stream.advertiserAddress && entry.second.service == service;
        });
        best = &streams.emplace(stream.secret, stream).first->second;
      }
    }
    if (best == nullptr) return;
    kept.insert(best->secret);
    const bool handedOver = best->held && nowMs - best->heldSinceMs >= prodigyFleetPairingOverlapMs;
    for (Stream *stream : held)
      if (stream != best && stream->held && !handedOver) kept.insert(stream->secret);
  }

  void deliverSubscriptions(const Members& members, int64_t nowMs)
  {
    for (auto it = streams.begin(); it != streams.end();)
    {
      Stream& stream = it->second;
      const FleetPairingMember *member = members.find(stream.subscriberUUID);
      const FleetHeldPairing pairing = {stream.secret, stream.advertiserAddress, stream.service, stream.port, stream.otherGroup};
      if (stream.drop)
      {
        // The other cluster hears of it only once the subscriber has let go. A
        // process that is gone holds nothing.
        const bool taken = !stream.held || member == nullptr || host.subscription(*member, pairing, false) || !member->alive;
        it = taken ? streams.erase(it) : std::next(it);
        continue;
      }
      if (stream.granted && !stream.held && member != nullptr && member->subscribes && routed(*member, stream.tag) &&
          host.subscription(*member, pairing, true))
      {
        stream.held = true;
        stream.heldSinceMs = nowMs;
      }
      ++it;
    }
  }

  // ---- advertisements of local members

  // The result of a pairing another cluster wants, before it is installed.
  ProdigyFleetGrantResult judge(const FleetPairingMember *member, const ProdigyFleetPairing& pairing, uint8_t tag) const
  {
    if (member == nullptr || !member->alive || !member->advertises) return ProdigyFleetGrantResult::unknownAdvertiser;
    if (!replicates(*member, tag) || pairing.service != member->cousin() || pairing.subscriberApplicationID != member->applicationID ||
        pairing.subscriberShardGroup >= maxStatefulShardGroups || prodigyFleetAddressTag(pairing.subscriberAddress) != tag)
      return ProdigyFleetGrantResult::notShared;
    return ProdigyFleetGrantResult::installed;
  }

  void deliverAdvertisements(const Members& members)
  {
    // What each member should hold, by the subscriber's address. A process
    // holds one pairing for each peer and service, so of two for the same
    // address the one it has stays.
    std::map<std::pair<uint128_t, uint128_t>, const ProdigyFleetPairing *> due = {};
    for (auto& [tag, peer] : peers)
    {
      peer.results.clear();
      peer.advertising = 0;
      if (!peer.wanted.complete) continue;
      for (const auto& [secret, pairing] : peer.wanted.entries)
      {
        const FleetPairingMember *member = members.find(pairing.advertiserUUID);
        const ProdigyFleetGrantResult result = judge(member, pairing, tag);
        if (result != ProdigyFleetGrantResult::installed)
        {
          peer.results[secret] = result;
          continue;
        }
        peer.results[secret] = ProdigyFleetGrantResult::failed;
        auto [it, first] = due.emplace(std::make_pair(member->uuid, pairing.subscriberAddress), &pairing);
        if (!first && heldBy(member->advertisements, it->second->secret) == nullptr &&
            (heldBy(member->advertisements, secret) != nullptr || secret < it->second->secret)) it->second = &pairing;
      }
    }
    for (const FleetPairingMember& member : members.all)
    {
      for (const FleetHeldPairing& held : member.advertisements)
      {
        const uint8_t tag = prodigyFleetAddressTag(held.address);
        Peer *peer = peerOf(tag);
        auto wanted = due.find({member.uuid, held.address});
        const bool stays = peer != nullptr && member.alive && replicates(member, tag) && held.service == member.cousin() &&
                           (!peer->wanted.complete || (wanted != due.end() && wanted->second->secret == held.secret));
        if (!stays)
        {
          if (!host.advertisement(member, held, false)) leftovers = true;
          continue;
        }
        ++peer->advertising;
        if (!peer->wanted.complete) continue;
        peer->results[held.secret] = ProdigyFleetGrantResult::installed;
        due.erase(wanted);
      }
    }
    for (const auto& [key, pairing] : due)
    {
      const FleetPairingMember& member = *members.find(key.first);
      const uint8_t tag = prodigyFleetAddressTag(pairing->subscriberAddress);
      if (refusedAdvertisers.contains(member.uuid) || !routed(member, tag)) continue;
      const FleetHeldPairing half = {pairing->secret, pairing->subscriberAddress, pairing->service, 0, pairing->subscriberShardGroup};
      if (!host.advertisement(member, half, true)) continue;
      Peer& peer = *peerOf(tag);
      peer.results[pairing->secret] = ProdigyFleetGrantResult::installed;
      ++peer.advertising;
    }
  }

  // ---- messages

  template <typename Body>
  void send(Peer& peer, ProdigyFleetTopic topic, Body& body)
  {
    // One that is refused ends with the link, and the next one starts over.
    if (links->sendFleet(peer.tag, topic, body) == false) peer.up = false;
  }

  void report(Peer& peer, const Members& members, int64_t nowMs)
  {
    if (!peer.up) return;
    Vector<ProdigyFleetMember> listed = {};
    for (const FleetPairingMember& member : members.all)
    {
      if (!member.alive || !member.advertises || member.cousinPort == 0 || !replicates(member, peer.tag) ||
          empty.contains(member.applicationID)) continue;
      ProdigyFleetMember entry = {};
      entry.containerUUID = member.uuid;
      entry.address = member.address;
      entry.applicationID = member.applicationID;
      entry.shardGroup = member.shardGroup;
      entry.settledShardGroups = statedCount(peer, member.applicationID);
      entry.deploymentID = member.deploymentID;
      entry.leaving = member.leaving;
      entry.advertisements.push_back({member.cousin(), member.cousinPort});
      listed.push_back(entry);
    }
    peer.directoryOut.publish(listed, [&](ProdigyFleetDirectory& delta) { send(peer, ProdigyFleetTopic::directory, delta); });

    // An adopted pairing has no name for its advertiser before the directory.
    if (peer.up && peer.directoryFresh)
    {
      Vector<ProdigyFleetPairing> wanted = {};
      std::set<uint128_t> asked = {};
      for (auto& [secret, stream] : streams)
      {
        if (stream.tag != peer.tag || stream.advertiserUUID == 0) continue;
        asked.insert(secret);
        if (!stream.granted && !peer.asked.contains(secret)) stream.askedAtMs = nowMs;
        ProdigyFleetPairing pairing = {};
        pairing.secret = secret;
        pairing.service = stream.service;
        pairing.advertiserUUID = stream.advertiserUUID;
        pairing.subscriberUUID = stream.subscriberUUID;
        pairing.subscriberAddress = stream.subscriberAddress;
        pairing.subscriberApplicationID = stream.applicationID;
        pairing.subscriberShardGroup = stream.group;
        wanted.push_back(pairing);
      }
      peer.asked = std::move(asked);
      peer.wantedOut.publish(wanted, [&](ProdigyFleetWanted& delta) { send(peer, ProdigyFleetTopic::wanted, delta); });
    }

    if (peer.up && peer.wantedFresh && peer.wanted.complete)
    {
      ProdigyFleetGranted granted = {};
      granted.wantedGeneration = peer.wanted.generation;
      for (const auto& [secret, result] : peer.results)
      {
        if (!peer.wanted.entries.contains(secret)) continue;
        auto [it, first] = peer.answered.emplace(secret, result);
        if (!first && it->second == result) continue;
        it->second = result;
        granted.grants.push_back({secret, result});
      }
      if (!granted.grants.empty()) send(peer, ProdigyFleetTopic::granted, granted);
    }
  }
};
