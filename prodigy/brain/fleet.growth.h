#pragma once

// Clusters that copy a store hold the same data, so they add shard groups
// together. Each cluster says how many groups its copy has and how many it
// wants, and each works out the same target from what it hears: the largest
// count that any reachable cluster wants. No cluster decides for another.
//
//   Growing.     A group is added once every reachable cluster can place it.
//                Each then adds it in its own ordinary way, at about the same
//                time.
//   Unreachable. A cluster that can't be reached is not waited for. When it
//                returns it hears the larger count and adds what it lacks, one
//                group after the other.
//   No room.     A reachable cluster without the machines for the group holds
//                the others up. It and the cluster that asked both report who
//                lacks how many machines. A larger budget ends it.
//   No answer.   A reachable cluster that doesn't say whether it has room is
//                waited for a short time only.
//
// Counts never shrink because of any of this. While they differ, the pairing
// rule (prodigyCousinGroupsPair) keeps every key on its way. Nothing here is
// stored: a new master asks its own stores and hears the other clusters again.

#include <algorithm>
#include <cstdint>
#include <map>

#include <prodigy/brain/fleet.links.h>
#include <services/prodigy.h>

// How long a reachable cluster may leave open whether it has room.
static constexpr int64_t prodigyFleetGrowthPatienceMs = 2 * 60 * 1000;
// How often room is looked for again while a group is wanted.
static constexpr int64_t prodigyFleetGrowthLookMs = 5 * 1000;
// A new, empty copy first adds the groups that the others have, and is filled
// after that. This is how long it may go without the next one before it is
// filled as it is.
static constexpr int64_t prodigyFleetGrowthEmptyMs = 10 * 60 * 1000;

enum class ProdigyFleetGrowthRoom : uint8_t {
  unknown = 0,  // nothing is wanted, or the inventory is not complete
  fits = 1,     // the next group can be placed now
  machines = 2, // machines are missing
  ordered = 3,  // machines are missing, and the budget pays for them
  maximum = 4   // the plan here allows no more groups
};

// One application of the sender that copies its data to the receiver.
struct ProdigyFleetGrowth {
  uint16_t applicationID = 0;
  uint32_t shardGroups = 0; // that exist, the newest maybe still filling
  uint32_t wanted = 0;      // at least shardGroups
  ProdigyFleetGrowthRoom room = ProdigyFleetGrowthRoom::unknown; // for one more than shardGroups
  uint32_t machinesMissing = 0; // beyond the sender's budget

  bool operator==(const ProdigyFleetGrowth&) const = default;

  bool valid(void) const
  {
    return applicationID != 0 && shardGroups != 0 && wanted >= shardGroups && wanted <= maxStatefulShardGroups &&
           room <= ProdigyFleetGrowthRoom::maximum && (machinesMissing == 0 || room == ProdigyFleetGrowthRoom::machines);
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetGrowth& growth)
{
  serializer.value2b(growth.applicationID);
  serializer.value4b(growth.shardGroups);
  serializer.value4b(growth.wanted);
  serializer.value1b(growth.room);
  serializer.value4b(growth.machinesMissing);
}

// ProdigyFleetTopic::growth. Always every application the two clusters share,
// ascending; it is sent when it changes.
struct ProdigyFleetGrowthReport {
  Vector<ProdigyFleetGrowth> applications;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetGrowthReport& report)
{
  serializer.container(report.applications, UINT16_MAX, [](auto& nested, ProdigyFleetGrowth& growth) { nested.object(growth); });
}

// A local store that copies its data to other clusters.
struct FleetGrowthStore {
  uint16_t applicationID = 0;
  const DeploymentFleet *fleet = nullptr;
  uint32_t shardGroups = 0;
  bool filling = false;      // the newest group is not finished
  bool wantsAnother = false; // by its own scaling rules
};

struct FleetGrowthPlacement {
  ProdigyFleetGrowthRoom room = ProdigyFleetGrowthRoom::unknown;
  uint32_t machinesMissing = 0;
};

// A cluster that holds up a shard group.
struct FleetGrowthShortage {
  uint16_t applicationID = 0;
  uint8_t tag = 0;
  uint32_t shardGroups = 0; // that it has
  ProdigyFleetGrowthRoom room = ProdigyFleetGrowthRoom::unknown;
  uint32_t machinesMissing = 0;
};

// What the growth needs from the Brain.
class FleetGrowthHost {
public:

  virtual ~FleetGrowthHost() = default;

  // The master, with its own inventory complete.
  virtual bool growthSettled(void) const = 0;
  virtual int64_t nowMs(void) const = 0;
  virtual uint8_t localTag(void) const = 0;
  virtual void growthStores(Vector<FleetGrowthStore>& stores) = 0;
  // Whether this cluster can place one more shard group now. Where machines
  // are missing it orders those that its budget pays for.
  virtual FleetGrowthPlacement placeShardGroup(uint16_t applicationID) = 0;
  // No shard group is wanted any more: what was ordered need not be.
  virtual void forgetShardGroup(uint16_t applicationID) { (void)applicationID; }
  // Adds the next shard group. False when the store isn't ready for one yet;
  // it is asked again.
  virtual bool addShardGroup(uint16_t applicationID) = 0;
};

class FleetGrowth final : public ProdigyFleetLinkUser {
public:

  explicit FleetGrowth(FleetGrowthHost& _host) : host(_host) {}

  ~FleetGrowth()
  {
    use(nullptr);
  }

  FleetGrowth(const FleetGrowth&) = delete;
  FleetGrowth& operator=(const FleetGrowth&) = delete;

  void use(ProdigyFleetLinks *_links)
  {
    if (links == _links) return;
    if (links != nullptr) links->useFleetTopic(ProdigyFleetTopic::growth, nullptr);
    links = _links;
    if (links != nullptr) links->useFleetTopic(ProdigyFleetTopic::growth, this);
  }

  void fleetPeerUp(uint8_t tag) override
  {
    const int64_t nowMs = host.nowMs();
    peers[tag] = Peer {.upAtMs = nowMs};
    drive(nowMs);
  }

  void fleetPeerDown(uint8_t tag) override
  {
    peers.erase(tag);
  }

  bool fleetMessage(uint8_t tag, ProdigyFleetTopic topic, const String& body) override
  {
    auto it = peers.find(tag);
    ProdigyFleetGrowthReport report = {};
    if (topic != ProdigyFleetTopic::growth || it == peers.end() || !ProdigyFleetLinks::readFleet(body, report)) return false;
    uint16_t before = 0;
    for (const ProdigyFleetGrowth& growth : report.applications)
    {
      if (!growth.valid() || growth.applicationID <= before) return false;
      before = growth.applicationID;
    }
    it->second.heard = true;
    it->second.said.clear();
    for (const ProdigyFleetGrowth& growth : report.applications) it->second.said.emplace(growth.applicationID, growth);
    drive(host.nowMs());
    return true;
  }

  void fleetChanged(void) override { drive(host.nowMs()); }
  void fleetTick(int64_t nowMs) override { drive(nowMs); }

  // Whether this store adds its shard groups here, together with other
  // clusters, and not by itself.
  bool governs(const DeploymentFleet& fleet) const
  {
    const ProdigyFleetRoster *roster = links != nullptr ? links->fleetRoster() : nullptr;
    if (roster == nullptr) return false;
    return std::any_of(roster->clusters.begin(), roster->clusters.end(), [&](const ProdigyFleetCluster& cluster) {
      return cluster.tag != host.localTag() && fleet.replicatesWith(cluster.tag);
    });
  }

  // Whether a shard group is due that this cluster has not added yet.
  bool wantsShardGroup(uint16_t applicationID) const
  {
    auto it = stores.find(applicationID);
    return it != stores.end() && it->second.target > it->second.shardGroups;
  }

  // Whether other clusters have shard groups that this one still lacks or
  // fills, and it is getting on with adding them. A cluster that was reached just now may
  // have some.
  bool addsMissingGroups(uint16_t applicationID, int64_t nowMs) const
  {
    auto it = stores.find(applicationID);
    if (it == stores.end()) return false;
    const Store& store = it->second;
    for (const auto& [tag, peer] : peers)
      if (store.sharedWith(tag) && !peer.heard && nowMs - peer.upAtMs < prodigyFleetGrowthPatienceMs) return true;
    return (store.present > store.shardGroups || store.filling) && store.placement.room != ProdigyFleetGrowthRoom::machines &&
           store.placement.room != ProdigyFleetGrowthRoom::maximum && nowMs - store.countSinceMs < prodigyFleetGrowthEmptyMs;
  }

  // Who holds up a shard group that this cluster wants, or this cluster itself
  // where any wants one.
  void shortages(Vector<FleetGrowthShortage>& found) const
  {
    const auto add = [&](uint16_t applicationID, uint8_t tag, uint32_t groups, ProdigyFleetGrowthRoom room, uint32_t missing) {
      if (room == ProdigyFleetGrowthRoom::machines || room == ProdigyFleetGrowthRoom::maximum)
        found.push_back({applicationID, tag, groups, room, missing});
    };
    for (const auto& [applicationID, store] : stores)
    {
      if (store.target > store.shardGroups)
        add(applicationID, host.localTag(), store.shardGroups, store.placement.room, store.placement.machinesMissing);
      for (const auto& [tag, peer] : peers)
      {
        const ProdigyFleetGrowth *said = store.sharedWith(tag) ? peer.find(applicationID) : nullptr;
        if (said != nullptr && store.wanted > said->shardGroups)
          add(applicationID, tag, said->shardGroups, said->room, said->machinesMissing);
      }
    }
  }

  String clusterName(uint8_t tag) const
  {
    String name = {};
    const ProdigyFleetRoster *roster = links != nullptr ? links->fleetRoster() : nullptr;
    const ProdigyFleetCluster *cluster = roster != nullptr ? roster->find(tag) : nullptr;
    if (cluster != nullptr && cluster->name.size() > 0) name.assign(cluster->name);
    else name.snprintf<"cluster {itoa}"_ctv>(uint32_t(tag));
    return name;
  }

  static String describe(const FleetGrowthShortage& shortage)
  {
    String text = {};
    if (shortage.room == ProdigyFleetGrowthRoom::maximum)
      text.snprintf<"has {itoa} shard groups and its plan allows no more, so no cluster that copies the store adds one"_ctv>(shortage.shardGroups);
    else
      text.snprintf<"needs {itoa} more machines for shard group {itoa} than its budget has, and the clusters that copy the store wait for it"_ctv>(
          shortage.machinesMissing, shortage.shardGroups + 1);
    return text;
  }

  // Why the shard group that this cluster wants has not been added.
  String waitsFor(uint16_t applicationID) const
  {
    Vector<FleetGrowthShortage> found = {};
    shortages(found);
    for (const FleetGrowthShortage& shortage : found)
    {
      if (shortage.applicationID != applicationID) continue;
      String text = clusterName(shortage.tag);
      text.append(" "_ctv);
      text.append(describe(shortage));
      return text;
    }
    String text = {};
    auto it = stores.find(applicationID);
    for (const auto& [tag, peer] : peers)
      if (const ProdigyFleetGrowth *said = it != stores.end() && it->second.sharedWith(tag) ? peer.find(applicationID) : nullptr;
          said != nullptr && said->room == ProdigyFleetGrowthRoom::ordered)
      {
        text.snprintf<"{} has ordered the machines that it needs for it"_ctv>(clusterName(tag));
        return text;
      }
    text.assign("the clusters that copy the store are getting ready to add it together"_ctv);
    return text;
  }

  // Called about once a second, and after each message.
  void drive(int64_t nowMs)
  {
    if (links == nullptr || !host.growthSettled())
    {
      stores.clear();
      return;
    }
    const uint8_t localTag = host.localTag();
    Vector<uint8_t> tags = {};
    if (const ProdigyFleetRoster *roster = links->fleetRoster(); roster != nullptr && localTag != 0)
      for (const ProdigyFleetCluster& cluster : roster->clusters)
        if (cluster.tag != localTag) tags.push_back(cluster.tag);
    std::erase_if(peers, [&](const auto& entry) { return std::find(tags.begin(), tags.end(), entry.first) == tags.end(); });
    if (tags.empty())
    {
      stores.clear();
      return;
    }
    for (uint8_t tag : tags)
      if (links->fleetPeerConnected(tag)) peers.try_emplace(tag, Peer {.upAtMs = nowMs});

    Vector<FleetGrowthStore> local = {};
    host.growthStores(local);
    std::erase_if(stores, [&](const auto& entry) {
      return std::none_of(local.begin(), local.end(), [&](const FleetGrowthStore& store) { return store.applicationID == entry.first; });
    });
    Vector<uint16_t> ready = {};
    for (const FleetGrowthStore& store : local)
      if (consider(store, tags, nowMs)) ready.push_back(store.applicationID);
    // Say it before growing: the others then see that this cluster had room.
    report(tags);
    for (uint16_t applicationID : ready) (void)host.addShardGroup(applicationID);
  }

private:

  struct Peer {
    int64_t upAtMs = 0;
    bool heard = false;
    std::map<uint16_t, ProdigyFleetGrowth> said;
    bool told = false;
    Vector<ProdigyFleetGrowth> toldLast;

    const ProdigyFleetGrowth *find(uint16_t applicationID) const
    {
      auto it = said.find(applicationID);
      return it == said.end() ? nullptr : &it->second;
    }
  };

  struct Store {
    Vector<uint8_t> tags; // of the clusters it copies to
    uint32_t shardGroups = 0;
    bool filling = false;
    uint32_t wanted = 0;  // by this cluster
    uint32_t present = 0; // the most that any reachable cluster has
    uint32_t target = 0;
    int64_t countSinceMs = 0;
    int64_t lookedAtMs = 0;
    FleetGrowthPlacement placement;
    // Clusters that have not said whether they have room, and since when.
    std::map<uint8_t, int64_t> silent;

    bool sharedWith(uint8_t tag) const
    {
      return std::find(tags.begin(), tags.end(), tag) != tags.end();
    }
  };

  FleetGrowthHost& host;
  ProdigyFleetLinks *links = nullptr;
  std::map<uint8_t, Peer> peers; // connected ones only
  std::map<uint16_t, Store> stores;

  // Works out the target of one store. True when its next shard group is to be
  // added now.
  bool consider(const FleetGrowthStore& local, const Vector<uint8_t>& tags, int64_t nowMs)
  {
    auto [it, first] = stores.try_emplace(local.applicationID);
    Store& store = it->second;
    if (first || store.shardGroups != local.shardGroups)
    {
      store.shardGroups = local.shardGroups;
      store.countSinceMs = nowMs;
      store.placement = {};
      store.lookedAtMs = 0;
      store.silent.clear();
    }
    store.filling = local.filling;
    store.tags.clear();
    for (uint8_t tag : tags)
      if (local.fleet->replicatesWith(tag)) store.tags.push_back(tag);
    if (store.tags.empty())
    {
      stores.erase(it);
      return false;
    }
    store.wanted = std::min(local.shardGroups + (local.wantsAnother ? 1u : 0u), maxStatefulShardGroups);
    store.present = local.shardGroups;
    store.target = store.wanted;
    for (const auto& [tag, peer] : peers)
    {
      const ProdigyFleetGrowth *said = store.sharedWith(tag) ? peer.find(local.applicationID) : nullptr;
      if (said == nullptr) continue;
      store.present = std::max(store.present, said->shardGroups);
      store.target = std::max(store.target, said->wanted);
    }
    if (store.target <= store.shardGroups)
    {
      if (store.lookedAtMs != 0) host.forgetShardGroup(local.applicationID);
      store.placement = {};
      store.lookedAtMs = 0;
      store.silent.clear();
      return false;
    }
    if (store.lookedAtMs == 0 || nowMs - store.lookedAtMs >= prodigyFleetGrowthLookMs)
    {
      store.placement = host.placeShardGroup(local.applicationID);
      store.lookedAtMs = nowMs;
    }
    if (store.placement.room != ProdigyFleetGrowthRoom::fits) return false;
    // What another cluster has already, this one adds without asking.
    return store.present > store.shardGroups || othersHaveRoom(local.applicationID, store, nowMs);
  }

  bool othersHaveRoom(uint16_t applicationID, Store& store, int64_t nowMs)
  {
    bool all = true;
    for (uint8_t tag : store.tags)
    {
      auto peer = peers.find(tag);
      const ProdigyFleetGrowth *said = peer == peers.end() ? nullptr : peer->second.find(applicationID);
      // Out of reach, or without the store.
      if (peer == peers.end() || (peer->second.heard && said == nullptr))
      {
        store.silent.erase(tag);
        continue;
      }
      if (said == nullptr || said->room == ProdigyFleetGrowthRoom::unknown)
      {
        if (nowMs - store.silent.emplace(tag, nowMs).first->second < prodigyFleetGrowthPatienceMs) all = false;
        continue;
      }
      store.silent.erase(tag);
      if (said->room != ProdigyFleetGrowthRoom::fits) all = false;
    }
    return all;
  }

  void report(const Vector<uint8_t>& tags)
  {
    for (uint8_t tag : tags)
    {
      auto connected = peers.find(tag);
      if (connected == peers.end()) continue;
      Peer& peer = connected->second;
      ProdigyFleetGrowthReport report = {};
      for (const auto& [applicationID, store] : stores)
        if (store.sharedWith(tag))
          report.applications.push_back({applicationID, store.shardGroups, store.wanted, store.placement.room, store.placement.machinesMissing});
      if (peer.told && std::equal(report.applications.begin(), report.applications.end(), peer.toldLast.begin(), peer.toldLast.end())) continue;
      // One that is refused ends with the link, and the next one starts over.
      peer.told = true;
      peer.toldLast = report.applications;
      (void)links->sendFleet(tag, ProdigyFleetTopic::growth, report);
    }
  }
};
