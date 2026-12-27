// Pairs shard groups of simulated clusters (prodigy/brain/fleet.pairing.h):
// which groups pair, that both ends hold the same pairing, and what lost
// links, masters, members, machines, clusters and growth leave behind.

#include <prodigy/brain/fleet.pairing.h>

#include <cstdio>
#include <deque>
#include <functional>
#include <memory>
#include <random>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  if (ok) std::printf("PASS: %s\n", name);
  else std::fprintf(stderr, "FAIL: %s\n", name);
  if (!ok) ++failures;
}

static constexpr uint16_t storeID = 0x2BC1;

struct StoreMember {
  FleetPairingMember member;
  DeploymentFleet fleet;
};

struct World;

// One cluster: its containers, and a master Brain that can be replaced.
struct Cluster final : FleetPairingHost, ProdigyFleetLinks {
  World& world;
  uint8_t tag;
  FleetPairingStanding now = FleetPairingStanding::settled;
  bool inFleet = true;
  bool addingGroups = false; // that the others have
  std::map<uint128_t, StoreMember> containers;
  std::set<uint128_t> cutOff;    // machines whose Neuron is out of reach
  std::set<uint128_t> unrouted;  // machines that have not confirmed the routing
  std::map<std::tuple<uint32_t, uint8_t>, ProdigyFleetReportedProgress> progress;
  ProdigyFleetRoster roster;
  ProdigyFleetLinkUser *user = nullptr;
  std::unique_ptr<FleetPairing> pairing;
  uint32_t withdrawnSubscriptions = 0, withdrawnAdvertisements = 0, madeSubscriptions = 0, refusedDials = 0;
  uint32_t blindNotices = 0; // that a member was given before its machine had the route

  Cluster(World& _world, uint8_t _tag) : world(_world), tag(_tag) { newMaster(); }
  Cluster(const Cluster&) = delete;
  ~Cluster() { pairing.reset(); }

  void newMaster(void)
  {
    pairing.reset();
    pairing = std::make_unique<FleetPairing>(*this);
    pairing->use(this);
  }

  uint128_t add(uint32_t group, uint32_t index, uint32_t settled, bool healthy = true)
  {
    static uint32_t serial = 0;
    ++serial;
    const uint128_t uuid = (uint128_t(tag) << 96) | (uint128_t(serial) * 0x9e3779b97f4a7c15ull);
    StoreMember& container = containers[uuid];
    container.fleet.scope = DeploymentFleetScope::every;
    container.fleet.replicate = true;
    FleetPairingMember& member = container.member;
    member.uuid = uuid;
    member.address = addressOf(tag, serial);
    member.machineUUID = 1000 + index;
    member.applicationID = storeID;
    member.deploymentID = 1;
    member.shardGroup = group;
    member.settledShardGroups = settled;
    member.cousinPrefix = MeshServices::generateStatefulService(storeID, MeshStatefulRole::cousins);
    member.cousinPort = uint16_t(2000 + serial % 60'000);
    member.alive = member.subscribes = true;
    member.healthy = member.advertises = healthy;
    return uuid;
  }

  static uint128_t addressOf(uint8_t tag, uint32_t serial)
  {
    uint8_t bytes[16] = {};
    std::memcpy(bytes, container_network_subnet6.value, sizeof(container_network_subnet6.value));
    bytes[11] = tag;
    bytes[13] = uint8_t(serial >> 16);
    bytes[14] = uint8_t(serial >> 8);
    bytes[15] = uint8_t(serial);
    uint128_t address = 0;
    std::memcpy(&address, bytes, 16);
    return address;
  }

  void grow(uint32_t groups)
  {
    for (uint32_t group = 0; group < groups; ++group)
      for (uint32_t index = 0; index < 3; ++index) add(group, index, groups);
  }

  void settle(uint32_t groups)
  {
    for (auto& [uuid, container] : containers) container.member.settledShardGroups = groups;
  }

  void say(uint32_t group, uint8_t toTag, uint64_t bytesBehind, uint64_t oldestMs = 0);

  StoreMember *at(uint128_t address)
  {
    for (auto& [uuid, container] : containers)
      if (container.member.address == address) return &container;
    return nullptr;
  }

  // FleetPairingHost
  FleetPairingStanding standing(void) const override { return now; }
  int64_t nowMs(void) const override;
  uint8_t localTag(void) const override { return tag; }

  void members(Vector<FleetPairingMember>& members) override
  {
    for (auto& [uuid, container] : containers)
    {
      container.member.fleet = &container.fleet;
      members.push_back(container.member);
      members.back().subscribes = container.member.subscribes && !cutOff.contains(container.member.machineUUID);
    }
  }

  static bool change(Vector<FleetHeldPairing>& held, const FleetHeldPairing& pairing, bool activate)
  {
    for (uint32_t index = 0; index < held.size(); ++index)
      if (held[index].address == pairing.address && held[index].service == pairing.service)
      {
        if (!activate && held[index].secret != pairing.secret) return true;
        held.erase(held.begin() + index);
        break;
      }
    if (activate) held.push_back(pairing);
    return true;
  }

  bool subscription(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate) override;

  bool advertisement(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate) override
  {
    if (cutOff.contains(member.machineUUID)) return false;
    if (!activate) ++withdrawnAdvertisements;
    else blindNotices += unrouted.contains(member.machineUUID);
    return change(containers.at(member.uuid).member.advertisements, pairing, activate);
  }

  bool addsMissingGroups(uint16_t) const override { return addingGroups; }

  // ProdigyFleetLinks
  const ProdigyFleetRoster *fleetRoster(void) const override { return inFleet ? &roster : nullptr; }
  uint8_t fleetTag(void) const override { return inFleet ? tag : 0; }
  bool fleetPeerConnected(uint8_t other) const override;
  bool fleetPeersTried(void) const override { return true; }
  bool sendFleetBody(uint8_t other, ProdigyFleetTopic topic, const String& body) override;
  bool fleetMachineReaches(uint128_t machineUUID, uint8_t) const override { return !unrouted.contains(machineUUID); }
  const ProdigyFleetReportedProgress *fleetProgress(uint16_t, uint32_t group, uint8_t from, uint8_t to) const override
  {
    auto it = progress.find({group, to});
    return from != tag || it == progress.end() ? nullptr : &it->second;
  }
  void useFleetTopic(ProdigyFleetTopic, ProdigyFleetLinkUser *_user) override { user = _user; }
};

struct World {
  int64_t nowMs = 1'000'000;
  std::map<uint8_t, std::unique_ptr<Cluster>> clusters;
  std::set<std::pair<uint8_t, uint8_t>> links; // both directions are listed
  struct Frame { ProdigyFleetTopic topic; String body; };
  std::map<std::pair<uint8_t, uint8_t>, std::deque<Frame>> frames;
  uint32_t protocolErrors = 0;
  bool strict = true; // a member is never told to dial one that would refuse

  explicit World(uint32_t count)
  {
    for (uint32_t tag = 1; tag <= count; ++tag) clusters[uint8_t(tag)] = std::make_unique<Cluster>(*this, uint8_t(tag));
    list();
    for (uint32_t a = 1; a <= count; ++a)
      for (uint32_t b = a + 1; b <= count; ++b) connect(uint8_t(a), uint8_t(b));
  }

  void list(void)
  {
    for (auto& [tag, cluster] : clusters)
    {
      cluster->roster.clusters.clear();
      for (auto& [other, member] : clusters)
        if (member->inFleet)
        {
          ProdigyFleetCluster entry = {};
          entry.tag = other;
          cluster->roster.clusters.push_back(entry);
        }
    }
  }

  Cluster& operator[](uint8_t tag) { return *clusters.at(tag); }

  void connect(uint8_t a, uint8_t b)
  {
    if (links.contains({a, b})) return;
    links.insert({a, b});
    links.insert({b, a});
    clusters.at(a)->user->fleetPeerUp(b);
    clusters.at(b)->user->fleetPeerUp(a);
  }

  void disconnect(uint8_t a, uint8_t b)
  {
    if (!links.contains({a, b})) return;
    links.erase({a, b});
    links.erase({b, a});
    frames[{a, b}].clear();
    frames[{b, a}].clear();
    clusters.at(a)->user->fleetPeerDown(b);
    clusters.at(b)->user->fleetPeerDown(a);
  }

  // The master of a cluster is lost. Its successor has the containers and no
  // links, and learns the rest from the inventories.
  void loseMaster(uint8_t tag)
  {
    for (auto& [other, cluster] : clusters)
      if (other != tag) disconnect(tag, other);
    clusters.at(tag)->newMaster();
  }

  bool deliverOne(std::mt19937_64 *random = nullptr)
  {
    Vector<std::pair<uint8_t, uint8_t>> waiting = {};
    for (auto& [way, queue] : frames)
      if (!queue.empty()) waiting.push_back(way);
    if (waiting.empty()) return false;
    const auto way = waiting[random ? (*random)() % waiting.size() : 0];
    Frame frame = std::move(frames[way].front());
    frames[way].pop_front();
    if (!clusters.at(way.second)->user->fleetMessage(way.first, frame.topic, frame.body))
    {
      ++protocolErrors;
      disconnect(way.first, way.second);
      connect(way.first, way.second);
    }
    return true;
  }

  void pump(std::mt19937_64 *random = nullptr)
  {
    for (uint32_t index = 0; index < 100'000 && deliverOne(random); ++index) {}
  }

  void run(uint32_t seconds, std::mt19937_64 *random = nullptr)
  {
    for (uint32_t second = 0; second < seconds; ++second)
    {
      nowMs += 1000;
      for (auto& [tag, cluster] : clusters) cluster->user->fleetTick(nowMs);
      pump(random);
    }
  }

  struct Pair {
    uint8_t from; // the advertiser's cluster
    uint32_t fromGroup;
    uint8_t to;
    uint32_t toGroup;
    auto operator<=>(const Pair&) const = default;
  };

  // Every pairing that both ends hold, and whether anything is held by one end
  // only or twice.
  std::map<Pair, uint128_t> pairs(bool& clean)
  {
    clean = true;
    std::map<Pair, uint128_t> found = {};
    uint32_t advertisements = 0, subscriptions = 0;
    for (auto& [tag, cluster] : clusters)
      for (auto& [uuid, container] : cluster->containers)
      {
        advertisements += container.member.advertisements.size();
        for (const FleetHeldPairing& held : container.member.subscriptions)
        {
          ++subscriptions;
          const uint8_t from = prodigyFleetAddressTag(held.address);
          StoreMember *advertiser = clusters.contains(from) ? clusters.at(from)->at(held.address) : nullptr;
          const FleetHeldPairing *half = nullptr;
          if (advertiser)
            for (const FleetHeldPairing& other : advertiser->member.advertisements)
              if (other.secret == held.secret) half = &other;
          if (half == nullptr || half->address != container.member.address || half->service != held.service ||
              half->peerShardGroup != container.member.shardGroup || held.port != advertiser->member.cousinPort ||
              held.service != advertiser->member.cousin() || held.peerShardGroup != advertiser->member.shardGroup)
          {
            clean = false;
            continue;
          }
          clean &= found.emplace(Pair {from, advertiser->member.shardGroup, tag, container.member.shardGroup}, held.secret).second;
        }
      }
    clean &= advertisements == subscriptions;
    return found;
  }

  // What the rule asks for among the live groups.
  std::set<Pair> due(void)
  {
    std::set<Pair> due = {};
    auto groups = [](Cluster& cluster, bool advertiser) {
      std::map<uint32_t, uint32_t> groups = {};
      for (auto& [uuid, container] : cluster.containers)
        if (container.member.alive && (!advertiser || container.member.advertises))
          groups[container.member.shardGroup] = container.member.settledShardGroups;
      return groups;
    };
    for (auto& [from, a] : clusters)
      for (auto& [to, b] : clusters)
        if (from != to && a->inFleet && b->inFleet)
          for (auto [fromGroup, fromCount] : groups(*a, true))
            for (auto [toGroup, toCount] : groups(*b, false))
              if (fromGroup == toGroup || fromGroup >= toCount || toGroup >= fromCount) due.insert({from, fromGroup, to, toGroup});
    return due;
  }

  bool settledExactly(void)
  {
    bool clean = false;
    const auto held = pairs(clean);
    const auto wanted = due();
    return clean && held.size() == wanted.size() &&
           std::all_of(held.begin(), held.end(), [&](const auto& entry) { return wanted.contains(entry.first); });
  }

  uint32_t withdrawn(void)
  {
    uint32_t count = 0;
    for (auto& [tag, cluster] : clusters) count += cluster->withdrawnSubscriptions + cluster->withdrawnAdvertisements;
    return count;
  }

  uint32_t blindNotices(void)
  {
    uint32_t count = 0;
    for (auto& [tag, cluster] : clusters) count += cluster->blindNotices;
    return count;
  }

  uint32_t refusedDials(void)
  {
    uint32_t count = 0;
    for (auto& [tag, cluster] : clusters) count += cluster->refusedDials;
    return count;
  }
};

int64_t Cluster::nowMs(void) const { return world.nowMs; }
bool Cluster::fleetPeerConnected(uint8_t other) const { return world.links.contains({tag, other}); }

bool Cluster::sendFleetBody(uint8_t other, ProdigyFleetTopic topic, const String& body)
{
  if (!world.links.contains({tag, other})) return false;
  World::Frame frame = {topic, {}};
  frame.body.assign(body);
  world.frames[{tag, other}].push_back(std::move(frame));
  return true;
}

void Cluster::say(uint32_t group, uint8_t toTag, uint64_t bytesBehind, uint64_t oldestMs)
{
  ProdigyFleetReportedProgress& said = progress[{group, toTag}];
  said.reportedAtMs = world.nowMs;
  said.progress.state = ProdigyCousinStreamState::streaming;
  said.progress.bytesBehind = bytesBehind;
  said.progress.oldestWaitingMs = oldestMs;
}

bool Cluster::subscription(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate)
{
  if (cutOff.contains(member.machineUUID)) return false;
  if (activate)
  {
    ++madeSubscriptions;
    blindNotices += unrouted.contains(member.machineUUID);
    StoreMember *advertiser = world.clusters.at(prodigyFleetAddressTag(pairing.address))->at(pairing.address);
    const bool admitted = advertiser && std::any_of(advertiser->member.advertisements.begin(), advertiser->member.advertisements.end(),
                                                    [&](const FleetHeldPairing& half) { return half.secret == pairing.secret; });
    if (!admitted) ++refusedDials;
  }
  else ++withdrawnSubscriptions;
  return change(containers.at(member.uuid).member.subscriptions, pairing, activate);
}

using Pairs = std::map<World::Pair, uint128_t>;

static Pairs pairsOf(World& world)
{
  bool clean = false;
  Pairs pairs = world.pairs(clean);
  return clean ? pairs : Pairs {};
}

static StoreMember *subscriberOf(World& world, uint8_t tag, uint32_t group, uint8_t from)
{
  for (auto& [uuid, container] : world[tag].containers)
    if (container.member.shardGroup == group)
      for (const FleetHeldPairing& held : container.member.subscriptions)
        if (prodigyFleetAddressTag(held.address) == from) return &container;
  return nullptr;
}

static StoreMember *advertiserOf(World& world, uint8_t tag, uint32_t group, uint8_t to)
{
  for (auto& [uuid, container] : world[tag].containers)
    if (container.member.shardGroup == group)
      for (const FleetHeldPairing& held : container.member.advertisements)
        if (prodigyFleetAddressTag(held.address) == to) return &container;
  return nullptr;
}

static void rule(void)
{
  // One store with 2 groups and one with 4.
  bool ok = true;
  for (uint32_t group = 0; group < 2; ++group)
    for (uint32_t other = 0; other < 4; ++other)
    {
      const bool pairs = prodigyCousinGroupsPair(group, 2, other, 4);
      ok &= pairs == (group == other || other >= 2) && pairs == prodigyCousinGroupsPair(other, 4, group, 2);
    }
  expect(ok, "a_group_pairs_with_its_number_and_with_those_its_keys_moved_to");
  expect(prodigyCousinGroupsPair(2, 2, 2, 4) && prodigyCousinGroupsPair(0, 2, 2, 4) && !prodigyCousinGroupsPair(0, 3, 2, 4),
         "a_growing_group_does_not_end_the_older_pairings");
}

static void equalAndUnequalCounts(void)
{
  World world(3);
  for (uint8_t tag = 1; tag <= 3; ++tag) world[tag].grow(2);
  world.run(3);
  expect(world.settledExactly() && pairsOf(world).size() == 12, "each_group_holds_one_stream_for_each_direction_and_cluster");
  expect(world.refusedDials() == 0 && world.withdrawn() == 0, "no_subscriber_dials_before_the_advertiser_knows_it");
  ProdigyFleetPeerStatus status = {};
  status.tag = 2;
  world[1].pairing->fleetPeerStatus(status);
  expect(status.pairings == 4 && status.pairingsWaiting == 0, "the_status_counts_both_directions");

  World uneven(2);
  uneven[1].grow(2);
  uneven[2].grow(4);
  uneven.run(3);
  expect(uneven.settledExactly() && pairsOf(uneven).size() == 12, "extra_groups_pair_with_every_group_their_keys_came_from");
}

static void sharing(void)
{
  World world(3);
  for (uint8_t tag = 1; tag <= 3; ++tag)
  {
    world[tag].grow(1);
    for (auto& [uuid, container] : world[tag].containers)
    {
      container.fleet.scope = DeploymentFleetScope::named;
      container.fleet.tags.push_back(1);
      container.fleet.tags.push_back(2);
    }
  }
  world.run(3);
  expect(pairsOf(world).size() == 2 && subscriberOf(world, 3, 0, 1) == nullptr && advertiserOf(world, 1, 0, 3) == nullptr,
         "a_cluster_outside_the_plan_pairs_with_nobody");
  for (uint8_t tag = 1; tag <= 2; ++tag)
    for (auto& [uuid, container] : world[tag].containers) container.fleet.replicate = false;
  world.run(3);
  bool clean = false;
  expect(world.pairs(clean).empty() && clean, "a_store_that_stops_replicating_is_unpaired");
}

// What a cluster asks for is checked against the plans here.
static void hostilePeer(void)
{
  World world(3);
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].grow(1);
  world.run(2);
  const FleetPairingMember& target = world[1].containers.begin()->second.member;
  const uint32_t before = target.advertisements.size();
  ProdigyFleetWanted wanted = {};
  wanted.generation = 100;
  auto ask = [&](uint128_t secret, uint64_t service, uint128_t address, uint16_t application) {
    ProdigyFleetPairing pairing = {};
    pairing.secret = secret;
    pairing.service = service;
    pairing.advertiserUUID = target.uuid;
    pairing.subscriberUUID = 9;
    pairing.subscriberAddress = address;
    pairing.subscriberApplicationID = application;
    pairing.subscriberShardGroup = 0;
    wanted.upserts.push_back(pairing);
  };
  const uint64_t clients = MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(storeID, MeshStatefulRole::clients), 0);
  ask(1, clients, Cluster::addressOf(3, 70), storeID);
  ask(2, target.cousin(), Cluster::addressOf(2, 70), storeID); // another cluster's container
  ask(3, target.cousin(), Cluster::addressOf(1, 70), storeID); // one of ours
  ask(4, target.cousin(), 12345, storeID);
  ask(5, target.cousin(), Cluster::addressOf(3, 71), storeID + 1);
  String body = {};
  BitseryEngine::serialize(body, wanted);
  world.pump();
  expect(world[1].user->fleetMessage(3, ProdigyFleetTopic::wanted, body) && target.advertisements.size() == before,
         "a_cluster_cannot_ask_for_a_client_role_or_for_an_address_that_is_not_its_own");
  ProdigyFleetGranted answer = {};
  expect(!world.frames[{1, 3}].empty() && world.frames[{1, 3}].back().topic == ProdigyFleetTopic::granted &&
             ProdigyFleetLinks::readFleet(world.frames[{1, 3}].back().body, answer) && answer.grants.size() == 5 &&
             std::all_of(answer.grants.begin(), answer.grants.end(), [](const auto& grant) { return grant.result == ProdigyFleetGrantResult::notShared; }),
         "each_refused_pairing_is_answered");
  body.assign("nonsense"_ctv);
  expect(!world[1].user->fleetMessage(3, ProdigyFleetTopic::directory, body), "a_malformed_message_is_a_protocol_error");
}

static void linkAndMasterLoss(void)
{
  World world(2);
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].grow(2);
  world.run(2);
  const Pairs before = pairsOf(world);
  world.disconnect(1, 2);
  world.run(100);
  expect(before.size() == 4 && pairsOf(world) == before && world.withdrawn() == 0, "a_lost_link_changes_no_pairing");

  // A member dies meanwhile: its stream waits for the link, nothing else moves.
  StoreMember *lost = subscriberOf(world, 1, 0, 2);
  world[1].containers.erase(lost->member.uuid);
  world.run(5);
  expect(subscriberOf(world, 1, 0, 2) == nullptr && subscriberOf(world, 1, 1, 2) != nullptr, "a_new_pairing_waits_for_the_link");
  world.connect(1, 2);
  world.run(1);
  Pairs after = pairsOf(world);
  uint32_t same = 0;
  for (const auto& [pair, secret] : before) same += after.contains(pair) && after[pair] == secret;
  expect(world.settledExactly() && same >= 2, "the_link_returns_and_only_the_lost_member_is_paired_again");

  // The master is lost, with the link up again before its inventories are in.
  const Pairs working = pairsOf(world);
  const uint32_t withdrawn = world.withdrawn();
  world[1].now = FleetPairingStanding::recovering;
  world.loseMaster(1);
  std::map<uint128_t, StoreMember> all = world[1].containers;
  world[1].containers.clear(); // no inventory yet
  world.connect(1, 2);
  world.run(50);
  world[1].containers = all;
  expect(world[2].withdrawnAdvertisements + world[2].withdrawnSubscriptions <= withdrawn && world.withdrawn() == withdrawn,
         "a_recovering_master_says_nothing_yet");
  world[1].now = FleetPairingStanding::settled;
  world.run(3);
  expect(pairsOf(world) == working && world.withdrawn() == withdrawn, "a_new_master_adopts_the_pairings_its_containers_hold");
  world.loseMaster(1);
  world.loseMaster(2);
  world.run(3);
  expect(pairsOf(world) == working && world.withdrawn() == withdrawn, "both_masters_can_be_new_without_the_link");
  world.connect(1, 2);
  world.run(3);
  expect(pairsOf(world) == working && world.withdrawn() == withdrawn, "two_new_masters_agree_on_the_pairings_that_exist");

  // Demoted, then master again: what it remembered is void.
  world[2].now = FleetPairingStanding::none;
  world.disconnect(1, 2);
  world.run(1);
  world[2].now = FleetPairingStanding::settled;
  world.connect(1, 2);
  world.run(3);
  expect(pairsOf(world) == working && world.protocolErrors == 0, "a_master_that_returns_starts_from_the_inventories");
}

static void failover(void)
{
  World world(2);
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].grow(1);
  world.run(2);

  world[1].containers.erase(subscriberOf(world, 1, 0, 2)->member.uuid);
  world.run(1);
  expect(world.settledExactly(), "another_member_takes_over_from_a_lost_subscriber");
  world[2].containers.erase(advertiserOf(world, 2, 0, 1)->member.uuid);
  world.run(1);
  expect(world.settledExactly(), "another_member_takes_over_from_a_lost_advertiser");

  // A crashed subscriber hands over; it is not broken off first.
  World planned(2);
  for (uint8_t tag = 1; tag <= 2; ++tag) planned[tag].grow(1);
  planned.run(2);
  StoreMember *crashed = subscriberOf(planned, 1, 0, 2);
  crashed->member.crashed = true;
  crashed->member.healthy = false;
  planned.run(2);
  bool clean = false;
  uint32_t streams = 0;
  for (auto& [uuid, container] : planned[1].containers) streams += container.member.subscriptions.size();
  expect(streams == 2 && !crashed->member.subscriptions.empty() && planned.withdrawn() == 0, "the_new_stream_is_made_before_the_old_one_ends");
  planned.run(12);
  expect(crashed->member.subscriptions.empty() && planned.settledExactly(), "the_old_stream_ends_after_the_overlap");
  crashed->member.crashed = false;
  crashed->member.healthy = true;
  const uint32_t withdrawn = planned.withdrawn();
  planned.run(30);
  expect(planned.withdrawn() == withdrawn, "a_member_that_recovers_takes_nothing_back");

  StoreMember *leaving = advertiserOf(planned, 2, 0, 1);
  leaving->member.leaving = true;
  planned.run(2);
  expect(!leaving->member.advertisements.empty() && planned.withdrawn() == withdrawn, "a_leaving_advertiser_serves_until_another_does");
  planned.run(12);
  expect(leaving->member.advertisements.empty() && !planned.pairs(clean).empty() && clean && planned.settledExactly(),
         "a_leaving_advertiser_is_released");

  // The only member of a group that is leaving keeps its stream.
  World alone(2);
  alone[1].add(0, 0, 1);
  alone[2].add(0, 0, 1);
  alone[1].containers.begin()->second.member.leaving = true;
  alone[2].containers.begin()->second.member.crashed = true;
  alone.run(60);
  expect(alone.settledExactly() && alone.withdrawn() == 0, "a_last_member_is_used_until_it_is_gone");
}

static void firstCopy(void)
{
  // A new cluster: its members subscribe while they start, one of them copies
  // for the group, and becoming healthy does not move the stream.
  World world(2);
  world[1].grow(1);
  for (uint32_t index = 0; index < 3; ++index) world[2].add(0, index, 1, false);
  world.run(2);
  StoreMember *copying = subscriberOf(world, 2, 0, 1);
  expect(copying != nullptr && subscriberOf(world, 1, 0, 2) == nullptr, "a_starting_member_follows_the_other_cluster_before_it_can_be_dialled");
  for (auto& [uuid, container] : world[2].containers)
    if (&container != copying) container.member.healthy = container.member.advertises = true;
  world.run(30);
  expect(subscriberOf(world, 2, 0, 1) == copying && world.settledExactly() && world.withdrawn() == 0, "a_copy_in_progress_is_not_moved");
}

static void forwardingAndNeurons(void)
{
  World world(2);
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].grow(1);
  for (uint32_t index = 0; index < 3; ++index) world[1].unrouted.insert(1000 + index);
  world.run(5);
  expect(pairsOf(world).empty() && world[1].madeSubscriptions == 0 && world[2].madeSubscriptions == 0,
         "nothing_is_announced_on_a_machine_without_the_route");
  world[1].unrouted.clear();
  world[1].user->fleetMachineRouted(1000);
  world.pump();
  world.run(1);
  expect(world.settledExactly() && world.refusedDials() == 0 && world.blindNotices() == 0, "pairings_follow_the_route");

  // A withdrawal that cannot reach the Neuron is kept until it can, and the
  // other cluster hears of it only then.
  StoreMember *old = subscriberOf(world, 1, 0, 2);
  const uint128_t machine = old->member.machineUUID;
  world[1].cutOff.insert(machine);
  world.run(5);
  expect(world.settledExactly() && world.withdrawn() == 0, "a_Neuron_out_of_reach_changes_nothing");
  old->member.crashed = true;
  world.run(20);
  bool clean = false;
  const Pairs pairs = world.pairs(clean);
  expect(!old->member.subscriptions.empty() && !clean && pairs.size() == 2, "an_old_stream_stays_paired_until_it_can_be_taken_back");
  world[1].cutOff.erase(machine);
  world.run(1);
  expect(old->member.subscriptions.empty() && world.settledExactly(), "it_is_taken_back_when_the_Neuron_returns");

  // A machine that was away during a change of master brings back a stream
  // that its group has replaced.
  StoreMember *away = subscriberOf(world, 1, 0, 2);
  const StoreMember kept = *away;
  world[1].containers.erase(kept.member.uuid);
  world.run(2);
  world[1].containers[kept.member.uuid] = kept;
  world.run(1);
  expect(world.settledExactly() && world[1].containers[kept.member.uuid].member.subscriptions.empty(), "a_stale_stream_is_taken_back");
}

static void growth(void)
{
  // Cluster 1 grows from 2 groups to 3 beside a cluster with 4.
  World world(2);
  world[1].grow(2);
  world[2].grow(4);
  world.run(2);
  const Pairs before = pairsOf(world);
  for (uint32_t index = 0; index < 3; ++index) world[1].add(2, index, 2, false);
  world.run(2);
  Pairs during = pairsOf(world);
  expect(world.settledExactly() && during.contains({2, 0, 1, 2}) == false && during.contains({2, 2, 1, 2}) && during.contains({2, 3, 1, 2}),
         "a_new_group_follows_the_other_cluster_while_it_is_filled");
  expect(std::all_of(before.begin(), before.end(), [&](const auto& entry) { return during.contains(entry.first) && during[entry.first] == entry.second; }) &&
             world.withdrawn() == 0, "growth_ends_no_pairing");
  for (auto& [uuid, container] : world[1].containers) container.member.healthy = container.member.advertises = true;
  world[1].settle(3);
  world[1].say(0, 2, 0);
  world[1].say(1, 2, 0);
  world.run(10);
  during = pairsOf(world);
  expect(during.contains({1, 0, 2, 2}) && during.contains({1, 2, 2, 2}) && world.withdrawn() == 0, "older_groups_stay_paired_until_their_writes_have_arrived");
  world[1].say(0, 2, 0);
  world[1].say(1, 2, 77);
  world.loseMaster(1);
  world.connect(1, 2);
  world.run(3);
  expect(pairsOf(world) == during && world.withdrawn() == 0, "a_new_master_knows_that_growth_had_not_been_settled");
  world.run(3);
  world[1].say(0, 2, 0);
  world[1].say(1, 2, 77, 60'000);
  world.run(1);
  expect(pairsOf(world) == during, "a_write_from_before_holds_them");
  // Clients go on writing, so something is always on its way.
  world.run(10);
  world[1].say(0, 2, 0);
  world[1].say(1, 2, 77, 1'000);
  world.run(1);
  const Pairs after = pairsOf(world);
  expect(world.settledExactly() && !after.contains({1, 0, 2, 2}) && !after.contains({2, 2, 1, 1}) && after.contains({1, 2, 2, 2}) &&
             after.contains({1, 0, 2, 3}), "then_the_group_with_the_same_number_takes_over");
  world.loseMaster(1);
  world.connect(1, 2);
  const uint32_t withdrawn = world.withdrawn();
  world.run(5);
  expect(pairsOf(world) == after && world.withdrawn() == withdrawn, "a_settled_count_survives_a_new_master");
}

// A cluster that joins has one small group, and the others have three.
static void emptyStore(void)
{
  World world(3);
  world[1].grow(3);
  world[2].grow(3);
  world[3].grow(1);
  world[3].addingGroups = true;
  world.run(30);
  const Pairs older = pairsOf(world);
  expect(older.size() == 6 && std::none_of(older.begin(), older.end(), [](const auto& pair) { return pair.first.from == 3 || pair.first.to == 3; }),
         "an_empty_store_does_not_pair_before_it_has_the_groups");
  for (uint32_t index = 0; index < 3; ++index) world[3].add(1, index, 1);
  world.run(5);
  world[3].settle(2);
  for (uint32_t index = 0; index < 3; ++index) world[3].add(2, index, 2);
  world.run(5);
  // The Brain learns both in one turn.
  world[3].settle(3);
  world[3].addingGroups = false;
  world.run(20);
  expect(world.settledExactly() && pairsOf(world).size() == 18, "then_each_group_pairs_with_its_number_only");
  world[3].addingGroups = true;
  world[1].add(0, 3, 3);
  world.run(20);
  expect(world.settledExactly() && pairsOf(world).size() == 18 && world.withdrawn() == 0, "a_store_that_has_paired_stays_paired_while_it_adds_groups");
}

static void refusals(void)
{
  World world(2);
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].grow(1);
  world.run(1);
  StoreMember *refused = subscriberOf(world, 1, 0, 2);
  const uint64_t service = refused->member.subscriptions[0].service;
  expect(world[1].pairing->refused(refused->member.uuid, service, false, world.nowMs) &&
             !world[1].pairing->refused(refused->member.uuid, 5, false, world.nowMs), "a_refusal_names_a_pairing_of_ours");
  world.run(2);
  expect(world.settledExactly() && subscriberOf(world, 1, 0, 2) != refused, "a_refused_subscription_goes_to_another_member");
  StoreMember *advertiser = advertiserOf(world, 2, 0, 1);
  world[2].pairing->refused(advertiser->member.uuid, service, true, world.nowMs);
  advertiser->member.advertisements.clear();
  for (auto& [uuid, container] : world[1].containers) container.member.subscriptions.clear();
  world.loseMaster(1);
  world.connect(1, 2);
  world.run(3);
  expect(world.settledExactly() && advertiserOf(world, 2, 0, 1) != advertiser, "an_advertiser_that_cannot_be_told_is_passed_over");
}

static void clusterLeaves(void)
{
  World world(3);
  for (uint8_t tag = 1; tag <= 3; ++tag) world[tag].grow(1);
  world.run(2);
  world.disconnect(1, 3);
  world.disconnect(2, 3);
  world.run(10);
  expect(pairsOf(world).size() == 6, "a_cluster_that_is_away_keeps_its_pairings");
  world[3].inFleet = false;
  world.list();
  world.run(2);
  bool clean = false;
  expect(world.pairs(clean).size() == 2 && clean && world.settledExactly(), "a_removed_cluster_is_unpaired_on_both_sides");
}

static void largeSets(void)
{
  // The sets go out in parts; a part is not taken for the whole.
  World world(2);
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].grow(1);
  world.run(1);
  const Pairs before = pairsOf(world);
  world.disconnect(1, 2);
  world.connect(1, 2);
  world.frames[{1, 2}].clear();
  Vector<ProdigyFleetMember> members = {};
  for (auto& [uuid, container] : world[1].containers)
  {
    const FleetPairingMember& member = container.member;
    ProdigyFleetMember entry = {};
    entry.containerUUID = uuid;
    entry.address = member.address;
    entry.applicationID = storeID;
    entry.shardGroup = 0;
    entry.settledShardGroups = 1;
    entry.advertisements.push_back({member.cousin(), member.cousinPort});
    members.push_back(entry);
  }
  ProdigyFleetPublisher<ProdigyFleetMember> publisher(1);
  Vector<String> parts = {};
  publisher.publish(members, [&](ProdigyFleetDirectory& delta) { BitseryEngine::serialize(parts.emplace_back(), delta); });
  bool kept = parts.size() == 3;
  for (const String& part : parts)
  {
    kept &= world[2].user->fleetMessage(1, ProdigyFleetTopic::directory, part);
    kept &= pairsOf(world) == before;
  }
  expect(kept && world.withdrawn() == 0, "a_directory_in_parts_ends_no_pairing");
}

// Random losses, returns, growth and new masters; then quiet. Whatever
// happened, exactly the due pairings are left, held by both ends.
static void random(uint64_t seed)
{
  std::mt19937_64 random(seed);
  World world(3);
  auto dice = [&](uint32_t sides) { return uint32_t(random() % sides); };
  std::map<uint8_t, uint32_t> groups = {};
  for (uint8_t tag = 1; tag <= 3; ++tag) world[tag].grow(groups[tag] = 1 + dice(3));
  auto each = [&](Cluster& cluster) -> StoreMember * {
    if (cluster.containers.empty()) return nullptr;
    return &std::next(cluster.containers.begin(), dice(cluster.containers.size()))->second;
  };
  for (uint32_t step = 0; step < 150; ++step)
  {
    const uint8_t tag = uint8_t(1 + dice(3)), other = uint8_t(1 + (tag + dice(2)) % 3);
    Cluster& cluster = world[tag];
    switch (dice(12))
    {
      case 0: world.disconnect(tag, other); break;
      case 1: world.connect(tag, other); break;
      case 2:
        world.loseMaster(tag);
        if (dice(2)) cluster.now = FleetPairingStanding::recovering;
        break;
      case 3: cluster.now = FleetPairingStanding::settled; break;
      case 4:
        if (StoreMember *lost = each(cluster))
        {
          const uint32_t group = lost->member.shardGroup;
          cluster.containers.erase(lost->member.uuid);
          cluster.add(group, dice(3), groups[tag], dice(2));
        }
        break;
      case 5: if (StoreMember *any = each(cluster)) any->member.leaving = !any->member.leaving; break;
      case 6: if (StoreMember *any = each(cluster)) any->member.healthy = !(any->member.crashed = !any->member.crashed); break;
      case 7: if (StoreMember *any = each(cluster)) any->member.advertises = !any->member.advertises; break;
      case 8: cluster.cutOff.insert(1000 + dice(3)); break;
      case 9: cluster.cutOff.clear(); break;
      case 10: if (dice(2)) cluster.unrouted.insert(1000 + dice(3)); else cluster.unrouted.clear(); break;
      case 11:
        if (groups[tag] < 5)
        {
          for (uint32_t index = 0; index < 3; ++index) cluster.add(groups[tag], index, groups[tag]);
          ++groups[tag];
        }
        break;
    }
    for (uint32_t count = dice(6); count > 0; --count) world.deliverOne(&random);
    if (dice(2)) world.run(1 + dice(12), &random);
  }
  for (uint8_t tag = 1; tag <= 3; ++tag)
  {
    Cluster& cluster = world[tag];
    cluster.now = FleetPairingStanding::settled;
    cluster.cutOff.clear();
    cluster.unrouted.clear();
    cluster.settle(groups[tag]);
    for (auto& [uuid, container] : cluster.containers)
    {
      container.member.leaving = container.member.crashed = false;
      container.member.healthy = container.member.advertises = true;
    }
    for (uint8_t other = 1; other <= 3; ++other)
      if (other != tag) world.connect(tag, other);
  }
  for (uint32_t round = 0; round < 4; ++round)
  {
    for (uint8_t tag = 1; tag <= 3; ++tag)
      for (uint32_t group = 0; group < groups[tag]; ++group)
        for (uint8_t other = 1; other <= 3; ++other) world[tag].say(group, other, 0);
    world.run(20, &random);
  }
  const uint32_t withdrawn = world.withdrawn(), refused = world.refusedDials();
  world.run(60, &random);
  if (!world.settledExactly() || world.withdrawn() != withdrawn || world.refusedDials() != refused || world.protocolErrors != 0 || world.blindNotices() != 0)
  {
    std::fprintf(stderr, "seed %llu: exact=%d errors=%u\n", (unsigned long long)seed, int(world.settledExactly()), world.protocolErrors);
    expect(false, "random_losses_leave_exactly_the_due_pairings");
  }
}

int main(void)
{
  rule();
  equalAndUnequalCounts();
  sharing();
  hostilePeer();
  linkAndMasterLoss();
  failover();
  firstCopy();
  forwardingAndNeurons();
  growth();
  emptyStore();
  refusals();
  clusterLeaves();
  largeSets();
  const int before = failures;
  for (uint64_t seed = 1; seed <= 300; ++seed) random(seed);
  expect(failures == before, "random_losses_leave_exactly_the_due_pairings");
  std::printf("%s\n", failures == 0 ? "all passed" : "FAILED");
  return failures == 0 ? 0 : 1;
}
