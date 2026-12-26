// Simulated clusters that copy a store add its shard groups together
// (prodigy/brain/fleet.growth.h): with budgets, lost links, new masters and
// groups that take time to fill.

#include <prodigy/brain/fleet.growth.h>

#include <cstdio>
#include <deque>
#include <memory>
#include <random>
#include <set>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  if (ok) std::printf("PASS: %s\n", name);
  else std::fprintf(stderr, "FAIL: %s\n", name);
  if (!ok) ++failures;
}

static constexpr uint16_t storeID = 0x2BC1;

struct World;

struct Cluster final : FleetGrowthHost, ProdigyFleetLinks {
  World& world;
  uint8_t tag;
  bool settled = true;
  bool deployed = true;
  bool ready = true;      // the newest group is healthy
  bool undecided = false; // the inventory is not complete
  bool filling = false;
  bool wants = false;
  uint32_t groups = 1;
  uint32_t machines = 1'000; // for further groups, three each
  uint32_t maximum = maxStatefulShardGroups;
  uint32_t looks = 0;
  int64_t grewAtMs = 0;
  DeploymentFleet fleet;
  ProdigyFleetRoster roster;
  ProdigyFleetLinkUser *user = nullptr;
  std::unique_ptr<FleetGrowth> growth;

  Cluster(World& _world, uint8_t _tag) : world(_world), tag(_tag)
  {
    fleet.scope = DeploymentFleetScope::every;
    fleet.replicate = true;
    newMaster();
  }
  Cluster(const Cluster&) = delete;

  void newMaster(void)
  {
    growth.reset();
    growth = std::make_unique<FleetGrowth>(*this);
    growth->use(this);
    wants = false;
  }

  // FleetGrowthHost
  bool growthSettled(void) const override { return settled; }
  int64_t nowMs(void) const override;
  uint8_t localTag(void) const override { return tag; }
  void growthStores(Vector<FleetGrowthStore>& stores) override
  {
    if (deployed) stores.push_back({storeID, &fleet, groups, filling, wants});
  }
  FleetGrowthPlacement placeShardGroup(uint16_t) override
  {
    ++looks;
    if (undecided) return {};
    if (groups >= maximum) return {ProdigyFleetGrowthRoom::maximum, 0};
    if (machines < 3) return {ProdigyFleetGrowthRoom::machines, 3 - machines};
    return {ProdigyFleetGrowthRoom::fits, 0};
  }
  bool addShardGroup(uint16_t) override
  {
    if (!ready || machines < 3 || groups >= maximum) return false;
    machines -= 3;
    ++groups;
    wants = false;
    grewAtMs = nowMs();
    return true;
  }

  // ProdigyFleetLinks
  const ProdigyFleetRoster *fleetRoster(void) const override { return roster.clusters.empty() ? nullptr : &roster; }
  uint8_t fleetTag(void) const override { return tag; }
  bool fleetPeerConnected(uint8_t other) const override;
  bool fleetPeersTried(void) const override { return true; }
  bool sendFleetBody(uint8_t other, ProdigyFleetTopic topic, const String& body) override;
  bool fleetMachineReaches(uint128_t, uint8_t) const override { return true; }
  const ProdigyFleetReportedProgress *fleetProgress(uint16_t, uint32_t, uint8_t, uint8_t) const override { return nullptr; }
  void useFleetTopic(ProdigyFleetTopic, ProdigyFleetLinkUser *_user) override { user = _user; }

  Vector<FleetGrowthShortage> shortages(void) const
  {
    Vector<FleetGrowthShortage> found = {};
    growth->shortages(found);
    return found;
  }
};

struct World {
  int64_t nowMs = 1'000'000;
  std::map<uint8_t, std::unique_ptr<Cluster>> clusters;
  std::set<std::pair<uint8_t, uint8_t>> links;
  std::map<std::pair<uint8_t, uint8_t>, std::deque<String>> frames;
  uint32_t protocolErrors = 0;
  uint32_t sent = 0;

  explicit World(uint32_t count)
  {
    static const char *names[] = {"", "home", "denver", "paris", "tokyo"};
    for (uint32_t tag = 1; tag <= count; ++tag) clusters[uint8_t(tag)] = std::make_unique<Cluster>(*this, uint8_t(tag));
    for (auto& [tag, cluster] : clusters)
      for (auto& [other, _] : clusters)
      {
        ProdigyFleetCluster entry = {};
        entry.tag = other;
        entry.name.assign(std::string_view(names[other]));
        cluster->roster.clusters.push_back(entry);
      }
    for (uint32_t a = 1; a <= count; ++a)
      for (uint32_t b = a + 1; b <= count; ++b) connect(uint8_t(a), uint8_t(b));
    run(2);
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

  void isolate(uint8_t tag, bool away)
  {
    for (auto& [other, cluster] : clusters)
      if (other != tag) away ? disconnect(tag, other) : connect(tag, other);
  }

  void loseMaster(uint8_t tag)
  {
    isolate(tag, true);
    clusters.at(tag)->newMaster();
  }

  void pump(void)
  {
    for (bool any = true; any;)
    {
      any = false;
      for (auto& [way, queue] : frames)
        while (!queue.empty())
        {
          String body = std::move(queue.front());
          queue.pop_front();
          any = true;
          if (!clusters.at(way.second)->user->fleetMessage(way.first, ProdigyFleetTopic::growth, body)) ++protocolErrors;
        }
    }
  }

  void run(uint32_t seconds)
  {
    for (uint32_t second = 0; second < seconds; ++second)
    {
      nowMs += 1000;
      for (auto& [tag, cluster] : clusters) cluster->user->fleetTick(nowMs);
      pump();
    }
  }

  bool counts(std::initializer_list<uint32_t> expected)
  {
    uint8_t tag = 0;
    for (uint32_t groups : expected)
      if (clusters.at(++tag)->groups != groups) return false;
    return true;
  }
};

int64_t Cluster::nowMs(void) const { return world.nowMs; }
bool Cluster::fleetPeerConnected(uint8_t other) const { return world.links.contains({tag, other}); }
bool Cluster::sendFleetBody(uint8_t other, ProdigyFleetTopic, const String& body)
{
  if (!world.links.contains({tag, other})) return false;
  ++world.sent;
  String copy = {};
  copy.assign(body);
  world.frames[{tag, other}].push_back(std::move(copy));
  return true;
}

static void together(void)
{
  World world(3);
  world.run(300);
  expect(world.counts({1, 1, 1}) && world[1].looks == 0, "nothing_grows_or_looks_for_room_before_it_is_asked");
  world[2].wants = true;
  world.run(8);
  expect(world.counts({2, 2, 2}), "all_clusters_add_the_group_that_one_wants");
  expect(std::abs(world[1].grewAtMs - world[3].grewAtMs) <= 1000 && std::abs(world[1].grewAtMs - world[2].grewAtMs) <= 1000,
         "they_add_it_at_the_same_time");
  world[1].wants = world[2].wants = world[3].wants = true;
  world.run(60);
  expect(world.counts({3, 3, 3}), "clusters_that_want_the_same_group_add_one");
  const uint32_t sent = world.sent;
  world.run(300);
  expect(world.sent == sent && world.counts({3, 3, 3}), "a_quiet_store_sends_nothing");
  expect(world.protocolErrors == 0 && world[1].shortages().empty(), "nothing_is_reported_when_all_have_room");
}

static void unreachable(void)
{
  World world(3);
  world.isolate(3, true);
  world[1].wants = true;
  world.run(8);
  expect(world.counts({2, 2, 1}), "a_cluster_out_of_reach_is_not_waited_for");
  world[1].wants = true;
  world.run(8);
  expect(world.counts({3, 3, 1}), "nor_the_next_time");
  world[3].ready = false;
  world.isolate(3, false);
  world.run(20);
  expect(world[3].growth->addsMissingGroups(storeID, world.nowMs), "it_knows_that_it_lacks_groups");
  expect(world.counts({3, 3, 1}), "it_adds_none_before_it_is_ready");
  world[3].ready = world[3].filling = true;
  world.run(20);
  expect(world.counts({3, 3, 3}) && world[3].growth->addsMissingGroups(storeID, world.nowMs), "the_last_group_counts_once_it_is_filled");
  world[3].filling = false;
  world.run(2);
  expect(!world[3].growth->addsMissingGroups(storeID, world.nowMs), "it_catches_up_when_it_returns");

  // Alone, a cluster still grows.
  for (uint8_t tag = 1; tag <= 3; ++tag) world.isolate(tag, true);
  world[2].wants = true;
  world.run(8);
  expect(world.counts({3, 4, 3}), "a_cluster_alone_grows_alone");
  for (uint8_t tag = 1; tag <= 3; ++tag) world.isolate(tag, false);
  world.run(20);
  expect(world.counts({4, 4, 4}), "the_others_follow_when_they_see_it");
}

static void noRoom(void)
{
  World world(3);
  world[3].machines = 1;
  world[1].wants = true;
  world.run(3600);
  expect(world.counts({1, 1, 1}), "a_reachable_cluster_without_machines_holds_the_others_up");
  const auto asking = world[1].shortages(), lacking = world[3].shortages(), other = world[2].shortages();
  expect(asking.size() == 1 && asking[0].tag == 3 && asking[0].machinesMissing == 2, "the_cluster_that_asked_reports_who_lacks_how_many");
  expect(lacking.size() == 1 && lacking[0].tag == 3 && lacking[0].machinesMissing == 2, "so_does_the_cluster_that_lacks_them");
  expect(other.empty(), "a_bystander_reports_nothing");
  const String reason = world[1].growth->waitsFor(storeID);
  expect(reason == "paris needs 2 more machines for shard group 2 than its budget has, and the clusters that copy the store wait for it"_ctv,
         "the_reason_names_the_cluster_and_the_number");
  world[3].machines = 3;
  world.run(12);
  expect(world.counts({2, 2, 2}) && world[1].shortages().empty() && world[3].shortages().empty(), "a_larger_budget_ends_it");

  world[3].machines = 0;
  world[1].wants = true;
  world.run(60);
  expect(world.counts({2, 2, 2}) && world[3].shortages().size() == 1, "it_holds_up_the_next_group_as_well");
  world[1].wants = false;
  world.run(12);
  expect(world[1].shortages().empty() && world[3].shortages().empty(), "the_report_ends_with_the_demand");
  world[1].wants = true;
  world.run(12);
  world.isolate(3, true);
  world.run(12);
  expect(world.counts({3, 3, 2}), "once_out_of_reach_it_holds_nobody_up");
  world.isolate(3, false);
  world.run(12);
  expect(world.counts({3, 3, 2}) && world[3].shortages().size() == 1 && world[1].shortages().size() == 1,
         "a_cluster_that_returns_without_machines_is_reported");
  expect(!world[3].growth->addsMissingGroups(storeID, world.nowMs), "and_its_copy_is_not_held_back_for_them");
}

static void unequalPlans(void)
{
  World world(2);
  world[2].maximum = 1;
  world[1].wants = true;
  world.run(600);
  expect(world.counts({1, 1}) && world[1].shortages().size() == 1 && world[1].shortages()[0].room == ProdigyFleetGrowthRoom::maximum,
         "a_smaller_maximum_there_holds_and_is_reported");
  world[2].maximum = 9;
  world.run(12);
  expect(world.counts({2, 2}), "until_the_plans_agree");
}

static void silence(void)
{
  World world(3);
  world[2].undecided = true;
  world[1].wants = true;
  world.run(60);
  expect(world.counts({1, 1, 1}), "an_answer_is_waited_for");
  world.run(80);
  expect(world.counts({2, 1, 2}), "but_not_for_long");
  world[2].undecided = false;
  world.run(12);
  expect(world.counts({2, 2, 2}), "and_the_silent_cluster_follows");

  // The master there has not learned its cluster's state yet.
  world[2].settled = false;
  world.loseMaster(2);
  world.isolate(2, false);
  world[1].wants = true;
  world.run(100);
  expect(world.counts({2, 2, 2}), "a_new_master_is_given_time");
  world.run(40);
  expect(world.counts({3, 2, 3}), "a_master_that_never_settles_holds_nobody_up");
  world[2].settled = true;
  world.run(12);
  expect(world.counts({3, 3, 3}), "it_follows_once_it_has");

  world[2].deployed = false;
  world.run(2);
  world[1].wants = true;
  world.run(8);
  expect(world.counts({4, 3, 4}), "a_cluster_without_the_store_is_not_waited_for");
  world[2].groups = 1;
  world[2].deployed = true;
  world.run(1);
  world.run(30);
  expect(world.counts({4, 4, 4}), "a_new_copy_adds_the_groups_that_the_others_have");
}

static void scope(void)
{
  World world(3);
  for (uint8_t tag = 1; tag <= 3; ++tag)
  {
    world[tag].fleet.scope = DeploymentFleetScope::named;
    world[tag].fleet.tags.assign({1, 2});
  }
  world[3].deployed = false;
  world[1].wants = true;
  world.run(8);
  expect(world.counts({2, 2, 1}) && world[1].growth->governs(world[1].fleet), "only_the_clusters_of_the_plan_count");
  DeploymentFleet single = world[1].fleet;
  single.replicate = false;
  expect(!world[1].growth->governs(single) && !world[1].growth->governs(DeploymentFleet {}), "a_store_that_is_not_copied_grows_by_itself");
  world[1].roster = {};
  expect(!world[1].growth->governs(world[1].fleet), "and_so_does_one_outside_a_fleet");
  world[1].wants = true;
  world.run(8);
  expect(world.counts({2, 2, 1}), "which_this_then_leaves_alone");
}

static void hostile(void)
{
  World world(2);
  const auto refused = [&](std::initializer_list<ProdigyFleetGrowth> entries) {
    ProdigyFleetGrowthReport report = {};
    for (const auto& entry : entries) report.applications.push_back(entry);
    String body = {};
    BitseryEngine::serialize(body, report);
    return !world[1].user->fleetMessage(2, ProdigyFleetTopic::growth, body);
  };
  using Room = ProdigyFleetGrowthRoom;
  expect(refused({{storeID, 0, 0, Room::unknown, 0}}) && refused({{storeID, 3, 2, Room::unknown, 0}}) &&
             refused({{storeID, 1, maxStatefulShardGroups + 1, Room::unknown, 0}}) && refused({{storeID, 1, 1, Room(9), 0}}) &&
             refused({{storeID, 1, 1, Room::fits, 4}}) && refused({{0, 1, 1, Room::unknown, 0}}) &&
             refused({{storeID, 1, 1, Room::unknown, 0}, {storeID, 1, 1, Room::unknown, 0}}),
         "impossible_reports_are_protocol_errors");
  String garbage = {};
  garbage.assign("xx"_ctv);
  expect(!world[1].user->fleetMessage(2, ProdigyFleetTopic::growth, garbage) && !world[1].user->fleetMessage(9, ProdigyFleetTopic::growth, garbage),
         "so_is_garbage");
}

// Random wants, budgets, losses and new masters; then quiet. No count shrinks,
// and in the end all copies have the same count.
static bool random(uint64_t seed)
{
  std::mt19937_64 random(seed);
  const auto dice = [&](uint32_t sides) { return uint32_t(random() % sides); };
  World world(4);
  uint32_t groups[5] = {0, 1, 1, 1, 1};
  bool ok = true;
  for (uint32_t step = 0; step < 60; ++step)
  {
    Cluster& cluster = world[uint8_t(1 + dice(4))];
    switch (dice(8))
    {
      case 0: cluster.wants = true; break;
      case 1: cluster.machines = dice(8); break;
      case 2: world.isolate(cluster.tag, true); break;
      case 3: world.isolate(cluster.tag, false); break;
      case 4: world.loseMaster(cluster.tag); break;
      case 5: cluster.ready = dice(2); break;
      case 6: cluster.undecided = dice(2); break;
      case 7: cluster.settled = dice(4); break;
    }
    world.run(dice(20));
    for (uint8_t tag = 1; tag <= 4; ++tag)
    {
      ok &= world[tag].groups >= groups[tag];
      groups[tag] = world[tag].groups;
    }
  }
  uint32_t most = 0;
  for (uint8_t tag = 1; tag <= 4; ++tag)
  {
    Cluster& cluster = world[tag];
    cluster.wants = cluster.undecided = false;
    cluster.ready = cluster.settled = true;
    cluster.machines = 1'000;
    most = std::max(most, cluster.groups);
  }
  for (uint8_t tag = 1; tag <= 4; ++tag) world.isolate(tag, false);
  world.run(30 + most * 8);
  ok &= world.counts({most, most, most, most}) && world.protocolErrors == 0;
  for (uint8_t tag = 1; tag <= 4; ++tag) ok &= world[tag].shortages().empty();
  if (!ok) std::fprintf(stderr, "seed %llu\n", (unsigned long long)seed);
  return ok;
}

int main(void)
{
  together();
  unreachable();
  noRoom();
  unequalPlans();
  silence();
  scope();
  hostile();
  bool ok = true;
  for (uint64_t seed = 1; seed <= 300; ++seed) ok &= random(seed);
  expect(ok, "random_losses_end_with_equal_counts");
  std::printf("%s\n", failures == 0 ? "all passed" : "FAILED");
  return failures == 0 ? 0 : 1;
}
