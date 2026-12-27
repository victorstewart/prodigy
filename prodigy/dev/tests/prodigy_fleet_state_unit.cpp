// The fleet in the Brain: three clusters of Brains in one process, joined by
// real links over loopback, and everything else played by fake hosts.

#include <prodigy/brain/fleet.state.h>
#include <chrono>
#include <cstdio>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

static ProdigyFleetLinkRuntime::Endpoint loopback(uint16_t port)
{
  static const bool six = [] {
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) ::close(fd);
    return fd >= 0;
  }();
  return ProdigyFleetLinkRuntime::Endpoint::of(IPAddress(six ? "::1" : "127.0.0.1", six), port);
}

static uint16_t freePort(void)
{
  auto address = loopback(0);
  const int fd = ::socket(address.address.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  (void)::bind(fd, address.raw(), address.length);
  (void)::getsockname(fd, address.raw(), &address.length);
  ::close(fd);
  return address.port();
}

struct World;

struct Brain final : ProdigyFleetHost, ProdigyFleetLinkUser {
  World& world;
  uint8_t cluster;
  uint32_t index;
  bool up = true;
  bool capable = true;
  bool diskFails = false;
  ProdigyFleetState disk;
  uint32_t writes = 0;
  std::map<uint128_t, ProdigyFleetRouting> routings; // by machine, if it is the master
  uint32_t routingsSent = 0;
  uint32_t containersOutdated = 0;
  std::vector<uint8_t> ups, downs;
  std::vector<String> heard;
  uint32_t changes = 0;
  bool refuseMessages = false;
  std::unique_ptr<ProdigyFleetControl> control;

  Brain(World& world, uint8_t cluster, uint32_t index) : world(world), cluster(cluster), index(index) { boot(); }

  void boot(void)
  {
    control.reset();
    control = std::make_unique<ProdigyFleetControl>(*this);
    control->useFleetTopic(ProdigyFleetTopic::directory, this);
    control->useFleetTopic(ProdigyFleetTopic::wanted, this);
    if (!disk.empty()) (void)control->restore(disk);
    up = true;
  }

  int64_t fleetNowMs(void) const override { return prodigyManagementSteadyMs(); }
  int64_t fleetWallMs(void) const override { return int64_t(prodigyManagementWallMs()); }
  bool fleetMaster(void) const override;
  uint128_t fleetClusterUUID(void) const override { return 100 + cluster; }
  uint8_t fleetDatacenterTag(void) const override { return cluster; }
  uint128_t fleetBrainUUID(void) const override { return cluster * 1000 + index; }
  void fleetBrainPeers(std::vector<BrainPeer>& peers) const override;
  void persistFleetState(const ProdigyFleetState& state, std::function<void(bool)> done) override
  {
    if (!diskFails) { disk = state; ++writes; }
    done(!diskFails);
  }
  void sendFleetState(uint128_t brainUUID, const String& body) override;
  void fleetMachines(std::vector<uint128_t>& machines) const override
  {
    for (uint32_t machine = 0; machine < 3; ++machine) machines.push_back(cluster * 1000 + machine);
  }
  void sendFleetRouting(uint128_t machineUUID, ProdigyFleetRouting& routing) override
  {
    routings[machineUUID] = routing;
    ++routingsSent;
  }
  void fleetContainersOutdated(void) override { ++containersOutdated; }
  void startFleetWake(int) override {}
  void stopFleetWake(void) override {}
  ProdigyFleetLinkRuntime::Config fleetLinkConfig(const ProdigyFleetRoster& roster, uint8_t localTag) const override;

  void fleetPeerUp(uint8_t tag) override { ups.push_back(tag); }
  void fleetPeerDown(uint8_t tag) override { downs.push_back(tag); }
  bool fleetMessage(uint8_t, ProdigyFleetTopic, const String& body) override
  {
    String copy = {};
    copy.assign(body);
    heard.push_back(std::move(copy));
    return !refuseMessages;
  }
  void fleetChanged(void) override { ++changes; }
};

struct World {
  ProdigyFleetRoster roster;
  std::array<uint8_t, 32> signingKey = {}, fleetKey = {};
  ProdigyManagementStaticKey keys[4];
  uint16_t ports[4] = {};
  uint32_t masters[4] = {};
  std::vector<std::unique_ptr<Brain>> brains; // [cluster 1..3][0..2]
  struct Mail { uint128_t from, to; String body; };
  std::deque<Mail> mail;
  bool mailIsLost = false;

  World()
  {
    prodigyFleetGenerateSigningKey(signingKey, fleetKey);
    roster.fleetUUID = 9;
    roster.generation = 1;
    roster.aggregate.network = IPAddress("2600:1:2::", true);
    roster.aggregate.cidr = 40;
    roster.aggregate = roster.aggregate.canonicalized();
    for (uint8_t tag = 1; tag <= 3; ++tag)
    {
      prodigyManagementGenerateStaticKey(keys[tag]);
      ports[tag] = freePort();
      add(tag);
      for (uint32_t index = 0; index < 3; ++index) brains.push_back(std::make_unique<Brain>(*this, tag, index));
    }
  }

  void add(uint8_t tag)
  {
    ProdigyFleetCluster cluster = {};
    cluster.tag = tag;
    cluster.clusterUUID = 100 + tag;
    cluster.name.assign(tag == 1 ? "one" : tag == 2 ? "two" : "three");
    cluster.publicKey = keys[tag].publicKey;
    roster.clusters.push_back(cluster);
  }

  Brain& brain(uint8_t cluster, uint32_t index) { return *brains[(cluster - 1) * 3 + index]; }
  const Brain& brain(uint8_t cluster, uint32_t index) const { return *brains[(cluster - 1) * 3 + index]; }
  Brain& master(uint8_t cluster) { return brain(cluster, masters[cluster]); }
  ProdigyFleetControl& lead(uint8_t cluster) { return *master(cluster).control; }

  ProdigySignedFleetRoster sign(void)
  {
    ProdigySignedFleetRoster signedRoster = {};
    prodigySignFleetRoster(roster, signingKey, signedRoster);
    return signedRoster;
  }

  void pump(void)
  {
    for (auto& brain : brains) if (brain->up) { brain->control->drain(); brain->control->reconcile(); }
    while (!mail.empty())
    {
      Mail letter = std::move(mail.front());
      mail.pop_front();
      for (auto& brain : brains)
        if (brain->fleetBrainUUID() == letter.to && brain->up) brain->control->receiveState(letter.from, letter.body);
    }
  }

  bool until(const std::function<bool()>& done, int64_t limitMs = 5'000)
  {
    const int64_t deadlineMs = prodigyManagementSteadyMs() + limitMs;
    for (;;)
    {
      pump();
      if (done()) return true;
      if (prodigyManagementSteadyMs() >= deadlineMs) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }

  // One configureFleet to the cluster's master, and its reply.
  bool configure(uint8_t cluster, bool withKeys, ProdigyFleetConfigure& reply, bool empty = false)
  {
    ProdigyFleetConfigure request = {};
    if (withKeys) { request.fleetPublicKey = fleetKey; request.clusterPrivateKey = keys[cluster].privateKey; }
    if (!empty) request.roster = sign();
    auto answered = std::make_shared<bool>(false);
    auto kept = std::make_shared<ProdigyFleetConfigure>();
    lead(cluster).configure(request, [answered, kept](ProdigyFleetConfigure& told) { *answered = true; *kept = told; });
    const bool ok = until([&] { return *answered; }, 8'000);
    reply = *kept;
    return ok;
  }

  void stop(uint8_t cluster, uint32_t index)
  {
    Brain& stopped = brain(cluster, index);
    stopped.up = false;
    stopped.control.reset();
  }

  void start(uint8_t cluster, uint32_t index)
  {
    brain(cluster, index).boot();
    for (uint32_t other = 0; other < 3; ++other)
    {
      if (other == index || !brain(cluster, other).up) continue;
      brain(cluster, index).control->brainReady(cluster * 1000 + other);
      brain(cluster, other).control->brainReady(cluster * 1000 + index);
    }
  }

  void confirmMachines(uint8_t cluster)
  {
    for (auto& [machine, routing] : master(cluster).routings) lead(cluster).machineConfirmed(machine, routing.generation);
  }
};

bool Brain::fleetMaster(void) const { return up && world.masters[cluster] == index; }

void Brain::fleetBrainPeers(std::vector<BrainPeer>& peers) const
{
  for (uint32_t other = 0; other < 3; ++other)
  {
    if (other == index) continue;
    const Brain& peer = world.brain(cluster, other);
    peers.push_back({peer.fleetBrainUUID(), peer.up && peer.capable, peer.up});
  }
}

void Brain::sendFleetState(uint128_t brainUUID, const String& body)
{
  String copy = {};
  copy.assign(body);
  if (world.mailIsLost) return;
  world.mail.push_back({fleetBrainUUID(), brainUUID, std::move(copy)});
}

ProdigyFleetLinkRuntime::Config Brain::fleetLinkConfig(const ProdigyFleetRoster&, uint8_t localTag) const
{
  ProdigyFleetLinkRuntime::Config config = {};
  config.localTag = localTag;
  config.address = [this](uint8_t tag, ProdigyFleetLinkRuntime::Endpoint& endpoint) {
    if (tag == 0 || tag > 3) return false;
    endpoint = loopback(world.ports[tag]);
    return true;
  };
  config.admits = [](const ProdigyFleetLinkRuntime::Endpoint& source) { return source.host() == loopback(0).host(); };
  config.heartbeatMs = 50;
  config.timeoutMs = 500;
  config.minimumRetryMs = 20;
  config.maximumRetryMs = 100;
  config.queryAfterMs = 60;
  config.queryEveryMs = 200;
  config.sourceBurst = config.sourcePerSecond = 1000;
  return config;
}

static bool addressesAre(const ProdigyFleetRouting& routing, bool link)
{
  return !routing.gateway.isNull() && routing.link.isNull() != link;
}

static void joining(World& world)
{
  ProdigyFleetConfigure reply = {};
  expect(world.lead(1).fleetRoster() == nullptr && !world.lead(1).member(), "a_cluster_starts_outside_a_fleet");
  world.pump();
  expect(world.master(1).routingsSent == 0, "and_tells_its_machines_nothing");
  expect(world.configure(1, false, reply) && !reply.success, "the_first_configuration_needs_keys");
  world.brain(1, 2).capable = false;
  expect(world.configure(1, true, reply) && !reply.success, "an_old_brain_holds_the_join_back");
  world.brain(1, 2).capable = true;
  expect(world.configure(1, true, reply) && reply.success && reply.appliedGeneration == 1, "a_cluster_joins");
  expect(world.brain(1, 1).disk.roster.bytes.equals(world.sign().bytes) && world.brain(1, 2).disk.configurationGeneration == 1, "every_brain_holds_it_on_disk");
  expect(world.lead(1).fleetTag() == 1 && world.brain(1, 1).control->fleetTag() == 0, "only_the_master_acts_on_it");
  const uint64_t before = world.brain(1, 0).disk.configurationGeneration;
  expect(world.configure(1, true, reply) && reply.success && reply.appliedGeneration == 1 && world.brain(1, 0).disk.configurationGeneration == before,
         "repeating_it_changes_nothing");
  expect(world.configure(1, false, reply) && reply.success, "repeating_it_without_keys_is_fine");
  expect(world.until([&] { return world.lead(1).fleetPeersTried(); }) && !world.lead(1).fleetPeerConnected(2), "missing_peers_are_tried_and_hold_nothing_up");
  expect(world.configure(2, true, reply) && reply.success && world.configure(3, true, reply) && reply.success, "the_others_join");
  expect(world.until([&] { return world.lead(1).fleetPeerConnected(2) && world.lead(1).fleetPeerConnected(3) && world.lead(2).fleetPeerConnected(3) &&
                                  world.lead(3).fleetPeerConnected(1); }), "their_masters_link_up");
}

static void routing(World& world)
{
  auto& routings = world.master(1).routings;
  expect(routings.size() == 3 && routings[1000].routes.size() == 2 && addressesAre(routings[1000], true) && addressesAre(routings[1001], false),
         "every_machine_is_told_and_the_masters_holds_the_link_address");
  expect(!world.lead(1).fleetMachineReaches(1001, 2), "an_unconfirmed_machine_reaches_nothing");
  world.lead(1).machineConfirmed(1001, routings[1001].generation - 1);
  expect(!world.lead(1).fleetMachineReaches(1001, 2), "an_older_confirmation_does_not_count");
  world.confirmMachines(1);
  expect(world.lead(1).fleetMachineReaches(1001, 2) && world.lead(1).fleetMachineReaches(1001, 3) && !world.lead(1).fleetMachineReaches(1001, 4),
         "a_confirmed_machine_reaches_the_others");
  world.lead(1).machineReady(1001);
  expect(!world.lead(1).fleetMachineReaches(1001, 2) && world.lead(1).fleetMachineReaches(1002, 2), "a_new_connection_confirms_again");
  world.confirmMachines(1);
  const uint32_t sent = world.master(1).routingsSent;
  world.pump();
  expect(world.master(1).routingsSent == sent, "an_unchanged_routing_is_not_repeated");
}

static void messages(World& world)
{
  ProdigyFleetWanted wanted = {};
  wanted.generation = 1;
  expect(world.lead(1).sendFleet(2, ProdigyFleetTopic::wanted, wanted) && world.until([&] { return world.master(2).heard.size() == 1; }), "a_message_arrives");
  ProdigyFleetWanted read = {};
  expect(ProdigyFleetLinks::readFleet(world.master(2).heard[0], read) && read.generation == 1, "and_reads_back");
  const size_t ups = world.master(1).ups.size();
  world.master(2).refuseMessages = true;
  world.lead(1).sendFleet(2, ProdigyFleetTopic::wanted, wanted);
  expect(world.until([&] { return !world.master(1).downs.empty() && world.master(1).downs.back() == 2; }), "a_protocol_error_closes_the_link");
  world.master(2).refuseMessages = false;
  expect(world.until([&] { return world.master(1).ups.size() > ups && world.lead(2).fleetPeerConnected(1); }), "which_then_starts_over");
}

static void failover(World& world)
{
  const uint32_t links = uint32_t(world.master(2).ups.size());
  const uint64_t routed = world.master(1).routings[1001].generation;
  world.stop(1, 0);
  world.masters[1] = 1;
  expect(world.until([&] { return world.lead(1).fleetPeerConnected(2) && world.lead(1).fleetPeerConnected(3) && world.master(2).ups.size() > links; }),
         "a_new_master_takes_the_links_over");
  expect(world.master(1).routings[1001].generation > routed && addressesAre(world.master(1).routings[1001], true), "and_routes_with_a_higher_number");

  // The operator changes the fleet while a Brain is down.
  ProdigyFleetConfigure reply = {};
  world.confirmMachines(1);
  world.roster.generation = 2;
  world.roster.clusters[0].state = ProdigyFleetClusterState::serving;
  expect(world.configure(1, false, reply) && reply.success && reply.appliedGeneration == 0, "a_missing_brain_delays_nothing_but_is_reported");
  expect(world.lead(1).fleetMachineReaches(1002, 2), "a_change_of_state_keeps_the_routes");
  expect(world.until([&] { return world.lead(2).confirmedRosterGeneration() == 2 && world.lead(3).confirmedRosterGeneration() == 2; }),
         "the_other_clusters_learn_it_from_each_other");
  world.start(1, 0);
  expect(world.until([&] { return world.lead(1).confirmedRosterGeneration() == 2; }) && world.brain(1, 0).disk.configurationGeneration == 2,
         "a_returning_brain_catches_up");
  ProdigyFleetStatus status = {};
  world.lead(1).status(status);
  expect(status.tag == 1 && status.rosterGeneration == 2 && status.state == ProdigyFleetClusterState::serving && status.peers.size() == 2 &&
         status.peers[0].linkUp && status.peers[0].rosterGeneration == 2, "the_status_shows_it");

  // A state that never arrived is sent again.
  world.mailIsLost = true;
  world.roster.generation = 3;
  expect(world.configure(1, false, reply) && reply.success && reply.appliedGeneration == 0, "lost_mail_is_reported");
  world.mailIsLost = false;
  expect(world.until([&] { return world.lead(1).confirmedRosterGeneration() == 3; }), "a_lost_state_is_sent_again");

  // The Brain that missed a change leads next: the followers know better.
  world.stop(1, 2);
  world.roster.generation = 4;
  expect(world.configure(1, false, reply) && reply.success, "another_change");
  for (uint32_t index = 0; index < 2; ++index) world.brain(1, index).capable = false;
  world.masters[1] = 2;
  world.brain(1, 0).capable = world.brain(1, 1).capable = true;
  world.start(1, 2);
  expect(world.until([&] { return world.lead(1).confirmedRosterGeneration() == 4; }), "a_master_that_was_away_learns_from_its_followers");
  world.masters[1] = 0;
  expect(world.until([&] { return world.lead(1).fleetPeerConnected(2) && !world.brain(1, 2).control->fleetPeerConnected(2); }), "a_former_master_lets_go");
}

static void containers(World& world)
{
  DeploymentFleet fleet = {};
  fleet.scope = DeploymentFleetScope::named;
  fleet.replicate = true;
  fleet.tags.push_back(1);
  fleet.tags.push_back(3);
  ProdigyFleetContainerNotice notice = {};
  expect(world.until([&] {
           return world.lead(1).containerNotice(fleet, notice) && notice.clusters.size() == 3 && notice.clusters[1].reachable && notice.clusters[2].reachable;
         }) && notice.localTag == 1 && !notice.clusters[0].replicates && !notice.clusters[1].replicates && notice.clusters[2].replicates &&
         notice.clusters[0].reachable, "containers_learn_the_clusters");
  world.lead(1).noteProgress(77, 5, 2, {1, 3, ProdigyCousinStreamState::streaming, 10, 20});
  world.lead(1).noteProgress(77, 5, 2, {2, 3, ProdigyCousinStreamState::streaming, 10, 20});
  const ProdigyFleetReportedProgress *told = world.lead(1).fleetProgress(5, 2, 1, 3);
  expect(told != nullptr && told->progress.bytesBehind == 10 && told->containerUUID == 77, "progress_is_kept");
  expect(world.lead(1).fleetProgress(5, 2, 2, 3) == nullptr, "progress_between_other_clusters_is_not");
  const int64_t reportedAtMs = told->reportedAtMs;
  expect(world.until([&] { return prodigyManagementSteadyMs() >= reportedAtMs + 50; }), "time_passes");
  ProdigyFleetStatus status = {};
  world.lead(1).status(status);
  expect(status.progress.size() == 1 && status.progress[0].oldestWaitingMs >= 20 + 50, "what_waited_goes_on_ageing");
}

static void leaving(World& world)
{
  // Cluster 3 is away while it is removed, and returns with the old roster.
  ProdigyFleetConfigure reply = {};
  for (uint32_t index = 0; index < 3; ++index) world.stop(3, index);
  expect(world.until([&] { return !world.lead(1).fleetPeerConnected(3) && !world.lead(2).fleetPeerConnected(3); }), "a_lost_cluster_is_noticed");
  world.roster.generation = 5;
  world.roster.clusters.erase(world.roster.clusters.begin() + 2);
  world.roster.retire(3);
  expect(world.configure(1, false, reply) && reply.success && world.until([&] { return world.lead(2).held().roster.bytes.equals(world.sign().bytes); }),
         "it_is_removed_without_it");
  for (uint32_t index = 0; index < 3; ++index) world.start(3, index);
  expect(world.lead(3).reservedSubnet().cidr == 64 && world.until([&] { return world.lead(3).removed(); }) && world.lead(3).reservedSubnet().cidr == 0,
         "on_its_return_it_learns_that_it_left");
  expect(world.until([&] { return !world.master(3).routings.empty() && world.master(3).routings[3001].tag == 0; }) && world.lead(3).fleetRoster() == nullptr,
         "and_takes_its_machines_off_the_fleet");
  ProdigyFleetContainerNotice notice = {};
  expect(world.lead(3).containerNotice(DeploymentFleet {}, notice) && notice.retired(3), "and_tells_its_containers");
  expect(world.configure(3, false, reply, true) && reply.success && world.lead(3).held().roster.bytes.empty() && !world.lead(3).removed(),
         "mothership_takes_it_out");
  expect(world.configure(3, false, reply, true) && reply.success, "taking_it_out_again_is_fine");
  expect(world.lead(1).fleetPeerConnected(2), "the_others_never_noticed");

  // A roster of another signer is refused, also from a linked peer.
  world.roster.generation = 9;
  std::array<uint8_t, 32> stranger = {}, ignored = {};
  prodigyFleetGenerateSigningKey(stranger, ignored);
  ProdigySignedFleetRoster forged = {};
  prodigySignFleetRoster(world.roster, stranger, forged);
  world.lead(1).learn(forged);
  expect(world.lead(1).held().roster.bytes.equals(world.lead(2).held().roster.bytes), "a_forged_roster_changes_nothing");
  world.master(1).diskFails = true;
  expect(world.configure(1, false, reply) && !reply.success, "a_change_that_cannot_be_stored_is_not_confirmed");
  world.master(1).diskFails = false;
  expect(world.until([&] { return world.lead(1).confirmedRosterGeneration() == 9; }), "it_is_stored_once_that_works_again");
}

int main(void)
{
  World world;
  joining(world);
  routing(world);
  messages(world);
  failover(world);
  containers(world);
  leaving(world);
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_state_unit: all passed" : "prodigy_fleet_state_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
