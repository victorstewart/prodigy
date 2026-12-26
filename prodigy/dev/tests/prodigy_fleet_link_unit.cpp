// The fleet links' connections: two and three runtimes over loopback sockets,
// with the clusters' ports in place of their link addresses.

#include <prodigy/brain/fleet.link.runtime.h>
#include <chrono>
#include <cstdio>

using Runtime = ProdigyFleetLinkRuntime;
using Kind = Runtime::Event::Kind;

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

struct Side {
  Runtime runtime;
  std::vector<Runtime::Event> seen;

  void drain(void)
  {
    for (Runtime::Event& event : runtime.drain()) seen.push_back(std::move(event));
  }

  size_t count(Kind kind) const
  {
    size_t found = 0;
    for (const Runtime::Event& event : seen) found += event.kind == kind;
    return found;
  }

  const Runtime::Event *last(Kind kind) const
  {
    for (size_t index = seen.size(); index-- > 0;)
      if (seen[index].kind == kind) return &seen[index];
    return nullptr;
  }

  uint64_t link(void) const
  {
    const Runtime::Event *up = last(Kind::up);
    return up == nullptr ? 0 : up->link;
  }
};

struct Fleet {
  ProdigyFleetRoster roster;
  ProdigyManagementStaticKey keys[4];
  uint16_t ports[4] = {}; // by tag
  Side sides[4];

  Fleet()
  {
    roster.fleetUUID = 9;
    roster.generation = 7;
    roster.aggregate.network = IPAddress("2600:1:2::", true);
    roster.aggregate.cidr = 40;
    roster.aggregate = roster.aggregate.canonicalized();
    for (uint8_t tag = 1; tag <= 3; ++tag)
    {
      ProdigyFleetCluster cluster = {};
      prodigyManagementGenerateStaticKey(keys[tag]);
      cluster.tag = tag;
      cluster.clusterUUID = 100 + tag;
      cluster.name.assign(tag == 1 ? "one" : tag == 2 ? "two" : "three");
      cluster.publicKey = keys[tag].publicKey;
      roster.clusters.push_back(cluster);
      ports[tag] = freePort();
    }
  }

  static Runtime::Endpoint loopback(uint16_t port)
  {
    static const bool six = [] {
      const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (fd >= 0) ::close(fd);
      return fd >= 0;
    }();
    return Runtime::Endpoint::of(IPAddress(six ? "::1" : "127.0.0.1", six), port);
  }

  static uint16_t freePort(void)
  {
    Runtime::Endpoint address = loopback(0);
    const int fd = ::socket(address.address.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    (void)::bind(fd, address.raw(), address.length);
    (void)::getsockname(fd, address.raw(), &address.length);
    ::close(fd);
    return address.port();
  }

  Runtime::Config config(uint8_t tag)
  {
    Runtime::Config config = {};
    config.localTag = tag;
    config.address = [this](uint8_t of, Runtime::Endpoint& address) {
      if (of == 0 || of > 3) return false;
      address = loopback(ports[of]);
      return true;
    };
    config.admits = [](const Runtime::Endpoint& source) { return source.host() == loopback(0).host(); };
    config.handshakeTimeoutMs = 400;
    config.heartbeatMs = 40;
    config.timeoutMs = 300;
    config.minimumRetryMs = 20;
    config.maximumRetryMs = 80;
    config.queryAfterMs = 60;
    config.queryEveryMs = 200;
    config.sourceBurst = 1000;
    config.sourcePerSecond = 1000;
    return config;
  }

  std::vector<Runtime::Peer> peers(const ProdigyFleetRoster& held, uint8_t tag)
  {
    std::vector<Runtime::Peer> list;
    for (const ProdigyFleetCluster& cluster : held.clusters)
    {
      if (cluster.tag == tag) continue;
      Runtime::Peer peer = {.tag = cluster.tag};
      if (prodigyFleetLinkBind(held, tag, cluster.tag, keys[tag].privateKey, peer.binding)) list.push_back(peer);
    }
    return list;
  }

  // The runtime never looks into the roster it hands out.
  void hold(uint8_t tag, const ProdigyFleetRoster& held)
  {
    ProdigySignedFleetRoster answer = {};
    answer.bytes.assignItoa(held.generation);
    sides[tag].runtime.setPeers(peers(held, tag), held.generation, answer);
  }

  bool start(uint8_t tag, const ProdigyFleetRoster& held)
  {
    String failure = {};
    const bool ok = sides[tag].runtime.start(config(tag), &failure);
    if (!ok) std::printf("start %u: %s\n", tag, failure.c_str());
    hold(tag, held);
    return ok;
  }

  bool until(const std::function<bool()>& done, int64_t limitMs = 3'000)
  {
    const int64_t deadlineMs = prodigyManagementSteadyMs() + limitMs;
    for (;;)
    {
      for (Side& side : sides) if (side.runtime.running()) side.drain();
      if (done()) return true;
      if (prodigyManagementSteadyMs() >= deadlineMs) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }
};

static String filled(uint64_t bytes, uint8_t seed)
{
  String value = {};
  value.reserve(bytes);
  for (uint64_t index = 0; index < bytes; ++index)
  {
    const uint8_t byte = uint8_t(seed + index * 31);
    value.append(&byte, 1);
  }
  return value;
}

static int connectTo(uint16_t port)
{
  Runtime::Endpoint address = Fleet::loopback(port);
  return prodigyManagementConnectTCP(address.raw(), address.length, prodigyManagementSteadyMs() + 1000);
}

static void exchange(void)
{
  Fleet fleet;
  Side& one = fleet.sides[1];
  Side& two = fleet.sides[2];
  Side& three = fleet.sides[3];
  expect(fleet.start(1, fleet.roster) && fleet.start(2, fleet.roster) && fleet.start(3, fleet.roster), "three_clusters_start");
  expect(fleet.until([&] { return one.count(Kind::up) == 2 && two.count(Kind::up) == 2 && three.count(Kind::up) == 2; }), "every_pair_connects_once");
  expect(fleet.until([&] { return one.count(Kind::tried) == 2 && two.count(Kind::tried) == 2 && three.count(Kind::tried) == 2; }), "every_peer_was_tried");
  uint64_t toTwo = 0;
  for (const auto& event : one.seen) if (event.kind == Kind::up && event.tag == 2) toTwo = event.link;
  const String large = filled(5'000'000, 7);
  bool sent = one.runtime.send(toTwo, ProdigyFleetTopic::hello, String {});
  for (uint32_t size = 1; size <= 40; ++size) sent = sent && one.runtime.send(toTwo, ProdigyFleetTopic::wanted, filled(size, uint8_t(size)));
  sent = sent && one.runtime.send(toTwo, ProdigyFleetTopic::directory, large);
  expect(sent && fleet.until([&] { return two.count(Kind::message) == 42; }), "frames_arrive");
  bool same = true;
  uint32_t index = 0;
  for (const auto& event : two.seen)
  {
    if (event.kind != Kind::message) continue;
    same = same && event.tag == 1;
    if (index == 0) same = same && event.topic == ProdigyFleetTopic::hello && event.body.empty();
    else if (index <= 40) same = same && event.topic == ProdigyFleetTopic::wanted && event.body.equals(filled(index, uint8_t(index)));
    else same = same && event.topic == ProdigyFleetTopic::directory && event.body.equals(large);
    ++index;
  }
  expect(same, "frames_arrive_whole_and_in_order");
  // Both sides send several frames of silence, and stay connected.
  std::this_thread::sleep_for(std::chrono::milliseconds(700));
  expect(fleet.until([] { return true; }) && one.count(Kind::down) == 0 && two.count(Kind::down) == 0, "heartbeats_keep_an_idle_link");

  // Losing one cluster is noticed, changes nothing between the others, and it
  // is found again when it returns.
  three.runtime.stop();
  expect(fleet.until([&] { return one.count(Kind::down) == 1 && two.count(Kind::down) == 1; }) && one.last(Kind::down)->tag == 3,
         "a_lost_cluster_is_noticed");
  expect(one.runtime.send(toTwo, ProdigyFleetTopic::hello, String {}) && fleet.until([&] { return two.count(Kind::message) == 43; }),
         "the_others_go_on");
  three.seen.clear();
  expect(fleet.start(3, fleet.roster) && fleet.until([&] { return three.count(Kind::up) == 2; }), "a_returning_cluster_reconnects");
  expect(!one.runtime.send(12345, ProdigyFleetTopic::hello, String {}), "nothing_is_sent_on_a_link_that_is_gone");
  one.runtime.close(toTwo, "test");
  expect(fleet.until([&] { return two.last(Kind::down) != nullptr && two.last(Kind::down)->tag == 1; }) &&
         fleet.until([&] { return two.last(Kind::up)->tag == 1; }), "a_link_that_was_closed_starts_over");
}

static void rosters(void)
{
  // Cluster 3 was removed while it was away: its peers hold generation 8.
  Fleet fleet;
  ProdigyFleetRoster next = fleet.roster;
  next.generation = 8;
  next.clusters.erase(next.clusters.begin() + 2);
  next.retire(3);
  expect(fleet.start(1, next) && fleet.start(2, next) && fleet.start(3, fleet.roster), "a_removed_cluster_returns");
  Side& three = fleet.sides[3];
  ProdigySignedFleetRoster learned = {};
  expect(fleet.until([&] { return three.count(Kind::roster) >= 1; }) &&
         BitseryEngine::deserializeSafe(three.last(Kind::roster)->body, learned) && learned.bytes.equals("8"_ctv), "it_learns_the_newer_roster");
  expect(fleet.until([&] { return three.count(Kind::tried) == 2; }) && three.count(Kind::up) == 0, "it_gets_no_link");
  expect(fleet.sides[1].count(Kind::roster) == 0, "an_older_roster_is_not_offered");

  // A key change moves the link to the new key.
  Fleet other;
  other.start(1, other.roster);
  other.start(2, other.roster);
  expect(other.until([&] { return other.sides[2].count(Kind::up) == 1; }), "a_pair_connects_beside_a_missing_cluster");
  ProdigyFleetRoster changed = other.roster;
  prodigyManagementGenerateStaticKey(other.keys[2]);
  changed.generation = 8;
  changed.clusters[1].publicKey = other.keys[2].publicKey;
  other.hold(1, changed);
  expect(other.until([&] { return other.sides[1].count(Kind::down) == 1; }) &&
         !other.until([&] { return other.sides[1].count(Kind::up) == 2; }, 300), "a_new_key_ends_the_old_link");
  other.hold(2, changed);
  expect(other.until([&] { return other.sides[1].count(Kind::up) == 2 && other.sides[2].count(Kind::up) == 2; }), "both_sides_meet_under_the_new_key");
  other.hold(1, changed);
  expect(!other.until([&] { return other.sides[1].count(Kind::down) == 2; }, 200), "the_same_roster_keeps_the_link");
}

static void hostile(void)
{
  Fleet fleet;
  Runtime::Config config = fleet.config(2);
  config.maximumQueuedBytes = 1u << 20;
  fleet.sides[2].runtime.start(config);
  fleet.hold(2, fleet.roster);

  // Strangers: garbage, silence, a question from another address's tag, a
  // hello under the wrong key. None becomes a link, none stops a real peer.
  std::vector<int> fds;
  for (uint32_t index = 0; index < 20; ++index)
  {
    const int fd = connectTo(fleet.ports[2]);
    const String junk = filled(200, uint8_t(index));
    if (index % 2 == 0) (void)prodigyManagementWriteAll(fd, junk.data(), junk.size(), prodigyManagementSteadyMs() + 100);
    fds.push_back(fd);
  }
  ProdigyFleetRoster forged = fleet.roster;
  ProdigyManagementStaticKey stranger = {};
  prodigyManagementGenerateStaticKey(stranger);
  forged.clusters[0].publicKey = stranger.publicKey;
  ProdigyFleetLinkBinding binding = {};
  ProdigyAegisSession session;
  std::array<uint8_t, prodigyFleetLinkHelloBytes> hello = {};
  prodigyFleetLinkBind(forged, 1, 2, stranger.privateKey, binding);
  prodigyFleetLinkClientHello(session, binding, prodigyManagementWallMs(), hello);
  const int liar = connectTo(fleet.ports[2]);
  uint8_t byte = 0;
  expect(prodigyManagementWriteAll(liar, hello.data(), hello.size(), prodigyManagementSteadyMs() + 1000) &&
         !prodigyManagementReadExact(liar, &byte, 1, prodigyManagementSteadyMs() + 1000) && errno != ETIMEDOUT, "a_forged_hello_gets_no_reply");
  expect(fleet.start(1, fleet.roster) && fleet.until([&] { return fleet.sides[2].count(Kind::up) == 1 && fleet.sides[1].count(Kind::up) == 1; }),
         "a_real_peer_connects_among_strangers");
  expect(!prodigyManagementReadExact(fds[1], &byte, 1, prodigyManagementSteadyMs() + 2000) && errno != ETIMEDOUT, "a_silent_stranger_is_dropped");
  for (int fd : fds) ::close(fd);
  ::close(liar);

  // A peer whose Brain does not read: the sender drops the link instead of
  // holding ever more, and never blocks.
  const uint64_t link = fleet.sides[2].link();
  const String block = filled(100'000, 1);
  uint32_t taken = 0;
  while (taken < 5'000 && fleet.sides[2].runtime.send(link, ProdigyFleetTopic::directory, block)) ++taken;
  expect(taken < 5'000 && fleet.until([&] { return fleet.sides[2].count(Kind::down) == 1; }), "a_peer_that_does_not_keep_up_is_dropped");
  expect(fleet.until([&] { return fleet.sides[2].count(Kind::up) == 2; }), "it_starts_over");

  // A refused source never reaches the handshake.
  Fleet closed;
  Runtime::Config refusing = closed.config(2);
  refusing.admits = [](const Runtime::Endpoint&) { return false; };
  closed.sides[2].runtime.start(refusing);
  closed.hold(2, closed.roster);
  closed.start(1, closed.roster);
  expect(!closed.until([&] { return closed.sides[1].count(Kind::up) != 0; }, 300), "a_source_outside_the_fleet_is_refused");
}

int main(void)
{
  exchange();
  rosters();
  hostile();
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_link_unit: all passed" : "prodigy_fleet_link_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
