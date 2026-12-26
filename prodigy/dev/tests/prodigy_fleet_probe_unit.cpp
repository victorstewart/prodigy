// The store of the whole-fleet tests (prodigy/dev/tests/fleet_probe_store.h) on
// its own: three clusters of three members over loopback, with outages.

#include <prodigy/dev/tests/fleet_probe_store.h>

#include <filesystem>
#include <memory>
#include <set>

#include <arpa/inet.h>
#include <netinet/in.h>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

static sockaddr_in loopback(uint16_t port)
{
  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  return address;
}

// Joins its threads before the member that they use goes.
struct Node {
  std::string path;
  std::unique_ptr<FleetProbeMember> member;
  std::vector<std::thread> threads;
  std::mutex mutex;
  std::set<int> connections;
  std::set<uint32_t> cut; // clusters this one is cut off from
  std::atomic<bool> stop = false;
  std::atomic<int> streams = 0;
  int listener = -1;
  uint16_t port = 0;

  Node(const std::string& _path, uint32_t cluster, uint32_t group) : path(_path)
  {
    member = std::make_unique<FleetProbeMember>(cluster, group, [this](const char *, bool open, uint32_t, uint32_t) { streams += open ? 1 : -1; });
    if (!member->store.open(path)) std::abort();
    listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in address = loopback(0);
    socklen_t length = sizeof(address);
    if (::bind(listener, reinterpret_cast<sockaddr *>(&address), length) != 0 || ::listen(listener, 64) != 0 ||
        ::getsockname(listener, reinterpret_cast<sockaddr *>(&address), &length) != 0) std::abort();
    port = ntohs(address.sin_port);
    run([this] {
      while (!stop)
      {
        pollfd ready = {.fd = listener, .events = POLLIN, .revents = 0};
        if (::poll(&ready, 1, 20) != 1) continue;
        const int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd >= 0) run([this, fd] { member->supply(track(fd)); });
      }
    });
  }

  ~Node()
  {
    stop = true;
    sever();
    for (size_t index = 0; index < threads.size(); ++index) threads[index].join();
    ::close(listener);
  }

  void run(std::function<void(void)> body)
  {
    std::lock_guard lock(mutex);
    threads.reserve(4096);
    threads.emplace_back(std::move(body));
  }

  // A duplicate, so that an outage can end a connection its thread owns.
  int track(int fd)
  {
    std::lock_guard lock(mutex);
    connections.insert(::dup(fd));
    return fd;
  }

  void sever(void)
  {
    std::lock_guard lock(mutex);
    for (int fd : connections) { ::shutdown(fd, SHUT_RDWR); ::close(fd); }
    connections.clear();
  }

  void copyFrom(const Node& peer)
  {
    const uint32_t cluster = peer.member->cluster;
    run([this, cluster, group = peer.member->group, port = peer.port] {
      member->copy([&] {
        {
          std::lock_guard lock(mutex);
          if (cut.contains(cluster)) return -1;
        }
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        const sockaddr_in address = loopback(port);
        if (::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0) return track(fd);
        ::close(fd);
        return -1;
      }, [&] { return !stop; }, cluster, group);
    });
  }

  FleetProbeTotal from(uint32_t cluster)
  {
    auto totals = member->store.totals();
    return totals[cluster];
  }
};

struct World {
  std::string root;
  std::unique_ptr<Node> nodes[3][3];

  explicit World(const std::string& _root) : root(_root)
  {
    for (uint32_t cluster = 0; cluster < 3; ++cluster)
      for (uint32_t index = 0; index < 3; ++index) nodes[cluster][index] = start(cluster, index);
    for (uint32_t cluster = 0; cluster < 3; ++cluster)
    {
      for (uint32_t index = 0; index < 3; ++index)
        for (uint32_t other = 0; other < 3; ++other)
          if (other != index) nodes[cluster][index]->copyFrom(*nodes[cluster][other]);
      // As Prodigy pairs them: one member of each cluster follows one of each other.
      for (uint32_t other = 0; other < 3; ++other)
        if (other != cluster) nodes[cluster][other]->copyFrom(*nodes[other][cluster]);
    }
  }

  std::unique_ptr<Node> start(uint32_t cluster, uint32_t index)
  {
    return std::make_unique<Node>(root + "/" + std::to_string(cluster) + std::to_string(index), cluster + 1, 0);
  }

  void cutOff(uint32_t cluster, bool cut)
  {
    for (auto& row : nodes)
      for (auto& node : row)
      {
        if (node->member->cluster == cluster + 1)
        {
          std::lock_guard lock(node->mutex);
          for (uint32_t other = 1; other <= 3; ++other)
            if (other != cluster + 1) { if (cut) node->cut.insert(other); else node->cut.erase(other); }
        }
        else
        {
          std::lock_guard lock(node->mutex);
          if (cut) node->cut.insert(cluster + 1); else node->cut.erase(cluster + 1);
        }
      }
    if (cut) for (auto& row : nodes) for (auto& node : row) node->sever();
  }

  bool until(const std::function<bool(void)>& done, int64_t limitMs = 10'000)
  {
    for (const int64_t deadline = fleetProbeNowMs() + limitMs; fleetProbeNowMs() < deadline; std::this_thread::sleep_for(std::chrono::milliseconds(5)))
      if (done()) return true;
    return false;
  }

  // Every member of these clusters holds the same `count` writes from `from`.
  bool agree(uint32_t from, uint64_t count, std::initializer_list<uint32_t> clusters = {0, 1, 2})
  {
    const uint64_t digest = nodes[from][0]->from(from + 1).digest;
    for (uint32_t cluster : clusters)
      for (auto& node : nodes[cluster])
        if (const FleetProbeTotal total = node->from(from + 1); total.count != count || total.digest != digest) return false;
    return true;
  }
};

static void copies(const std::string& root)
{
  World world(root);
  FleetProbeStore& store = world.nodes[0][0]->member->store;
  const uint64_t last = store.write(1, 1, 3);
  expect(last == 3 && world.nodes[0][0]->member->holders(last, 5'000) >= 2, "a_write_is_confirmed_once_a_second_member_has_it");
  expect(world.until([&] { return world.agree(0, 3); }), "it_reaches_every_member_of_every_cluster");
  expect(store.write(1, 2, 4) == 5 && world.until([&] { return world.agree(0, 5); }), "a_repeated_write_counts_once");

  // One cluster is cut off from both others. All go on, and catch up.
  world.cutOff(2, true);
  const int64_t started = fleetProbeNowMs();
  for (uint32_t cluster = 0; cluster < 3; ++cluster)
    (void)world.nodes[cluster][1]->member->store.write(cluster + 1, 100, 20'000);
  expect(world.until([&] { return world.agree(0, 20'005, {0, 1}) && world.agree(1, 20'000, {0, 1}); }) && fleetProbeNowMs() - started < 8'000,
         "an_outage_holds_nobody_up");
  expect(world.nodes[2][0]->from(1).count == 5 && world.nodes[0][0]->from(3).count == 0, "nothing_crosses_it");
  world.cutOff(2, false);
  expect(world.until([&] { return world.agree(0, 20'005) && world.agree(1, 20'000) && world.agree(2, 20'000); }), "everyone_catches_up_afterwards");
  expect(world.until([&] {
           uint32_t streams = 0;
           for (auto& node : world.nodes[0])
             for (const auto& [cluster, stream] : node->member->streams()) { if (stream.writesBehind != 0) return false; ++streams; }
           return streams == 2;
         }), "and_the_sending_side_knows");
}

static void restarts(const std::string& root)
{
  const std::string path = root + "/alone";
  FleetProbeRecord torn = {};
  uint64_t identity = 0;
  {
    FleetProbeStore store;
    expect(store.open(path) && store.write(1, 10, 5'000) == 5'000, "writes_are_taken");
    identity = store.identity();
    const auto records = store.beyond({}, 2);
    std::vector<FleetProbeRecord> gap = {records[0], records[1]};
    FleetProbeStore other;
    expect(other.open(root + "/other") && !other.accept({records[1]}) && other.accept(gap) && other.accept(gap) && other.totals()[1].count == 2,
           "a_gap_is_refused_and_a_repeat_ignored");
    gap[0].id ^= 1;
    expect(!other.accept({gap[0]}), "a_damaged_write_is_refused");
    torn = records[0];
  }
  if (FILE *file = std::fopen(path.c_str(), "ab"))
  {
    std::fwrite(&torn, 1, 17, file);
    std::fclose(file);
  }
  FleetProbeStore store;
  expect(store.open(path) && store.identity() == identity && store.totals()[1].count == 5'000 && store.write(1, 9'000, 1) == 5'001,
         "a_restart_keeps_every_whole_write");
}

int main(void)
{
  char root[] = "/tmp/prodigy-fleet-probe.XXXXXX";
  if (::mkdtemp(root) == nullptr) return 1;
  restarts(root);
  copies(root);
  std::filesystem::remove_all(root);
  std::printf("%s\n", failures == 0 ? "all passed" : "FAILED");
  return failures == 0 ? 0 : 1;
}
