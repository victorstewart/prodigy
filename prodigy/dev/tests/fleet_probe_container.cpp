// The application of the whole-fleet tests: a store that is copied between
// clusters, and the front that takes its clients. One program plays both,
// because a stateful plan cannot declare wormholes.
//
// As a member of the store (a stateful plan with `fleet.replicate`), it keeps
// the writes of its shard group on /storage and copies them from every sibling
// and cousin that Prodigy pairs it to (fleet_probe_store.h). It never waits
// for another cluster.
//
// As the front (a stateless plan with wormholes that subscribes to all of the
// store's `clients`), it answers one request per TCP line or UDP datagram:
//
//   write <group> <id> <count>    takes the writes id .. id+count-1
//   -> wrote cluster=1 group=0 member=<hex> id=7 count=3 held=2 front=1/<hex>
//   read <group>
//   -> holds cluster=1 group=0 member=<hex> from1=<count>:<digest> from2=... front=1/<hex>
//   anything that fails
//   -> error <reason> front=1/<hex>
//
// `cluster` and `group` are the ones that answered, and the number after
// `front=` is the cluster whose front did. `held` counts the members of the
// group in that cluster that have the writes on disk. Two members with the
// same count and digest from a cluster hold the same writes from it. A client
// that got no answer may repeat a write with the same id: a cluster that has
// it does not count it again.
//
// stdout, which `mothership containerLogs` returns, has one line for each
// pairing and each connection that opens or closes, and one each time the
// totals changed.
#include <networking/includes.h>
#include <services/debug.h>
#include <services/bitsery.h>
#include <services/crypto.h>
#include <services/filesystem.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/pool.h>
#include <networking/ring.h>
#include <prodigy/neuron.hub.h>
#include <prodigy/dev/tests/fleet_probe_store.h>

#include <prodigy/quic.cid.generator.h>

#include <array>
#include <memory>
#include <set>
#include <sstream>

#include <arpa/inet.h>

static uint32_t clusterOf(uint128_t address)
{
  uint8_t bytes[16];
  std::memcpy(bytes, &address, sizeof(bytes));
  return bytes[11]; // the datacenter tag of a container address
}

static std::string hex(uint64_t value)
{
  char text[17] = {};
  std::snprintf(text, sizeof(text), "%016llx", (unsigned long long)value);
  return text;
}

static void say(const std::string& line)
{
  std::printf("fleet-probe %s\n", line.c_str());
  std::fflush(stdout);
}

static bool receiveLine(int fd, std::string& line)
{
  line.clear();
  for (char byte = 0; line.size() < 512 && ::recv(fd, &byte, 1, 0) == 1;)
  {
    if (byte == '\n') return true;
    line.push_back(byte);
  }
  return false;
}

static bool sendAll(int fd, const std::string& text)
{
  return ::send(fd, text.data(), text.size(), MSG_NOSIGNAL) == ssize_t(text.size());
}

static void limitWaits(int fd, int seconds)
{
  const timeval limit = {.tv_sec = seconds, .tv_usec = 0};
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
}

static int dial(const ProdigyPairingFrame& pairing)
{
  const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
  if (fd < 0) return -1;
  limitWaits(fd, 2);
  sockaddr_in6 remote = {};
  remote.sin6_family = AF_INET6;
  remote.sin6_port = htons(pairing.port);
  std::memcpy(&remote.sin6_addr, &pairing.address, 16);
  if (::connect(fd, reinterpret_cast<const sockaddr *>(&remote), sizeof(remote)) == 0) return fd;
  ::close(fd);
  return -1;
}

static int bound(uint16_t port, int family, int type)
{
  const int fd = ::socket(family, type | SOCK_CLOEXEC, 0);
  const int on = 1;
  sockaddr_storage local = {};
  socklen_t length = sizeof(sockaddr_in6);
  if (family == AF_INET6)
  {
    auto& six = reinterpret_cast<sockaddr_in6&>(local);
    six.sin6_family = AF_INET6;
    six.sin6_port = htons(port);
    (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
  }
  else
  {
    auto& four = reinterpret_cast<sockaddr_in&>(local);
    four.sin_family = AF_INET;
    four.sin_port = htons(port);
    length = sizeof(sockaddr_in);
  }
  if (fd < 0 || ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
      ::bind(fd, reinterpret_cast<const sockaddr *>(&local), length) != 0 || (type == SOCK_STREAM && ::listen(fd, 256) != 0))
  {
    std::perror("fleet-probe listen");
    _exit(EXIT_FAILURE);
  }
  return fd;
}

// Hands every connection to a thread of its own.
static void accepting(int listener, std::function<void(int)> serve)
{
  std::thread([listener, serve = std::move(serve)] {
    for (;;)
      if (const int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC); fd >= 0) std::thread(serve, fd).detach();
      else std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }).detach();
}

class FleetProbe final : public NeuronHubDispatch, public TimeoutDispatcher {
private:

  std::unique_ptr<NeuronHub> hub;
  std::unique_ptr<FleetProbeMember> member; // not in the front
  std::string name;
  uint32_t cluster = 0;
  TimeoutPacket tick = {};
  uint64_t reportedVersion = 0;

  struct Reported {
    ProdigyCousinProgress progress;
    int64_t atMs = 0;
  };
  std::map<uint32_t, Reported> reported; // by the other cluster

  // Shared with the threads. Only the ring thread may use the hub.
  std::mutex mutex;
  std::map<uint128_t, ProdigyPairingFrame> peers; // that this container dials
  std::map<uint32_t, uint128_t> served;           // the front: who answered last for a group
  std::atomic<uint32_t> datagrams = 0;
  using ConnectionID = std::array<uint8_t, QUIC_CID_LEN>;
  std::set<ConnectionID> quicIDs;
  uint32_t nonceCursor = 1; // only the ring thread issues IDs

  static const char *roleName(uint8_t role)
  {
    switch (ProdigySDK::ServiceRole(role))
    {
      case ProdigySDK::ServiceRole::clients: return "clients";
      case ProdigySDK::ServiceRole::siblings: return "siblings";
      case ProdigySDK::ServiceRole::cousins: return "cousins";
      case ProdigySDK::ServiceRole::seeding: return "seeding";
      case ProdigySDK::ServiceRole::sharding: return "sharding";
    }
    return "unknown";
  }

  void sayPairing(const char *event, const char *direction, const ProdigyPairingFrame& pairing)
  {
    std::ostringstream line;
    line << "pairing=" << event << " direction=" << direction << " role=" << roleName(pairing.role) << " member=" << name << " cluster=" << cluster
         << " group=" << (member ? int64_t(member->group) : -1) << " peerCluster=" << clusterOf(pairing.address) << " peerGroup="
         << (pairing.peerShardGroup == ProdigySDK::NoShardGroup ? int64_t(-1) : int64_t(pairing.peerShardGroup))
         << " serviceGroup=" << int64_t(pairing.serviceShardGroup) << " secret=" << hex(uint64_t(pairing.secret));
    say(line.str());
  }

  bool held(const ProdigyPairingFrame& pairing)
  {
    std::lock_guard lock(mutex);
    const auto found = peers.find(pairing.secret);
    return found != peers.end() && found->second.address == pairing.address && found->second.port == pairing.port;
  }

  void apply(const ProdigyPairingFrame& pairing, bool activate)
  {
    {
      std::lock_guard lock(mutex);
      const auto known = peers.find(pairing.secret);
      if (activate ? known != peers.end() && known->second.address == pairing.address && known->second.port == pairing.port : known == peers.end()) return;
      if (activate) peers[pairing.secret] = pairing;
      else peers.erase(known);
    }
    sayPairing(activate ? "open" : "close", "from", pairing);
    if (!activate || !member || pairing.role == uint8_t(ProdigySDK::ServiceRole::clients)) return;
    std::thread([this, pairing] {
      member->copy([&] { return dial(pairing); }, [&] { return held(pairing); }, clusterOf(pairing.address), pairing.serviceShardGroup);
    }).detach();
  }

  // ---- the store

  std::string answer(const std::string& request)
  {
    std::istringstream words(request);
    std::string verb;
    uint32_t group = 0;
    std::ostringstream reply;
    words >> verb >> group;
    if (!words) return "error malformed";
    if (group != member->group) return "error other-group";
    if (verb == "write")
    {
      uint64_t id = 0;
      uint32_t count = 0;
      words >> id >> count;
      if (!words || id == 0 || count == 0 || count > FleetProbeStore::maximumWrite || id > UINT64_MAX - count) return "error malformed";
      const uint64_t number = member->store.write(cluster, id, count);
      if (number == 0) return "error storage";
      reply << "wrote cluster=" << cluster << " group=" << group << " member=" << name << " id=" << id << " count=" << count
            << " held=" << member->holders(number, 1'000);
      return reply.str();
    }
    if (verb != "read") return "error malformed";
    reply << "holds cluster=" << cluster << " group=" << group << " member=" << name << totals();
    return reply.str();
  }

  std::string totals(void)
  {
    std::string text;
    for (const auto& [from, total] : member->store.totals()) text += " from" + std::to_string(from) + "=" + std::to_string(total.count) + ":" + hex(total.digest);
    return text;
  }

  void serveStore(void)
  {
    const ContainerParameters& parameters = hub->parameters;
    member = std::make_unique<FleetProbeMember>(cluster, parameters.shardGroup, [this](const char *direction, bool open, uint32_t peerCluster, uint32_t peerGroup) {
      std::ostringstream line;
      line << "stream=" << (open ? "up" : "down") << " direction=" << direction << " member=" << name << " cluster=" << cluster << " group=" << member->group
           << " peerCluster=" << peerCluster << " peerGroup=" << peerGroup;
      say(line.str());
    });
    if (!member->store.open("/storage/fleet-probe.writes"))
    {
      std::perror("fleet-probe storage");
      _exit(EXIT_FAILURE);
    }
    for (const ContainerOwnService& own : parameters.ownServices)
    {
      if (own.role == uint8_t(ProdigySDK::ServiceRole::clients))
        accepting(bound(own.port, AF_INET6, SOCK_STREAM), [this](int fd) {
          std::string request;
          while (receiveLine(fd, request) && sendAll(fd, answer(request) + "\n")) {}
          ::close(fd);
        });
      else accepting(bound(own.port, AF_INET6, SOCK_STREAM), [this](int fd) { member->supply(fd); });
    }
  }

  // ---- the front

  std::string forward(const std::string& request)
  {
    std::istringstream words(request);
    std::string verb, reply;
    uint32_t group = 0;
    words >> verb >> group;
    if (!words || (verb != "write" && verb != "read")) return "error malformed";
    std::vector<ProdigyPairingFrame> members;
    {
      std::lock_guard lock(mutex);
      for (const auto& [secret, pairing] : peers)
        if (pairing.role == uint8_t(ProdigySDK::ServiceRole::clients) && pairing.serviceShardGroup == group) members.push_back(pairing);
      if (const auto last = served.find(group); last != served.end())
        std::stable_partition(members.begin(), members.end(), [&](const auto& pairing) { return pairing.secret == last->second; });
    }
    if (members.empty()) return "error no-member";
    for (const ProdigyPairingFrame& pairing : members)
    {
      const int fd = dial(pairing);
      if (fd < 0) continue;
      const bool answered = sendAll(fd, request + "\n") && receiveLine(fd, reply);
      ::close(fd);
      if (!answered) continue;
      std::lock_guard lock(mutex);
      served[group] = pairing.secret;
      return reply;
    }
    return "error no-answer";
  }

  std::string clientReply(std::string request)
  {
    while (!request.empty() && (request.back() == '\n' || request.back() == '\r')) request.pop_back();
    return forward(request) + " front=" + std::to_string(cluster) + "/" + name + "\n";
  }

  // The phone keeps its ID when the front gets a new key.
  void wormholesRefresh(const Vector<Wormhole>& wormholes) override
  {
    for (const Wormhole& wormhole : wormholes)
    {
      if (!wormhole.isQuic) continue;
      if (!wormhole.hasQuicCidKeyState || !wormhole.externalAddress.is6 || !hub->parameters.private6.network.is6)
      {
        say("quic missing key or IPv6 address");
        _exit(EXIT_FAILURE);
      }
      sockaddr_in6 destination = {};
      destination.sin6_family = AF_INET6;
      destination.sin6_port = htons(wormhole.externalPort);
      std::memcpy(&destination.sin6_addr, wormhole.externalAddress.v6, sizeof(destination.sin6_addr));

      uint8_t containerID[5];
      std::memcpy(containerID, hub->parameters.private6.network.v6 + 11, sizeof(containerID));
      const auto& state = wormhole.quicCidKeyState;
      uint8_t key[16];
      wormholeQuicCidExtractKeyBytes(state.keyMaterialByIndex[state.activeKeyIndex & 1], key);
      ProdigyQuicCidEncryptor encryptor;
      ProdigyQuicCID cid = {};
      if (encryptor.setKey(key))
        cid = prodigyGenerateQuicCID(encryptor, containerID, &nonceCursor,
                                     reinterpret_cast<const sockaddr *>(&destination));
      ConnectionID id;
      if (cid.id_len != id.size())
      {
        say("quic failed to issue connection ID");
        _exit(EXIT_FAILURE);
      }
      std::memcpy(id.data(), cid.id, id.size());
      {
        std::lock_guard lock(mutex);
        quicIDs.insert(id);
      }
      std::string text;
      for (uint8_t byte : id)
      {
        constexpr char digits[] = "0123456789abcdef";
        text += digits[byte >> 4];
        text += digits[byte & 15];
      }
      say("quic front=" + name + " cid=" + text);
    }
  }

  void serveQuic(int fd)
  {
    const std::string tag = std::to_string(cluster);
    const std::string reply = "quic cluster=" + tag + " front=" + tag + "/" + name;
    for (;;)
    {
      // Only the short header and the destination ID matter to this probe.
      uint8_t header[1 + QUIC_CID_LEN];
      sockaddr_storage source = {};
      socklen_t length = sizeof(source);
      const ssize_t bytes = ::recvfrom(fd, header, sizeof(header), 0, reinterpret_cast<sockaddr *>(&source), &length);
      if (bytes != ssize_t(sizeof(header)) || header[0] != 0x40) continue;
      ConnectionID id;
      std::memcpy(id.data(), header + 1, id.size());
      {
        std::lock_guard lock(mutex);
        if (!quicIDs.contains(id)) continue;
      }
      (void)::sendto(fd, reply.data(), reply.size(), MSG_NOSIGNAL, reinterpret_cast<const sockaddr *>(&source), length);
    }
  }

  void serveFront(void)
  {
    wormholesRefresh(hub->parameters.wormholes);
    std::set<std::tuple<uint16_t, int, int>> open;
    for (const Wormhole& wormhole : hub->parameters.wormholes)
    {
      const int family = wormhole.externalAddress.is6 ? AF_INET6 : AF_INET;
      const int type = wormhole.layer4 == IPPROTO_TCP ? SOCK_STREAM : SOCK_DGRAM;
      if (!open.emplace(wormhole.containerPort, family, type).second) continue;
      const int fd = bound(wormhole.containerPort, family, type);
      if (type == SOCK_STREAM)
        accepting(fd, [this](int accepted) {
          limitWaits(accepted, 60);
          std::string request;
          while (receiveLine(accepted, request) && sendAll(accepted, clientReply(request))) {}
          ::close(accepted);
        });
      else if (wormhole.isQuic) std::thread(&FleetProbe::serveQuic, this, fd).detach();
      else std::thread(&FleetProbe::serveDatagrams, this, fd).detach();
    }
  }

  void serveDatagrams(int fd)
  {
    for (;;)
    {
      char buffer[512];
      sockaddr_storage source = {};
      socklen_t length = sizeof(source);
      const ssize_t bytes = ::recvfrom(fd, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr *>(&source), &length);
      if (bytes <= 0 || datagrams >= 64) continue; // UDP may drop it
      ++datagrams;
      std::thread([this, fd, source, length, request = std::string(buffer, size_t(bytes))] {
        const std::string reply = clientReply(request);
        (void)::sendto(fd, reply.data(), reply.size(), MSG_NOSIGNAL, reinterpret_cast<const sockaddr *>(&source), length);
        --datagrams;
      }).detach();
    }
  }

  void armTick(void)
  {
    tick.clear();
    tick.dispatcher = this;
    tick.setTimeoutMs(1'000);
    Ring::queueTimeout(&tick);
  }

  // How far each other cluster is behind this member. Only the member that
  // holds a stream to a cluster knows; it says when the stream has gone.
  void reportProgress(void)
  {
    const auto streams = member->streams();
    const int64_t now = fleetProbeNowMs();
    for (const auto& [other, stream] : streams) reported.try_emplace(other);
    for (auto entry = reported.begin(); entry != reported.end();)
    {
      auto& [other, last] = *entry;
      const auto stream = streams.find(other);
      ProdigyCousinProgress next = {};
      next.fromTag = uint8_t(cluster);
      next.toTag = uint8_t(other);
      next.state = stream == streams.end() ? ProdigyCousinStreamState::waiting : ProdigyCousinStreamState::streaming;
      if (stream != streams.end())
      {
        next.bytesBehind = stream->second.writesBehind * sizeof(FleetProbeRecord);
        next.oldestWaitingMs = stream->second.oldestWaitingMs;
      }
      if (last.atMs == 0 || now - last.atMs >= 30'000 || next.state != last.progress.state || next.bytesBehind != last.progress.bytesBehind)
      {
        (void)hub->reportCousinProgress(next);
        last = {next, now};
      }
      entry = stream == streams.end() ? reported.erase(entry) : std::next(entry);
    }
  }

public:

  void beginShutdown(void) override
  {
    say("stop=" + name);
    _exit(EXIT_SUCCESS);
  }

  void subscriptionPairing(const ProdigyPairingFrame& pairing) override { apply(pairing, pairing.activate); }
  void advertisementPairing(const ProdigyPairingFrame& pairing) override { sayPairing(pairing.activate ? "open" : "close", "to", pairing); }
  void credentialsRefresh(const CredentialDelta&) override { hub->acknowledgeCredentialsRefresh(); }

  void fleetClusters(const ProdigyFleetContainerNotice& notice) override
  {
    std::string line = "clusters=" + std::to_string(notice.localTag);
    for (const ProdigyFleetContainerCluster& each : notice.clusters)
      if (each.tag != notice.localTag)
        line += " " + std::to_string(each.tag) + (each.replicates ? ":copies" : ":apart") + (each.reachable ? ":reachable" : ":away");
    say(line);
  }

  void dispatchTimeout(TimeoutPacket *) override
  {
    reportProgress();
    if (const uint64_t version = member->store.version(); version != reportedVersion)
    {
      reportedVersion = version;
      say("holds member=" + name + " cluster=" + std::to_string(cluster) + " group=" + std::to_string(member->group) + totals());
    }
    armTick();
  }

  void run(int argc, char *argv[])
  {
    Ring::createRing(64, 128, 512, 128, -1, -1, 0);
    hub = std::make_unique<NeuronHub>(this);
    hub->fillFromMainArgs(argc, argv);
    hub->afterRing();

    const ContainerParameters& parameters = hub->parameters;
    name = hex(uint64_t(parameters.uuid));
    uint128_t address = 0;
    std::memcpy(&address, parameters.private6.network.v6, 16);
    cluster = clusterOf(address);
    const bool store = parameters.shardGroup != ProdigySDK::NoShardGroup;
    if (store) serveStore();
    else serveFront();
    // `storage` stays the same as long as the member keeps its writes. `tag` is what it knew when it started.
    say("start=" + name + " role=" + (store ? "store" : "front") + " cluster=" + std::to_string(cluster) +
        (store ? " group=" + std::to_string(parameters.shardGroup) + " storage=" + hex(member->store.identity()) +
                      " tag=" + std::to_string(parameters.datacenterUniqueTag) : std::string()));
    for (const ProdigyPairingFrame& pairing : parameters.subscriptionPairings) apply(pairing, true);
    for (const ProdigyPairingFrame& pairing : parameters.advertisementPairings) sayPairing("open", "to", pairing);
    if (store) armTick();
    hub->signalRuntimeReady();
    hub->signalReady();
    Ring::start();
  }
};

int main(int argc, char *argv[])
{
  FleetProbe probe;
  probe.run(argc, argv);
  return EXIT_FAILURE;
}
