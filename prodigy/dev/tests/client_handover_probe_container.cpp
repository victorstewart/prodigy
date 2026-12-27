// Both ends of a client connection that Prodigy moves while a store is updated
// in place (prodigy_dev_client_handover_qualification.sh).
//
// A store member serves its `clients` service: one reply per request line,
// 50 ms after it, so that a member that stops early always cuts one off.
//
// A client keeps one request in flight on the pairing Prodigy gave it and
// counts every request that got no reply. By default it takes part in pairing
// handovers. With HANDOVER_PROBE_LEGACY=1 it acts like an application on an
// older SDK: it never declares, and uses the pairing it was given last.
//
// The evidence is on stdout, which `mothership containerLogs` returns.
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

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

static void pause(uint32_t ms)
{
  std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

static bool sendLine(int fd, const std::string& line)
{
  const std::string framed = line + "\n";
  return ::send(fd, framed.data(), framed.size(), MSG_NOSIGNAL) == ssize_t(framed.size());
}

static bool receiveLine(int fd, std::string& line)
{
  line.clear();
  char byte = 0;
  while (::recv(fd, &byte, 1, 0) == 1)
  {
    if (byte == '\n') return true;
    line.push_back(byte);
  }
  return false;
}

class HandoverProbe final : public NeuronHubDispatch, public TimeoutDispatcher {
private:

  std::unique_ptr<NeuronHub> hub;
  TimeoutPacket tick = {};
  std::string name;
  const bool legacy = getenv("HANDOVER_PROBE_LEGACY") != nullptr;
  std::atomic<uint32_t> connections = 0;

  // Shared with the client thread. Only the ring thread may use the hub.
  std::mutex mutex;
  std::map<uint128_t, ProdigyPairingFrame> held;
  uint128_t wanted = 0;
  uint128_t retiring = 0;
  std::vector<uint128_t> left;

  void serve(int fd)
  {
    connections += 1;
    std::string request;
    while (receiveLine(fd, request))
    {
      pause(50);
      if (sendLine(fd, name) == false) break;
    }
    ::close(fd);
    connections -= 1;
  }

  void listen(uint16_t port)
  {
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    const int reuse = 1;
    sockaddr_in6 local = {};
    local.sin6_family = AF_INET6;
    local.sin6_port = htons(port);
    if (fd < 0 || ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0 ||
        ::bind(fd, reinterpret_cast<const sockaddr *>(&local), sizeof(local)) != 0 || ::listen(fd, 64) != 0)
    {
      std::perror("handover-probe listen");
      _exit(EXIT_FAILURE);
    }
    std::thread([this, fd] {
      for (;;)
      {
        const int accepted = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (accepted >= 0) std::thread(&HandoverProbe::serve, this, accepted).detach();
      }
    }).detach();
  }

  static int dial(const ProdigyPairingFrame& pairing)
  {
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return -1;
    const timeval limit = {.tv_sec = 2, .tv_usec = 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(pairing.port);
    std::memcpy(&remote.sin6_addr, &pairing.address, 16);
    if (::connect(fd, reinterpret_cast<const sockaddr *>(&remote), sizeof(remote)) == 0) return fd;
    ::close(fd);
    return -1;
  }

  void runClient(void)
  {
    int fd = -1;
    uint128_t used = 0;
    uint64_t requests = 0, failures = 0, handovers = 0;
    std::string member, serving;
    auto report = [&](const char *event) {
      std::printf("handover-probe client=%s legacy=%d event=%s member=%s requests=%llu failures=%llu handovers=%llu\n",
                  name.c_str(), int(legacy), event, serving.c_str(), (unsigned long long)requests,
                  (unsigned long long)failures, (unsigned long long)handovers);
      std::fflush(stdout);
    };
    auto reported = std::chrono::steady_clock::now();
    for (;;)
    {
      uint128_t target = 0;
      ProdigyPairingFrame pairing = {};
      {
        std::lock_guard lock(mutex);
        target = wanted;
        if (auto found = held.find(target); found != held.end()) pairing = found->second;
        else target = 0;
      }
      if (target != 0 && target != used)
      {
        // The new connection is up before the old one closes.
        if (const int next = dial(pairing); next >= 0)
        {
          if (fd >= 0) ::close(fd);
          fd = next;
          used = target;
          std::lock_guard lock(mutex);
          if (retiring != 0 && retiring != used)
          {
            left.push_back(std::exchange(retiring, 0));
            handovers += 1;
          }
        }
      }
      if (used == 0)
      {
        pause(20); // no store member yet
        continue;
      }
      requests += 1;
      if (fd < 0 || sendLine(fd, "request") == false || receiveLine(fd, member) == false)
      {
        failures += 1;
        report("failed");
        if (fd >= 0) ::close(fd);
        fd = dial(pairing);
        pause(50);
      }
      else if (member != serving)
      {
        serving = member;
        report("serving");
      }
      if (const auto now = std::chrono::steady_clock::now(); now - reported >= std::chrono::seconds(1))
      {
        reported = now;
        report("progress");
      }
    }
  }

  void armTick(void)
  {
    tick.clear();
    tick.dispatcher = this;
    tick.setTimeoutMs(20);
    Ring::queueTimeout(&tick);
  }

  void apply(const ProdigyPairingFrame& pairing, bool activate)
  {
    if (pairing.role != uint8_t(ProdigySDK::ServiceRole::clients)) return;
    std::lock_guard lock(mutex);
    if (activate)
    {
      const bool known = held.contains(pairing.secret);
      held[pairing.secret] = pairing;
      if (wanted == 0 || (legacy && known == false)) wanted = pairing.secret;
      return;
    }
    held.erase(pairing.secret);
    if (retiring == pairing.secret) retiring = 0;
    if (wanted == pairing.secret) wanted = held.empty() ? 0 : held.begin()->first;
  }

public:

  void beginShutdown(void) override
  {
    std::printf("handover-probe stop=%s connections=%u\n", name.c_str(), connections.load());
    std::fflush(stdout);
    _exit(EXIT_SUCCESS);
  }

  void subscriptionPairing(const ProdigyPairingFrame& pairing) override
  {
    apply(pairing, pairing.activate);
  }

  void pairingHandover(uint128_t from, uint128_t to, uint32_t) override
  {
    std::lock_guard lock(mutex);
    if (held.contains(from) == false || held.contains(to) == false) return;
    wanted = to;
    retiring = from;
  }

  void credentialsRefresh(const CredentialDelta&) override
  {
    hub->acknowledgeCredentialsRefresh();
  }

  void dispatchTimeout(TimeoutPacket *) override
  {
    std::vector<uint128_t> confirmed;
    {
      std::lock_guard lock(mutex);
      confirmed.swap(left);
    }
    for (uint128_t secret : confirmed) (void)hub->confirmPairingHandover(secret);
    armTick();
  }

  void run(int argc, char *argv[])
  {
    Ring::createRing(64, 128, 512, 128, -1, -1, 0);
    hub = std::make_unique<NeuronHub>(this);
    hub->fillFromMainArgs(argc, argv);
    hub->afterRing();

    const ContainerParameters& parameters = hub->parameters;
    char text[17] = {};
    std::snprintf(text, sizeof(text), "%016llx", (unsigned long long)uint64_t(parameters.uuid));
    name = text;

    uint16_t port = 0;
    for (const ContainerOwnService& own : parameters.ownServices)
      if (own.role == uint8_t(ProdigySDK::ServiceRole::clients) && own.shardGroup == parameters.shardGroup) port = own.port;
    std::printf("handover-probe start=%s role=%s pid=%d\n", name.c_str(), port != 0 ? "member" : "client", int(getpid()));
    std::fflush(stdout);
    if (port != 0) listen(port);
    else
    {
      for (const ProdigyPairingFrame& pairing : parameters.subscriptionPairings) apply(pairing, true);
      if (legacy == false) hub->declarePairingHandover();
      std::thread(&HandoverProbe::runClient, this).detach();
      armTick();
    }
    hub->signalRuntimeReady();
    hub->signalReady();
    Ring::start();
  }
};

int main(int argc, char *argv[])
{
  HandoverProbe probe;
  probe.run(argc, argv);
  return EXIT_FAILURE;
}
