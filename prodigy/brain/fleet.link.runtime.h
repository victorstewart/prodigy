#pragma once

// The connections behind the fleet links (prodigy/fleet.link.h). One thread
// owns every socket and session of a cluster's links; the Brain gives it the
// peers and the frames to send, and drains events from it on its own Ring. The
// thread only polls and never blocks on one peer, so a peer that hangs delays
// no other peer and nothing in the Brain.
//
// Only a source that is the link address of a tag of this fleet is served.
// Such an address is reachable only through the BGP announcement of that
// cluster's slice, so an outsider is refused before any key work.

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <prodigy/fleet.link.h>
#include <prodigy/mothership.management.io.h>

class ProdigyFleetLinkRuntime {
public:

  // A numeric socket address: IPv6 for every link address, IPv4 where a test
  // host has no IPv6.
  struct Endpoint {
    sockaddr_storage address = {};
    socklen_t length = 0;

    sockaddr *raw(void) { return reinterpret_cast<sockaddr *>(&address); }

    // The address without the port, in 16 bytes.
    std::array<uint8_t, 16> host(void) const
    {
      std::array<uint8_t, 16> bytes = {};
      if (address.ss_family == AF_INET6) std::memcpy(bytes.data(), &reinterpret_cast<const sockaddr_in6&>(address).sin6_addr, 16);
      else
      {
        bytes[10] = bytes[11] = 0xff;
        std::memcpy(bytes.data() + 12, &reinterpret_cast<const sockaddr_in&>(address).sin_addr, 4);
      }
      return bytes;
    }

    uint16_t port(void) const
    {
      return ntohs(address.ss_family == AF_INET6 ? reinterpret_cast<const sockaddr_in6&>(address).sin6_port
                                                 : reinterpret_cast<const sockaddr_in&>(address).sin_port);
    }

    void port(uint16_t number)
    {
      if (address.ss_family == AF_INET6) reinterpret_cast<sockaddr_in6&>(address).sin6_port = htons(number);
      else reinterpret_cast<sockaddr_in&>(address).sin_port = htons(number);
    }

    static Endpoint of(const IPAddress& address, uint16_t number)
    {
      Endpoint endpoint = {};
      if (address.is6)
      {
        auto& in6 = reinterpret_cast<sockaddr_in6&>(endpoint.address);
        in6.sin6_family = AF_INET6;
        std::memcpy(in6.sin6_addr.s6_addr, address.v6, 16);
        endpoint.length = sizeof(in6);
      }
      else
      {
        auto& in4 = reinterpret_cast<sockaddr_in&>(endpoint.address);
        in4.sin_family = AF_INET;
        std::memcpy(&in4.sin_addr, address.dummy4, 4);
        endpoint.length = sizeof(in4);
      }
      endpoint.port(number);
      return endpoint;
    }
  };

  struct Config {
    uint8_t localTag = 0;
    // The link address and port of a tag; the local tag's is listened on and
    // is the source of every dial.
    std::function<bool(uint8_t, Endpoint&)> address;
    // Whether a source is the link address of some tag of this fleet.
    std::function<bool(const Endpoint&)> admits;
    int64_t handshakeTimeoutMs = prodigyManagementHandshakeTimeoutMs;
    int64_t heartbeatMs = prodigyFleetLinkHeartbeatMs;
    int64_t timeoutMs = prodigyFleetLinkTimeoutMs;
    int64_t minimumRetryMs = 1'000;
    int64_t maximumRetryMs = 30'000;
    // How long a missing link is waited for before the peer is asked for its
    // roster, and between the later questions.
    int64_t queryAfterMs = 2'000;
    int64_t queryEveryMs = 60'000;
    uint64_t maximumQueuedBytes = 64u << 20; // each way, of one link
    uint32_t maximumHandshakes = 64;
    uint32_t sourceBurst = 16;
    uint32_t sourcePerSecond = 4;
  };

  struct Peer {
    uint8_t tag = 0;
    ProdigyFleetLinkBinding binding;
  };

  struct Event {
    enum class Kind : uint8_t {
      up,      // authenticated; `link` names this connection from now on
      down,    // `reason` says why
      failed,  // no link could be made; only when the reason is a new one
      message, // one frame other than a heartbeat
      roster,  // an answer to a question: a serialized, unverified ProdigySignedFleetRoster
      tried    // the first attempt to reach this peer has ended, either way
    };
    Kind kind = Kind::tried;
    uint8_t tag = 0;
    uint64_t link = 0;
    ProdigyFleetTopic topic = ProdigyFleetTopic::heartbeat;
    String body;
    const char *reason = "";
  };

  ProdigyFleetLinkRuntime() = default;
  ProdigyFleetLinkRuntime(const ProdigyFleetLinkRuntime&) = delete;
  ProdigyFleetLinkRuntime& operator=(const ProdigyFleetLinkRuntime&) = delete;
  ~ProdigyFleetLinkRuntime() { stop(); }

  bool running(void) const { return worker.joinable(); }
  // Readable while events wait.
  int eventFD(void) const { return ringFD; }
  uint16_t boundPort(void) const { return port; }

  bool start(const Config& incoming, String *failure = nullptr)
  {
    stop();
    auto fail = [&](const char *text) {
      if (failure != nullptr)
      {
        failure->assign(text);
        if (errno != 0) { failure->append(": "_ctv); failure->append(std::strerror(errno)); }
      }
      closeFDs();
      return false;
    };
    errno = 0;
    config = incoming;
    Endpoint local = {};
    if (config.localTag == 0 || !config.address || !config.admits || !config.address(config.localTag, local))
      return fail("fleet link configuration incomplete");
    listenFD = ::socket(local.address.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listenFD < 0) return fail("fleet link socket failed");
    int one = 1;
    (void)::setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    prepare(listenFD, local);
    if (::bind(listenFD, local.raw(), local.length) != 0) return fail("fleet link bind failed");
    if (::listen(listenFD, 64) != 0) return fail("fleet link listen failed");
    if (::getsockname(listenFD, local.raw(), &local.length) != 0) return fail("fleet link getsockname failed");
    port = local.port();
    wakeFD = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    ringFD = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wakeFD < 0 || ringFD < 0) return fail("fleet link eventfd failed");
    stopping = false;
    worker = std::thread([this] { run(); });
    return true;
  }

  // Closes every link without waiting for a peer. No event follows.
  void stop(void)
  {
    if (worker.joinable())
    {
      stopping = true;
      signal(wakeFD);
      worker.join();
    }
    connections.clear();
    states.clear();
    limiters.clear();
    closeFDs();
    std::lock_guard<std::mutex> guard(lock);
    events.clear();
    outbound.clear();
    pendingPeers.clear();
    peersChanged = false;
    eventBytes = 0;
    answer.clear();
    answerGeneration = 0;
  }

  // Replaces the peers, and the roster handed to a cluster that asks. A link
  // whose peer keeps its binding goes on.
  void setPeers(std::vector<Peer> peers, uint64_t rosterGeneration, ProdigySignedFleetRoster roster)
  {
    String bytes = {};
    BitseryEngine::serialize(bytes, roster);
    {
      std::lock_guard<std::mutex> guard(lock);
      pendingPeers = std::move(peers);
      peersChanged = true;
      answer = std::move(bytes);
      answerGeneration = rosterGeneration;
    }
    signal(wakeFD);
  }

  // Queues one frame. False when the link is gone or too far behind; in the
  // second case it also closes, so that the peer starts over with whole sets.
  bool send(uint64_t link, ProdigyFleetTopic topic, const String& body)
  {
    if (body.size() > prodigyFleetLinkMaximumFrameBytes - 32) return false;
    {
      std::lock_guard<std::mutex> guard(lock);
      const auto found = outbound.find(link);
      if (found == outbound.end() || found->second.close) return false;
      if (found->second.bytes + body.size() > config.maximumQueuedBytes) found->second.close = "the peer reads too slowly";
      else
      {
        String frame = {};
        appendFrame(frame, topic, body);
        found->second.bytes += frame.size();
        found->second.frames.push_back(std::move(frame));
      }
    }
    signal(wakeFD);
    std::lock_guard<std::mutex> guard(lock);
    const auto found = outbound.find(link);
    return found != outbound.end() && found->second.close == nullptr;
  }

  // `reason` must be a literal.
  void close(uint64_t link, const char *reason)
  {
    {
      std::lock_guard<std::mutex> guard(lock);
      const auto found = outbound.find(link);
      if (found == outbound.end() || found->second.close) return;
      found->second.close = reason;
    }
    signal(wakeFD);
  }

  // Takes every waiting event, in order.
  std::deque<Event> drain(void)
  {
    std::deque<Event> taken;
    eventfd_t ignored = 0;
    while (ringFD >= 0 && (::eventfd_read(ringFD, &ignored) == 0 || errno == EINTR)) {}
    bool resume = false;
    {
      std::lock_guard<std::mutex> guard(lock);
      taken.swap(events);
      resume = eventBytes > config.maximumQueuedBytes;
      eventBytes = 0;
    }
    if (resume) signal(wakeFD);
    return taken;
  }

private:

  static constexpr uint32_t frameHeaderBytes = 8;
  static constexpr uint64_t writeAheadBytes = 256u << 10;
  static constexpr uint32_t maximumAnswerBytes = ProdigySignedFleetRoster::maximumBytes + 128;

  enum class Stage : uint8_t {
    connecting,      // dialer: the TCP connection
    awaitingReply,   // dialer: the Noise reply
    awaitingProof,   // either side: the other's confirmation
    awaitingHello,   // listener: the hello or a question
    established,
    asking,          // question sent, reading the answer
    answering        // writing an answer, then closing
  };

  struct Connection {
    int fd = -1;
    Stage stage = Stage::awaitingHello;
    bool dialer = false;
    bool question = false;
    uint8_t tag = 0; // known from the start for a dialer
    uint64_t link = 0;
    int64_t deadlineMs = 0;
    int64_t lastReceivedMs = 0;
    int64_t lastSentMs = 0;
    ProdigyAegisSession session;
    ProdigyManagementRecordReader reader; // ciphertext once established
    String input;                         // handshake bytes
    String frames;                        // decrypted bytes not yet delivered
    uint64_t framesHead = 0;
    String output;
    uint64_t outputHead = 0;
    const char *closing = nullptr;
    Endpoint source;

    ~Connection() { if (fd >= 0) ::close(fd); }
  };

  struct State {
    ProdigyFleetLinkBinding binding;
    uint64_t link = 0;    // 0 while there is none
    bool dialing = false; // or asking
    bool tried = false;
    uint32_t failures = 0;
    int64_t nextDialMs = 0;
    int64_t nextQueryMs = 0;
    int64_t queryDelayMs = 0;
    int64_t upSinceMs = 0;
    const char *failure = nullptr;
  };

  struct Outbound {
    std::deque<String> frames;
    uint64_t bytes = 0;
    const char *close = nullptr;
  };

  Config config;
  std::thread worker;
  std::atomic<bool> stopping {false};
  int listenFD = -1, wakeFD = -1, ringFD = -1;
  uint16_t port = 0;

  // Shared with the Brain.
  std::mutex lock;
  std::deque<Event> events;
  uint64_t eventBytes = 0;
  std::map<uint64_t, Outbound> outbound;
  std::vector<Peer> pendingPeers;
  bool peersChanged = false;
  String answer;
  uint64_t answerGeneration = 0;

  // The thread's own.
  std::vector<std::unique_ptr<Connection>> connections;
  std::map<uint8_t, State> states;
  std::map<std::array<uint8_t, 16>, ProdigyManagementHandshakeLimiter> limiters;
  uint64_t nextLink = 1;

  static void signal(int fd)
  {
    if (fd >= 0) while (::eventfd_write(fd, 1) < 0 && errno == EINTR) {}
  }

  void closeFDs(void)
  {
    for (int *fd : {&listenFD, &wakeFD, &ringFD})
      if (*fd >= 0) { ::close(*fd); *fd = -1; }
    port = 0;
  }

  static void prepare(int fd, const Endpoint& local)
  {
    int one = 1;
    // The machine takes the link address after its Brain becomes the master.
    if (local.address.ss_family == AF_INET6) (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one));
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    // Fits the smallest IPv6 path, so the link never depends on a Packet Too
    // Big message finding its way to this machine.
    int segment = 1280 - 40 - 20;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &segment, sizeof(segment));
  }

  static bool sameBinding(const ProdigyFleetLinkBinding& left, const ProdigyFleetLinkBinding& right)
  {
    return left.fleetUUID == right.fleetUUID && left.dialerTag == right.dialerTag && left.listenerTag == right.listenerTag &&
           left.dialerPublicKey == right.dialerPublicKey && left.listenerPublicKey == right.listenerPublicKey &&
           left.pairSecret == right.pairSecret;
  }

  static void put32(uint8_t *at, uint32_t value)
  {
    for (uint32_t index = 0; index < 4; ++index) at[index] = uint8_t(value >> (24 - 8 * index));
  }

  static uint32_t get32(const uint8_t *at)
  {
    return uint32_t(at[0]) << 24 | uint32_t(at[1]) << 16 | uint32_t(at[2]) << 8 | at[3];
  }

  // A Message frame: size(4) topic(2) padding(1) headerSize(1), the body, and
  // zeros up to a multiple of 16.
  static void appendFrame(String& frame, ProdigyFleetTopic topic, const String& body)
  {
    const uint32_t bare = frameHeaderBytes + uint32_t(body.size());
    const uint32_t size = (bare + 15) & ~15u;
    const uint16_t number = uint16_t(topic);
    const uint8_t zeros[16] = {};
    uint8_t header[frameHeaderBytes] = {};
    std::memcpy(header, &size, 4);
    std::memcpy(header + 4, &number, 2);
    header[6] = uint8_t(size - bare);
    header[7] = frameHeaderBytes;
    frame.reserve(frame.size() + size);
    frame.append(header, sizeof(header));
    if (!body.empty()) frame.append(body.data(), body.size());
    if (size != bare) frame.append(zeros, size - bare);
  }

  void emit(Event&& event)
  {
    {
      std::lock_guard<std::mutex> guard(lock);
      eventBytes += event.body.size();
      events.push_back(std::move(event));
    }
    signal(ringFD);
  }

  void emit(Event::Kind kind, uint8_t tag, uint64_t link = 0, const char *reason = "")
  {
    Event event = {};
    event.kind = kind;
    event.tag = tag;
    event.link = link;
    event.reason = reason;
    emit(std::move(event));
  }

  bool eventsFull(void)
  {
    std::lock_guard<std::mutex> guard(lock);
    return eventBytes > config.maximumQueuedBytes;
  }

  void takePeers(int64_t nowMs)
  {
    std::vector<Peer> peers;
    {
      std::lock_guard<std::mutex> guard(lock);
      if (!peersChanged) return;
      peersChanged = false;
      peers.swap(pendingPeers);
    }
    std::map<uint8_t, State> next;
    for (Peer& peer : peers)
    {
      if (peer.tag == 0 || peer.tag == config.localTag) continue;
      auto known = states.find(peer.tag);
      if (known != states.end() && sameBinding(known->second.binding, peer.binding))
      {
        next.emplace(peer.tag, known->second);
        continue;
      }
      State state = {};
      state.binding = peer.binding;
      state.tried = known != states.end() && known->second.tried;
      state.nextDialMs = nowMs;
      state.nextQueryMs = nowMs + config.queryAfterMs;
      next.emplace(peer.tag, state);
    }
    for (auto& connection : connections)
    {
      if (connection->tag == 0) continue;
      const auto kept = next.find(connection->tag);
      const auto known = states.find(connection->tag);
      if (kept == next.end() || known == states.end() || !sameBinding(kept->second.binding, known->second.binding))
      {
        connection->closing = "the roster changed";
        // Its state is new, or gone: finish() must not count this close.
        if (kept != next.end()) kept->second.link = 0;
      }
    }
    for (auto& [_, state] : states) OPENSSL_cleanse(state.binding.pairSecret.data(), state.binding.pairSecret.size());
    states = std::move(next);
  }

  void run(void)
  {
    std::vector<pollfd> polled;
    while (!stopping)
    {
      const int64_t nowMs = prodigyManagementSteadyMs();
      takePeers(nowMs);
      startAttempts(nowMs);
      const bool full = eventsFull();
      int64_t wakeAtMs = nowMs + 1'000;
      for (auto& connection : connections) service(*connection, nowMs, full, wakeAtMs);
      reap(nowMs);
      for (const auto& [tag, state] : states)
        if (state.link == 0 && !state.dialing)
          wakeAtMs = std::min(wakeAtMs, tag > config.localTag ? std::min(state.nextDialMs, state.nextQueryMs) : state.nextQueryMs);

      polled.clear();
      polled.push_back({.fd = wakeFD, .events = POLLIN, .revents = 0});
      polled.push_back({.fd = listenFD, .events = short(connections.size() < config.maximumHandshakes + states.size() ? POLLIN : 0), .revents = 0});
      for (const auto& connection : connections)
      {
        const bool reads = connection->stage != Stage::connecting && connection->stage != Stage::answering &&
                           !(full && connection->stage == Stage::established);
        const bool writes = connection->stage == Stage::connecting || connection->output.size() > connection->outputHead;
        polled.push_back({.fd = connection->fd, .events = short((reads ? POLLIN : 0) | (writes ? POLLOUT : 0)), .revents = 0});
      }
      const int64_t waitMs = std::clamp<int64_t>(wakeAtMs - prodigyManagementSteadyMs(), 0, 1'000);
      if (::poll(polled.data(), polled.size(), int(waitMs)) < 0 && errno != EINTR) break;
      if (polled[0].revents != 0)
      {
        eventfd_t ignored = 0;
        while (::eventfd_read(wakeFD, &ignored) == 0 || errno == EINTR) {}
      }
      const size_t before = connections.size();
      const int64_t readMs = prodigyManagementSteadyMs();
      for (size_t index = 0; index < before; ++index)
        if (const short ready = polled[index + 2].revents; ready != 0) progress(*connections[index], ready, readMs);
      if (polled[1].revents != 0) acceptAll(readMs);
      reap(readMs);
    }
  }

  void acceptAll(int64_t nowMs)
  {
    for (uint32_t taken = 0; taken < 64; ++taken)
    {
      Endpoint source = {};
      source.length = sizeof(source.address);
      const int fd = ::accept4(listenFD, source.raw(), &source.length, SOCK_CLOEXEC | SOCK_NONBLOCK);
      if (fd < 0) return;
      if (!config.admits(source) || !admitSource(source, nowMs) || connections.size() >= config.maximumHandshakes + states.size())
      {
        ::close(fd);
        continue;
      }
      prepare(fd, source);
      auto connection = std::make_unique<Connection>();
      connection->fd = fd;
      connection->source = source;
      connection->deadlineMs = nowMs + config.handshakeTimeoutMs;
      connection->lastReceivedMs = connection->lastSentMs = nowMs;
      connections.push_back(std::move(connection));
    }
  }

  // Every admitted source is one of at most 255 link addresses.
  bool admitSource(const Endpoint& source, int64_t nowMs)
  {
    const std::array<uint8_t, 16> key = source.host();
    auto found = limiters.find(key);
    if (found == limiters.end())
    {
      found = limiters.emplace(key, ProdigyManagementHandshakeLimiter {}).first;
      found->second.burst = config.sourceBurst;
      found->second.perSecond = config.sourcePerSecond;
    }
    return found->second.admit(nowMs);
  }

  void startAttempts(int64_t nowMs)
  {
    for (auto& [tag, state] : states)
    {
      if (state.link != 0 || state.dialing) continue;
      if (nowMs >= state.nextQueryMs)
      {
        state.queryDelayMs = std::clamp(state.queryDelayMs * 2, std::min(2 * config.queryAfterMs, config.queryEveryMs), config.queryEveryMs);
        state.nextQueryMs = nowMs + state.queryDelayMs;
        connect(tag, state, true, nowMs);
      }
      else if (tag > config.localTag && nowMs >= state.nextDialMs) connect(tag, state, false, nowMs);
    }
  }

  void connect(uint8_t tag, State& state, bool question, int64_t nowMs)
  {
    auto connection = std::make_unique<Connection>();
    connection->dialer = true;
    connection->question = question;
    connection->tag = tag;
    connection->stage = Stage::connecting;
    connection->deadlineMs = nowMs + config.handshakeTimeoutMs;
    connection->lastReceivedMs = connection->lastSentMs = nowMs;
    state.dialing = true;
    Endpoint local = {}, remote = {};
    bool ok = config.address(config.localTag, local) && config.address(tag, remote);
    if (ok) connection->fd = ::socket(local.address.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (ok && (ok = connection->fd >= 0))
    {
      local.port(0);
      prepare(connection->fd, local);
      ok = ::bind(connection->fd, local.raw(), local.length) == 0 &&
           (::connect(connection->fd, remote.raw(), remote.length) == 0 || errno == EINPROGRESS);
    }
    if (!ok) connection->closing = "the peer cannot be reached";
    connections.push_back(std::move(connection));
  }

  void write(Connection& connection, const uint8_t *data, uint64_t size, int64_t nowMs)
  {
    connection.output.append(data, size);
    flush(connection, nowMs);
  }

  void flush(Connection& connection, int64_t nowMs)
  {
    while (connection.closing == nullptr && connection.output.size() > connection.outputHead)
    {
      const ssize_t sent = ::send(connection.fd, connection.output.data() + connection.outputHead,
                                  connection.output.size() - connection.outputHead, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (sent > 0)
      {
        connection.outputHead += uint64_t(sent);
        connection.lastSentMs = nowMs;
        continue;
      }
      if (sent < 0 && errno == EINTR) continue;
      if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
      connection.closing = "the connection broke";
      return;
    }
    if (connection.outputHead == connection.output.size())
    {
      connection.output.clear();
      connection.outputHead = 0;
      if (connection.stage == Stage::answering) connection.closing = "answered";
    }
  }

  // Timers, and frames that the Brain queued.
  void service(Connection& connection, int64_t nowMs, bool full, int64_t& wakeAtMs)
  {
    if (connection.closing) return;
    if (connection.stage != Stage::established)
    {
      if (nowMs >= connection.deadlineMs)
      {
        connection.closing = connection.stage == Stage::connecting ? "the peer does not answer" : "the handshake timed out";
        return;
      }
      wakeAtMs = std::min(wakeAtMs, connection.deadlineMs);
      return;
    }
    // While the Brain is behind, nothing is read and silence means nothing.
    if (full) connection.lastReceivedMs = nowMs;
    if (nowMs - connection.lastReceivedMs >= config.timeoutMs)
    {
      connection.closing = "the peer fell silent";
      return;
    }
    while (connection.closing == nullptr && connection.output.size() - connection.outputHead < writeAheadBytes)
    {
      String frame = {};
      {
        std::lock_guard<std::mutex> guard(lock);
        Outbound& queue = outbound[connection.link];
        if (queue.close != nullptr)
        {
          connection.closing = queue.close;
          break;
        }
        if (queue.frames.empty()) break;
        frame = std::move(queue.frames.front());
        queue.frames.pop_front();
        queue.bytes -= frame.size();
      }
      seal(connection, frame, nowMs);
    }
    if (connection.closing == nullptr && nowMs - connection.lastSentMs >= config.heartbeatMs &&
        connection.output.size() == connection.outputHead)
    {
      String frame = {};
      appendFrame(frame, ProdigyFleetTopic::heartbeat, String {});
      seal(connection, frame, nowMs);
    }
    wakeAtMs = std::min({wakeAtMs, connection.lastReceivedMs + config.timeoutMs, std::max(nowMs + 1, connection.lastSentMs + config.heartbeatMs)});
  }

  void seal(Connection& connection, const String& frame, int64_t nowMs)
  {
    String record = {};
    for (uint64_t offset = 0; offset < frame.size() && connection.closing == nullptr;)
    {
      const uint32_t bytes = uint32_t(std::min<uint64_t>(frame.size() - offset, ProdigyAegisSession::maximumPayloadBytes));
      if (!connection.session.encrypt(ProdigyAegisSession::Record::application, frame.data() + offset, bytes, record))
      {
        connection.closing = "a record could not be sealed";
        return;
      }
      offset += bytes;
      connection.output.append(record);
    }
    // Drop what is already written before the buffer grows further.
    if (connection.outputHead > writeAheadBytes)
    {
      String rest = {};
      rest.append(connection.output.data() + connection.outputHead, connection.output.size() - connection.outputHead);
      connection.output = std::move(rest);
      connection.outputHead = 0;
    }
    flush(connection, nowMs);
  }

  void progress(Connection& connection, short ready, int64_t nowMs)
  {
    if (connection.closing) return;
    if (connection.stage == Stage::connecting)
    {
      int error = 0;
      socklen_t length = sizeof(error);
      if (::getsockopt(connection.fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error != 0)
      {
        connection.closing = "the peer refused the connection";
        return;
      }
      if (ready & POLLOUT) connected(connection, nowMs);
      return;
    }
    if (ready & POLLOUT) flush(connection, nowMs);
    if ((ready & (POLLIN | POLLHUP | POLLERR)) == 0) return;
    uint8_t buffer[64 * 1024];
    for (uint32_t reads = 0; reads < 16 && connection.closing == nullptr; ++reads)
    {
      const ssize_t got = ::recv(connection.fd, buffer, sizeof(buffer), MSG_DONTWAIT);
      if (got < 0 && errno == EINTR) continue;
      if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
      if (got <= 0)
      {
        connection.closing = "the peer closed the connection";
        break;
      }
      connection.lastReceivedMs = nowMs;
      if (connection.stage == Stage::established) connection.reader.inbound.append(buffer, uint64_t(got));
      else connection.input.append(buffer, uint64_t(got));
      received(connection, nowMs);
      if (uint64_t(got) < sizeof(buffer)) break;
    }
  }

  void connected(Connection& connection, int64_t nowMs)
  {
    if (connection.question)
    {
      std::array<uint8_t, prodigyFleetQueryBytes> query = {};
      uint64_t held = 0;
      {
        std::lock_guard<std::mutex> guard(lock);
        held = answerGeneration;
      }
      prodigyFleetWriteQuery(config.localTag, connection.tag, held, query);
      connection.stage = Stage::asking;
      write(connection, query.data(), query.size(), nowMs);
      return;
    }
    std::array<uint8_t, prodigyFleetLinkHelloBytes> hello = {};
    const auto state = states.find(connection.tag);
    if (state == states.end() || !prodigyFleetLinkClientHello(connection.session, state->second.binding, prodigyManagementWallMs(), hello))
    {
      connection.closing = "the handshake could not start";
      return;
    }
    connection.stage = Stage::awaitingReply;
    write(connection, hello.data(), hello.size(), nowMs);
  }

  static bool take(String& input, uint32_t bytes, String& taken)
  {
    if (input.size() < bytes) return false;
    taken.clear();
    taken.append(input.data(), bytes);
    String rest = {};
    if (input.size() > bytes) rest.append(input.data() + bytes, input.size() - bytes);
    input = std::move(rest);
    return true;
  }

  void received(Connection& connection, int64_t nowMs)
  {
    String bytes = {};
    if (connection.stage == Stage::awaitingHello) receivedHello(connection, nowMs);
    if (connection.closing) return;
    if (connection.stage == Stage::awaitingReply && take(connection.input, PRODIGY_NOISE_HANDSHAKE_BYTES, bytes))
    {
      String proof = {};
      if (!connection.session.readHandshake(bytes.data(), uint32_t(bytes.size())) || !connection.session.handshakeComplete() ||
          !connection.session.encrypt(ProdigyAegisSession::Record::confirmation, nullptr, 0, proof))
      {
        connection.closing = "the peer failed to authenticate";
        return;
      }
      connection.stage = Stage::awaitingProof;
      write(connection, proof.data(), proof.size(), nowMs);
    }
    if (connection.closing) return;
    if (connection.stage == Stage::awaitingProof && take(connection.input, prodigyManagementConfirmationBytes, bytes))
    {
      String proof = {};
      if (!prodigyManagementVerifyConfirmation(connection.session, bytes.data(), uint32_t(bytes.size())) ||
          (!connection.dialer && !connection.session.encrypt(ProdigyAegisSession::Record::confirmation, nullptr, 0, proof)) ||
          !connection.session.authenticated())
      {
        connection.closing = "the peer failed to authenticate";
        return;
      }
      if (!proof.empty()) write(connection, proof.data(), proof.size(), nowMs);
      if (connection.closing == nullptr) establish(connection, nowMs);
    }
    if (connection.closing) return;
    if (connection.stage == Stage::asking) receivedAnswer(connection);
    if (connection.stage == Stage::established) receivedRecords(connection);
  }

  void receivedHello(Connection& connection, int64_t nowMs)
  {
    if (connection.input.size() >= 4 && std::memcmp(connection.input.data(), prodigyFleetQueryMagic, 4) == 0)
    {
      String bytes = {};
      if (!take(connection.input, prodigyFleetQueryBytes, bytes)) return;
      uint64_t held = 0;
      const uint8_t tag = prodigyFleetReadQuery(bytes.data(), uint32_t(bytes.size()), config.localTag, held);
      Endpoint expected = {};
      if (tag == 0 || !config.address(tag, expected) || expected.host() != connection.source.host())
      {
        connection.closing = "a bad question";
        return;
      }
      uint8_t size[4] = {};
      String reply = {};
      {
        std::lock_guard<std::mutex> guard(lock);
        if (answerGeneration > held) reply.append(answer);
      }
      put32(size, uint32_t(reply.size()));
      connection.output.append(size, sizeof(size));
      if (!reply.empty()) connection.output.append(reply);
      connection.stage = Stage::answering;
      flush(connection, nowMs);
      return;
    }
    String hello = {};
    if (!take(connection.input, prodigyFleetLinkHelloBytes, hello)) return;
    const uint64_t wallMs = prodigyManagementWallMs();
    const uint8_t tag = prodigyFleetLinkClaimedTag(hello.data(), uint32_t(hello.size()), config.localTag, wallMs);
    const auto state = states.find(tag);
    std::array<uint8_t, PRODIGY_NOISE_HANDSHAKE_BYTES> reply = {};
    if (tag == 0 || state == states.end() ||
        !prodigyFleetLinkServerAccept(connection.session, state->second.binding, hello.data(), uint32_t(hello.size()), wallMs, reply))
    {
      connection.closing = "a caller failed to authenticate";
      return;
    }
    connection.tag = tag;
    connection.stage = Stage::awaitingProof;
    write(connection, reply.data(), reply.size(), nowMs);
  }

  void receivedAnswer(Connection& connection)
  {
    if (connection.input.size() < 4) return;
    const uint32_t bytes = get32(connection.input.data());
    if (bytes > maximumAnswerBytes) connection.closing = "a bad answer";
    if (connection.closing || connection.input.size() < 4 + uint64_t(bytes)) return;
    if (bytes != 0)
    {
      Event event = {};
      event.kind = Event::Kind::roster;
      event.tag = connection.tag;
      event.body.append(connection.input.data() + 4, bytes);
      emit(std::move(event));
    }
    connection.closing = "answered";
  }

  void establish(Connection& connection, int64_t nowMs)
  {
    const auto state = states.find(connection.tag);
    if (state == states.end())
    {
      connection.closing = "the roster changed";
      return;
    }
    // The peer has a new master, or lost its side: the newer link counts.
    if (state->second.link != 0)
      for (auto& other : connections)
        if (other->link == state->second.link) retire(*other, "a newer link replaced it", nowMs);
    connection.link = nextLink++;
    connection.stage = Stage::established;
    connection.reader.inbound = std::move(connection.input);
    connection.input.clear();
    if (connection.dialer) state->second.dialing = false;
    state->second.link = connection.link;
    state->second.upSinceMs = nowMs;
    state->second.failure = nullptr;
    {
      std::lock_guard<std::mutex> guard(lock);
      outbound[connection.link] = {};
    }
    noteTried(connection.tag, state->second);
    emit(Event::Kind::up, connection.tag, connection.link);
  }

  void receivedRecords(Connection& connection)
  {
    String plaintext = {};
    while (connection.closing == nullptr)
    {
      const auto result = connection.reader.next(connection.session, plaintext);
      if (result == ProdigyManagementRecordReader::Result::needMore) break;
      if (result == ProdigyManagementRecordReader::Result::close) connection.closing = "the peer closed the link";
      else if (result != ProdigyManagementRecordReader::Result::application) connection.closing = "a record failed authentication";
      else connection.frames.append(plaintext);
      if (connection.closing == nullptr) receivedFrames(connection);
    }
  }

  void receivedFrames(Connection& connection)
  {
    for (;;)
    {
      const uint64_t waiting = connection.frames.size() - connection.framesHead;
      if (waiting < frameHeaderBytes) break;
      const uint8_t *frame = connection.frames.data() + connection.framesHead;
      uint32_t size = 0;
      uint16_t topic = 0;
      std::memcpy(&size, frame, 4);
      std::memcpy(&topic, frame + 4, 2);
      const uint8_t padding = frame[6];
      if (size < 16 || size % 16 != 0 || size > prodigyFleetLinkMaximumFrameBytes || padding > 15 || frame[7] != frameHeaderBytes ||
          uint32_t(padding) + frameHeaderBytes > size || topic == 0)
      {
        connection.closing = "a malformed frame";
        return;
      }
      if (waiting < size) break;
      // A newer peer may know topics that this build does not.
      if (topic != uint16_t(ProdigyFleetTopic::heartbeat) && topic <= prodigyFleetTopicLast)
      {
        Event event = {};
        event.kind = Event::Kind::message;
        event.tag = connection.tag;
        event.link = connection.link;
        event.topic = ProdigyFleetTopic(topic);
        const uint32_t bytes = size - frameHeaderBytes - padding;
        if (bytes != 0) event.body.append(frame + frameHeaderBytes, bytes);
        emit(std::move(event));
      }
      connection.framesHead += size;
    }
    if (connection.framesHead == 0) return;
    String rest = {};
    if (connection.frames.size() > connection.framesHead)
      rest.append(connection.frames.data() + connection.framesHead, connection.frames.size() - connection.framesHead);
    connection.frames = std::move(rest);
    connection.framesHead = 0;
  }

  void noteTried(uint8_t tag, State& state)
  {
    if (state.tried) return;
    state.tried = true;
    emit(Event::Kind::tried, tag);
  }

  // Reports the end of an established link, once.
  void retire(Connection& connection, const char *reason, int64_t nowMs)
  {
    if (connection.closing == nullptr) connection.closing = reason;
    if (connection.link == 0) return;
    const uint64_t link = connection.link;
    connection.link = 0;
    {
      std::lock_guard<std::mutex> guard(lock);
      outbound.erase(link);
    }
    if (const auto state = states.find(connection.tag); state != states.end() && state->second.link == link)
    {
      State& peer = state->second;
      peer.link = 0;
      if (nowMs - peer.upSinceMs >= config.timeoutMs) peer.failures = 0;
      peer.queryDelayMs = 0;
      peer.nextQueryMs = nowMs + config.queryAfterMs;
      scheduleDial(peer, nowMs);
    }
    emit(Event::Kind::down, connection.tag, link, reason);
  }

  void scheduleDial(State& state, int64_t nowMs)
  {
    int64_t delayMs = config.minimumRetryMs;
    for (uint32_t step = 0; step < state.failures && delayMs < config.maximumRetryMs; ++step) delayMs *= 2;
    delayMs = std::min(delayMs, config.maximumRetryMs);
    ++state.failures;
    // Up to a quarter later, so that many clusters do not call at once.
    uint8_t random = 0;
    (void)RAND_bytes(&random, 1);
    state.nextDialMs = nowMs + delayMs + delayMs * random / 1024;
  }

  void reap(int64_t nowMs)
  {
    for (size_t index = 0; index < connections.size(); ++index)
    {
      Connection& connection = *connections[index];
      if (connection.closing == nullptr) continue;
      if (connection.stage == Stage::established) retire(connection, connection.closing, nowMs);
      else if (connection.dialer)
      {
        if (const auto state = states.find(connection.tag); state != states.end())
        {
          state->second.dialing = false;
          // A cluster that waits to be called still learns here whether the
          // other can be reached at all.
          if ((!connection.question || connection.stage == Stage::connecting) && state->second.failure != connection.closing)
          {
            state->second.failure = connection.closing;
            emit(Event::Kind::failed, connection.tag, 0, connection.closing);
          }
          if (!connection.question)
          {
            // Reached but refused: this roster may be the older one.
            if (connection.stage != Stage::connecting) state->second.nextQueryMs = std::min(state->second.nextQueryMs, nowMs);
            scheduleDial(state->second, nowMs);
          }
          if (connection.question || connection.stage == Stage::connecting) noteTried(connection.tag, state->second);
        }
      }
      connections.erase(connections.begin() + index);
      --index;
    }
  }
};
