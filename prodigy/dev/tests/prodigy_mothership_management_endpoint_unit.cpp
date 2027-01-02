// Mothership management endpoint: handshake, every authentication rejection,
// the unauthenticated timeout, handshake rate limiting and the opaque relay
// from a non-master Brain. The Mothership control client's automatic SSH
// fallback is covered in prodigy_mothership_unix_connect_unit.

#include <prodigy/brain/mothership.management.runtime.h>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

struct Pins {
  ProdigyManagementStaticKey mothership;
  ProdigyManagementStaticKey cluster;
  std::array<uint8_t, 32> psk = {};
  uint128_t clusterUUID = (uint128_t(0x1234) << 64) | 0x5678;

  bool generate(void)
  {
    return prodigyManagementGenerateStaticKey(mothership) && prodigyManagementGenerateStaticKey(cluster) &&
           prodigyManagementGeneratePSK(psk);
  }
  ProdigyManagementBinding client(void) const
  {
    ProdigyManagementBinding binding;
    binding.clusterUUID = clusterUUID;
    binding.localPrivateKey = mothership.privateKey;
    binding.peerPublicKey = cluster.publicKey;
    binding.psk = psk;
    return binding;
  }
  ProdigyManagementBinding server(void) const
  {
    ProdigyManagementBinding binding;
    binding.clusterUUID = clusterUUID;
    binding.localPrivateKey = cluster.privateKey;
    binding.peerPublicKey = mothership.publicKey;
    binding.psk = psk;
    return binding;
  }
};

// In-memory handshake: returns the server's rejection, or none when both
// sides authenticated.
static ProdigyManagementReject memoryHandshake(const ProdigyManagementBinding& client, const ProdigyManagementBinding& server,
                                               uint64_t clientClockMs, uint64_t serverClockMs, bool *authenticated = nullptr)
{
  if (authenticated) *authenticated = false;
  ProdigyAegisSession c, s;
  std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
  if (!prodigyManagementClientHello(c, client, clientClockMs, hello)) return ProdigyManagementReject::internal;
  std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
  const ProdigyManagementReject reject = prodigyManagementServerAccept(s, server, hello.data(), hello.size(), serverClockMs, reply);
  if (reject != ProdigyManagementReject::none) return reject;
  String clientConfirmation = {}, serverConfirmation = {};
  if (!prodigyManagementClientFinish(c, reply.data(), reply.size(), clientConfirmation)) return ProdigyManagementReject::authentication;
  if (!prodigyManagementVerifyConfirmation(s, clientConfirmation.data(), clientConfirmation.size())) return ProdigyManagementReject::authentication;
  if (!s.encrypt(ProdigyAegisSession::Record::confirmation, nullptr, 0, serverConfirmation) ||
      !prodigyManagementVerifyConfirmation(c, serverConfirmation.data(), serverConfirmation.size()))
    return ProdigyManagementReject::authentication;
  if (authenticated) *authenticated = c.authenticated() && s.authenticated();
  return ProdigyManagementReject::none;
}

// A stand-in for the master Brain's Mothership unix control socket: echoes
// every byte back with a one-byte tag so a test can tell which master served.
class EchoControlSocket {
public:
  String path;
  uint8_t tag = 'A';

  bool start(const char *name, uint8_t serverTag)
  {
    tag = serverTag;
    path.snprintf<"/tmp/prodigy-mme-unit-{}-{itoa}.sock"_ctv>(String(name), uint64_t(::getpid()));
    (void)::unlink(path.c_str());
    fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.data(), path.size());
    if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || ::listen(fd, 16) != 0) return false;
    thread = std::thread([this] {
      for (;;)
      {
        const int client = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) return;
        std::thread([this, client] {
          uint8_t buffer[4096];
          for (;;)
          {
            const ssize_t got = ::recv(client, buffer + 1, sizeof(buffer) - 1, 0);
            if (got <= 0) break;
            buffer[0] = tag;
            if (!prodigyManagementWriteAll(client, buffer, uint64_t(got) + 1, 0)) break;
          }
          ::close(client);
        }).detach();
      }
    });
    return true;
  }

  void stop(void)
  {
    if (fd >= 0) { ::shutdown(fd, SHUT_RDWR); ::close(fd); fd = -1; }
    if (thread.joinable()) thread.join();
    (void)::unlink(path.c_str());
  }

  ~EchoControlSocket() { stop(); }

private:
  int fd = -1;
  std::thread thread;
};

static int connectLoopback(uint16_t port)
{
  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  return prodigyManagementConnectTCP(reinterpret_cast<sockaddr *>(&address), sizeof(address), prodigyManagementSteadyMs() + 2000);
}

// Full client exchange: handshake, send one application record, expect the
// tagged echo. Returns the echo tag or 0.
static uint8_t clientRoundTrip(uint16_t port, const ProdigyManagementBinding& binding, String *failure = nullptr)
{
  const int fd = connectLoopback(port);
  if (fd < 0) return 0;
  ProdigyAegisSession session;
  uint8_t tag = 0;
  if (prodigyManagementClientHandshake(fd, session, binding, prodigyManagementSteadyMs() + 3000, failure))
  {
    const char payload[] = "ping";
    String record = {};
    if (session.encrypt(ProdigyAegisSession::Record::application, reinterpret_cast<const uint8_t *>(payload), 4, record) &&
        prodigyManagementWriteAll(fd, record.data(), record.size(), prodigyManagementSteadyMs() + 2000))
    {
      ProdigyManagementRecordReader reader;
      String plaintext = {};
      uint8_t buffer[4096];
      const int64_t deadline = prodigyManagementSteadyMs() + 3000;
      while (tag == 0 && prodigyManagementWait(fd, POLLIN, deadline))
      {
        const ssize_t got = ::recv(fd, buffer, sizeof(buffer), 0);
        if (got <= 0) break;
        reader.inbound.append(buffer, uint64_t(got));
        if (reader.next(session, plaintext) == ProdigyManagementRecordReader::Result::application &&
            plaintext.size() == 5 && std::memcmp(plaintext.data() + 1, "ping", 4) == 0)
          tag = plaintext[0];
      }
    }
  }
  ::close(fd);
  return tag;
}

// The runtime's own sockets that are connected to a local port.
static std::vector<int> socketsConnectedTo(uint16_t port)
{
  std::vector<int> found;
  for (int fd = 0; fd < 1024; ++fd)
  {
    sockaddr_storage peer = {};
    socklen_t length = sizeof(peer);
    if (::getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &length) != 0) continue;
    if ((peer.ss_family == AF_INET && ntohs(reinterpret_cast<sockaddr_in *>(&peer)->sin_port) == port) ||
        (peer.ss_family == AF_INET6 && ntohs(reinterpret_cast<sockaddr_in6 *>(&peer)->sin6_port) == port)) found.push_back(fd);
  }
  return found;
}

static bool noticesDeadPeer(int fd)
{
  int enabled = 0, idle = 0;
  socklen_t length = sizeof(enabled);
  if (::getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &enabled, &length) != 0 || enabled == 0) return false;
  length = sizeof(idle);
  return ::getsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &length) == 0 && idle > 0 && idle <= 120;
}

// True if the server closes the connection (EOF/reset) before `waitMs`.
static bool serverClosesWithin(int fd, int64_t waitMs)
{
  uint8_t byte = 0;
  const int64_t deadline = prodigyManagementSteadyMs() + waitMs;
  while (prodigyManagementWait(fd, POLLIN, deadline))
  {
    const ssize_t got = ::recv(fd, &byte, 1, 0);
    if (got <= 0) return true;
  }
  return false;
}

static bool waitCounter(const std::atomic<uint64_t>& counter, uint64_t atLeast, int64_t waitMs = 3000)
{
  const int64_t deadline = prodigyManagementSteadyMs() + waitMs;
  while (counter.load() < atLeast && prodigyManagementSteadyMs() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  return counter.load() >= atLeast;
}

// A stand-in for a Brain whose Ring is not draining its Mothership control
// socket (it is busy, or it is the thread calling stop()). With
// acceptConnections the listener accepts and never reads; without, it never
// accepts and its backlog is filled, so further connects would block.
class StalledControlSocket {
public:
  String path;

  bool start(const char *name, bool acceptConnections)
  {
    path.snprintf<"/tmp/prodigy-mme-unit-{}-{itoa}.sock"_ctv>(String(name), uint64_t(::getpid()));
    (void)::unlink(path.c_str());
    fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.data(), path.size());
    if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || ::listen(fd, acceptConnections ? 16 : 1) != 0) return false;
    if (acceptConnections)
    {
      thread = std::thread([this] {
        for (;;)
        {
          const int client = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
          if (client < 0) return;
          std::lock_guard<std::mutex> guard(lock);
          held.push_back(client);
        }
      });
      return true;
    }
    for (int attempt = 0; attempt < 64; ++attempt)
    {
      const int filler = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      if (filler < 0) return false;
      if (::connect(filler, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
      {
        const bool full = errno == EAGAIN || errno == ECONNREFUSED; // Linux, macOS
        ::close(filler);
        return full;
      }
      held.push_back(filler);
    }
    return false;
  }

  void stop(void)
  {
    if (fd >= 0) { ::shutdown(fd, SHUT_RDWR); ::close(fd); fd = -1; }
    if (thread.joinable()) thread.join();
    std::lock_guard<std::mutex> guard(lock);
    for (int descriptor : held) ::close(descriptor);
    held.clear();
    (void)::unlink(path.c_str());
  }

  ~StalledControlSocket() { stop(); }

private:
  int fd = -1;
  std::thread thread;
  std::mutex lock;
  std::vector<int> held;
};

// A TCP listener with a full backlog: the kernel drops further dials, so they
// wait until their deadline as if the machine were gone.
class UnansweringListener {
public:
  sockaddr_in address = {};

  bool start(void)
  {
    fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || ::listen(fd, 1) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr *>(&address), &length) != 0) return false;
    for (int attempt = 0; attempt < 64; ++attempt)
    {
      const int filler = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      if (filler < 0) return false;
      held.push_back(filler);
      if (::connect(filler, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 && errno != EINPROGRESS) return false;
      if (!prodigyManagementWait(filler, POLLOUT, prodigyManagementSteadyMs() + 200)) return errno == ETIMEDOUT;
    }
    return false;
  }

  ~UnansweringListener()
  {
    for (int descriptor : held) ::close(descriptor);
    if (fd >= 0) ::close(fd);
  }

private:
  int fd = -1;
  std::vector<int> held;
};

// stop() runs on the Brain's Ring; it must return while that Ring is the
// thread not draining the control socket. A hang here is the deadlock, so the
// test reports it and exits rather than waiting forever.
static bool stopsWithin(ProdigyManagementEndpointRuntime& runtime, int64_t waitMs, const char *name)
{
  auto done = std::make_shared<std::atomic<bool>>(false);
  std::thread stopper([&runtime, done] { runtime.stop(); done->store(true); });
  const int64_t deadline = prodigyManagementSteadyMs() + waitMs;
  while (!done->load() && prodigyManagementSteadyMs() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(5));
  if (done->load())
  {
    stopper.join();
    return true;
  }
  std::printf("FAIL: %s (stop() still blocked after %lld ms)\n", name, (long long)waitMs);
  std::fflush(stdout);
  std::_Exit(1);
}

// Authenticate, then send application records until the server stops taking
// them (its write to the stalled control socket is blocked) or `limit` bytes.
static int floodAuthenticatedSession(uint16_t port, const ProdigyManagementBinding& binding, uint64_t limit)
{
  const int fd = connectLoopback(port);
  if (fd < 0) return -1;
  ProdigyAegisSession session;
  if (!prodigyManagementClientHandshake(fd, session, binding, prodigyManagementSteadyMs() + 3000, nullptr)) { ::close(fd); return -1; }
  std::vector<uint8_t> payload(ProdigyAegisSession::maximumPayloadBytes, 'x');
  String record = {};
  for (uint64_t sent = 0; sent < limit; sent += payload.size())
  {
    if (!session.encrypt(ProdigyAegisSession::Record::application, payload.data(), uint32_t(payload.size()), record) ||
        !prodigyManagementWriteAll(fd, record.data(), record.size(), prodigyManagementSteadyMs() + 300))
      break;
  }
  return fd;
}

static ProdigyManagementEndpointRuntime::Config runtimeConfig(const Pins& pins, const String& socketPath)
{
  ProdigyManagementEndpointRuntime::Config config;
  config.port = 0;
  config.binding = pins.server();
  config.controlSocketPath.assign(socketPath);
  config.handshakeTimeoutMs = 400;
  return config;
}

struct TestDevice {
  ProdigyManagementStaticKey key;
  ProdigyManagementPrincipalKind kind = ProdigyManagementPrincipalKind::device;
  uint128_t identity = 0;
  std::array<uint8_t, 32> secret = {};

  // Handshakes, sends "ping", and returns everything read up to its echo.
  std::string talk(uint16_t port, const Pins& pins) const
  {
    ProdigyManagementBinding binding;
    binding.clusterUUID = pins.clusterUUID;
    binding.localPrivateKey = key.privateKey;
    binding.peerPublicKey = pins.cluster.publicKey;
    if (!prodigyManagementDevicePSK(kind, identity, secret, binding.psk)) return {};
    const int fd = connectLoopback(port);
    if (fd < 0) return {};
    const int64_t deadline = prodigyManagementSteadyMs() + 3000;
    ProdigyAegisSession session;
    std::array<uint8_t, prodigyManagementHelloBytes + prodigyManagementDeviceTailBytes> hello = {};
    std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
    std::array<uint8_t, prodigyManagementConfirmationBytes> server = {};
    String confirmation = {}, record = {}, plaintext = {};
    std::string received;
    const uint8_t ping[] = {'p', 'i', 'n', 'g'};
    if (prodigyManagementDeviceHello(session, binding, kind, identity, prodigyManagementWallMs(), hello) &&
        prodigyManagementWriteAll(fd, hello.data(), hello.size(), deadline) &&
        prodigyManagementReadExact(fd, reply.data(), reply.size(), deadline) &&
        prodigyManagementClientFinish(session, reply.data(), reply.size(), confirmation) &&
        prodigyManagementWriteAll(fd, confirmation.data(), confirmation.size(), deadline) &&
        prodigyManagementReadExact(fd, server.data(), server.size(), deadline) &&
        prodigyManagementVerifyConfirmation(session, server.data(), server.size()) &&
        session.encrypt(ProdigyAegisSession::Record::application, ping, sizeof(ping), record) &&
        prodigyManagementWriteAll(fd, record.data(), record.size(), deadline))
    {
      ProdigyManagementRecordReader reader;
      uint8_t buffer[4096];
      while (received.find("ping") == std::string::npos && prodigyManagementWait(fd, POLLIN, deadline))
      {
        const ssize_t got = ::recv(fd, buffer, sizeof(buffer), 0);
        if (got <= 0) break;
        reader.inbound.append(buffer, uint64_t(got));
        while (reader.next(session, plaintext) == ProdigyManagementRecordReader::Result::application)
          received.append(reinterpret_cast<const char *>(plaintext.data()), plaintext.size());
      }
    }
    ::close(fd);
    return received;
  }
};

static void runDeviceFixtures(const Pins& pins)
{
  EchoControlSocket control;
  expect(control.start("devices", 'D'), "device control socket");
  ProdigyManagementEndpointRuntime runtime;
  auto config = runtimeConfig(pins, control.path);
  config.sourceHandshakeBurst = 100;
  config.handshakeBurst = 100;
  config.bindFrame = [](const ProdigyManagementPrincipal& principal, String& frame) {
    frame.assign(principal.kind == ProdigyManagementPrincipalKind::device ? "BIND-DEVICE" : "BIND-ENROLL");
    return prodigyManagementNonZero(principal.publicKey.data(), 32);
  };
  String failure = {};
  expect(runtime.start(config, &failure), "device runtime starts");
  runtime.setMaster(true);

  TestDevice device, enrolling, stranger;
  expect(prodigyManagementGenerateStaticKey(device.key) && prodigyManagementGenerateStaticKey(enrolling.key) &&
             prodigyManagementGenerateStaticKey(stranger.key) && prodigyManagementGeneratePSK(enrolling.secret), "device keys generate");
  device.identity = stranger.identity = 0x71;
  enrolling.kind = ProdigyManagementPrincipalKind::enrollment;
  enrolling.identity = 0x72;
  expect(device.talk(runtime.boundPort(), pins).empty(), "unknown device refused");
  using Known = ProdigyManagementEndpointRuntime::KnownPrincipal;
  runtime.setPrincipals({Known {device.kind, device.identity, device.key.publicKey, {}},
                         Known {enrolling.kind, enrolling.identity, {}, enrolling.secret}});
  const std::string bound = device.talk(runtime.boundPort(), pins);
  expect(bound.starts_with("DBIND-DEVICE") && bound.ends_with("ping"), "device stream is bound before its first byte");
  expect(enrolling.talk(runtime.boundPort(), pins).starts_with("DBIND-ENROLL"), "invitation holder reaches a bound enrollment stream");
  expect(stranger.talk(runtime.boundPort(), pins).empty(), "another key cannot claim a device's identity");
  TestDevice guessed = enrolling;
  guessed.secret[0] ^= 1;
  expect(guessed.talk(runtime.boundPort(), pins).empty(), "wrong invitation secret refused");
  TestDevice promoted = enrolling;
  promoted.kind = ProdigyManagementPrincipalKind::device;
  expect(promoted.talk(runtime.boundPort(), pins).empty(), "an invitation is not a device");
  TestDevice posing = device;
  posing.kind = ProdigyManagementPrincipalKind::enrollment;
  expect(posing.talk(runtime.boundPort(), pins).empty(), "a device is not an invitation");
  expect(clientRoundTrip(runtime.boundPort(), pins.client()) == 'D', "Mothership still gets an unbound stream");

  // A relaying Brain forwards a longer hello unchanged.
  ProdigyManagementEndpointRuntime follower;
  auto followerConfig = runtimeConfig(pins, control.path);
  expect(follower.start(followerConfig, &failure), "device relay starts");
  sockaddr_in target = {};
  target.sin_family = AF_INET;
  target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  target.sin_port = htons(runtime.boundPort());
  sockaddr_storage storage = {};
  std::memcpy(&storage, &target, sizeof(target));
  follower.setRelayTarget(storage, sizeof(target));
  in6_addr loopback = {};
  loopback.s6_addr[10] = loopback.s6_addr[11] = 0xff;
  loopback.s6_addr[12] = 127;
  loopback.s6_addr[15] = 1;
  runtime.setRelayPeers({loopback});
  expect(device.talk(follower.boundPort(), pins).starts_with("DBIND-DEVICE"), "device reaches the master through a relay");
  follower.stop();

  runtime.setPrincipals({});
  expect(device.talk(runtime.boundPort(), pins).empty(), "revoked device refused");
  runtime.stop();

  // One source spends its own allowance, not the shared one.
  runtime.setRelayPeers({});
  config.sourceHandshakeBurst = 2;
  config.sourceHandshakesPerSecond = 1;
  expect(runtime.start(config, &failure), "source-limited runtime starts");
  std::vector<int> connections;
  for (int index = 0; index < 5; ++index) connections.push_back(connectLoopback(runtime.boundPort()));
  expect(waitCounter(runtime.counters.rejectedRate, 2), "one source is limited below the shared burst");
  for (int fd : connections) if (fd >= 0) ::close(fd);
  runtime.stop();
  control.stop();

  uint32_t first = 0, second = 0;
  expect(prodigyManagementEnrollmentCode(1, 2, enrolling.secret, enrolling.key.publicKey, pins.cluster.publicKey, first) &&
             prodigyManagementEnrollmentCode(1, 2, enrolling.secret, stranger.key.publicKey, pins.cluster.publicKey, second) &&
             first < 1'000'000 && first != second, "enrollment code depends on the device key");
}

int main(void)
{
  Pins pins;
  expect(pins.generate(), "pinned keys generate");
  const uint64_t now = prodigyManagementWallMs();

  // --- In-memory handshake and rejections ---
  {
    bool authenticated = false;
    expect(memoryHandshake(pins.client(), pins.server(), now, now, &authenticated) == ProdigyManagementReject::none && authenticated,
           "handshake succeeds with pinned keys and PSK");
  }
  {
    ProdigyManagementBinding wrong = pins.client();
    wrong.psk[0] ^= 0x01;
    expect(memoryHandshake(wrong, pins.server(), now, now) == ProdigyManagementReject::authentication, "wrong PSK rejected");
  }
  {
    ProdigyManagementStaticKey impostor;
    expect(prodigyManagementGenerateStaticKey(impostor), "impostor key generates");
    ProdigyManagementBinding wrong = pins.client();
    wrong.localPrivateKey = impostor.privateKey;
    expect(memoryHandshake(wrong, pins.server(), now, now) == ProdigyManagementReject::authentication,
           "wrong Mothership static key rejected by the cluster");
    // A server holding another static key than the one Mothership pinned.
    ProdigyManagementBinding wrongServer = pins.server();
    wrongServer.localPrivateKey = impostor.privateKey;
    expect(memoryHandshake(pins.client(), wrongServer, now, now) == ProdigyManagementReject::authentication,
           "wrong cluster static key rejected");
    // An impostor that knows the PSK and both pinned public keys, and claims
    // Mothership's real public key, but lacks its private half.
    {
      std::array<uint8_t, 32> shared = {}, noisePSK = {};
      String context = {};
      ProdigyAegisSession c, s;
      std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
      std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
      const bool built = prodigyManagementStaticAgreement(impostor.privateKey.data(), pins.cluster.publicKey.data(), shared) &&
          prodigyManagementDeriveFromAgreement(pins.clusterUUID, shared, pins.psk.data(), pins.mothership.publicKey.data(),
                                               pins.cluster.publicKey.data(), now, noisePSK, context) &&
          prodigyManagementClientHelloFromDerived(c, noisePSK, context, now, hello);
      expect(built && prodigyManagementServerAccept(s, pins.server(), hello.data(), hello.size(), now, reply) ==
                          ProdigyManagementReject::authentication,
             "claimed Mothership public key without its private key rejected");
    }
    // An impostor cluster that claims the cluster's real public key.
    {
      std::array<uint8_t, 32> shared = {}, noisePSK = {};
      String context = {};
      ProdigyAegisSession c, s;
      std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
      std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
      String confirmation = {};
      bool built = prodigyManagementClientHello(c, pins.client(), now, hello) &&
          prodigyManagementStaticAgreement(impostor.privateKey.data(), pins.mothership.publicKey.data(), shared) &&
          prodigyManagementDeriveFromAgreement(pins.clusterUUID, shared, pins.psk.data(), pins.mothership.publicKey.data(),
                                               pins.cluster.publicKey.data(), now, noisePSK, context) &&
          s.begin(noisePSK.data(), context, false);
      const bool impostorRead = built && s.readHandshake(hello.data() + 16, PRODIGY_NOISE_HANDSHAKE_BYTES);
      expect(built && !impostorRead && !prodigyManagementClientFinish(c, reply.data(), reply.size(), confirmation),
             "claimed cluster public key without its private key rejected");
    }
    ProdigyManagementBinding wrongCluster = pins.server();
    wrongCluster.clusterUUID += 1;
    expect(memoryHandshake(pins.client(), wrongCluster, now, now) == ProdigyManagementReject::authentication,
           "wrong cluster identity rejected");
  }
  {
    expect(memoryHandshake(pins.client(), pins.server(), now - 120'000, now) == ProdigyManagementReject::stale, "stale hello rejected");
    expect(memoryHandshake(pins.client(), pins.server(), now + 120'000, now) == ProdigyManagementReject::stale, "future hello rejected");
    expect(memoryHandshake(pins.client(), pins.server(), now - 30'000, now) == ProdigyManagementReject::none, "hello within window accepted");
  }
  {
    // Replay: capture a complete client transcript, then replay it against a
    // fresh server session. The new server ephemeral makes the replayed
    // confirmation (and anything after it) fail authentication.
    ProdigyAegisSession c, s1, s2;
    std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
    std::array<uint8_t, prodigyManagementReplyBytes> reply = {}, reply2 = {};
    String confirmation = {};
    bool ok = prodigyManagementClientHello(c, pins.client(), now, hello) &&
              prodigyManagementServerAccept(s1, pins.server(), hello.data(), hello.size(), now, reply) == ProdigyManagementReject::none &&
              prodigyManagementClientFinish(c, reply.data(), reply.size(), confirmation) &&
              prodigyManagementVerifyConfirmation(s1, confirmation.data(), confirmation.size());
    expect(ok, "original transcript authenticates");
    const bool replayAccepted =
        prodigyManagementServerAccept(s2, pins.server(), hello.data(), hello.size(), now, reply2) == ProdigyManagementReject::none &&
        prodigyManagementVerifyConfirmation(s2, confirmation.data(), confirmation.size());
    expect(!replayAccepted && !s2.authenticated(), "replayed transcript rejected");
    // A replayed confirmation inside the original session is out of sequence.
    expect(!prodigyManagementVerifyConfirmation(s1, confirmation.data(), confirmation.size()), "replayed record in session rejected");
  }
  {
    ProdigyManagementHandshakeLimiter limiter;
    limiter.burst = 3;
    limiter.perSecond = 1;
    const int64_t t = 1'000'000;
    const bool burst = limiter.admit(t) && limiter.admit(t) && limiter.admit(t);
    expect(burst && !limiter.admit(t), "handshake limiter bounds a burst");
    expect(limiter.admit(t + 1000), "handshake limiter refills");
  }

  // --- Runtime: master serves, rejections close, timeout, rate limit ---
  EchoControlSocket masterControl, followerControl;
  expect(masterControl.start("master", 'M'), "master control socket");
  expect(followerControl.start("follower", 'F'), "follower control socket");
  ProdigyManagementEndpointRuntime master, follower;
  String failure = {};
  expect(master.start(runtimeConfig(pins, masterControl.path), &failure), "master runtime starts");
  expect(follower.start(runtimeConfig(pins, followerControl.path), &failure), "follower runtime starts");
  master.setMaster(true);
  follower.setMaster(false);

  expect(clientRoundTrip(master.boundPort(), pins.client()) == 'M', "authenticated stream reaches the master control socket");
  expect(master.counters.authenticated.load() == 1, "master counted one authenticated session");
  {
    ProdigyManagementBinding wrong = pins.client();
    wrong.psk[5] ^= 0x80;
    expect(clientRoundTrip(master.boundPort(), wrong, &failure) == 0 && waitCounter(master.counters.rejectedAuthentication, 1),
           "runtime rejects wrong PSK");
    ProdigyManagementStaticKey impostor;
    (void)prodigyManagementGenerateStaticKey(impostor);
    wrong = pins.client();
    wrong.localPrivateKey = impostor.privateKey;
    expect(clientRoundTrip(master.boundPort(), wrong, &failure) == 0 && waitCounter(master.counters.rejectedAuthentication, 2),
           "runtime rejects wrong static key");
  }
  {
    // Stale hello over the wire.
    const int fd = connectLoopback(master.boundPort());
    ProdigyAegisSession c;
    std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
    const bool sent = fd >= 0 && prodigyManagementClientHello(c, pins.client(), prodigyManagementWallMs() - 600'000, hello) &&
                      prodigyManagementWriteAll(fd, hello.data(), hello.size(), prodigyManagementSteadyMs() + 1000);
    expect(sent && serverClosesWithin(fd, 2000) && waitCounter(master.counters.rejectedStale, 1), "runtime rejects stale hello");
    if (fd >= 0) ::close(fd);
  }
  {
    // Replay over the wire: a recorded hello and confirmation, replayed.
    ProdigyAegisSession c;
    std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
    std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
    String confirmation = {};
    int fd = connectLoopback(master.boundPort());
    bool recorded = fd >= 0 && prodigyManagementClientHello(c, pins.client(), prodigyManagementWallMs(), hello) &&
                    prodigyManagementWriteAll(fd, hello.data(), hello.size(), prodigyManagementSteadyMs() + 1000) &&
                    prodigyManagementReadExact(fd, reply.data(), reply.size(), prodigyManagementSteadyMs() + 2000) &&
                    prodigyManagementClientFinish(c, reply.data(), reply.size(), confirmation) &&
                    prodigyManagementWriteAll(fd, confirmation.data(), confirmation.size(), prodigyManagementSteadyMs() + 1000);
    if (fd >= 0) ::close(fd);
    const uint64_t before = master.counters.rejectedAuthentication.load();
    fd = connectLoopback(master.boundPort());
    std::array<uint8_t, prodigyManagementReplyBytes> replayReply = {};
    const bool replayed = fd >= 0 && prodigyManagementWriteAll(fd, hello.data(), hello.size(), prodigyManagementSteadyMs() + 1000) &&
                          prodigyManagementReadExact(fd, replayReply.data(), replayReply.size(), prodigyManagementSteadyMs() + 2000) &&
                          prodigyManagementWriteAll(fd, confirmation.data(), confirmation.size(), prodigyManagementSteadyMs() + 1000);
    expect(recorded && replayed && serverClosesWithin(fd, 2000) && waitCounter(master.counters.rejectedAuthentication, before + 1),
           "runtime rejects replayed handshake");
    if (fd >= 0) ::close(fd);
  }
  {
    // A client that vanishes while it is idle must not hold its place forever.
    const int client = connectLoopback(master.boundPort());
    ProdigyAegisSession session;
    sockaddr_in local = {};
    socklen_t length = sizeof(local);
    const bool connected = client >= 0 &&
        prodigyManagementClientHandshake(client, session, pins.client(), prodigyManagementSteadyMs() + 3000, nullptr) &&
        ::getsockname(client, reinterpret_cast<sockaddr *>(&local), &length) == 0;
    const std::vector<int> served = socketsConnectedTo(ntohs(local.sin_port));
    expect(connected && served.size() == 1 && noticesDeadPeer(served[0]), "runtime notices that an idle client vanished");
    if (client >= 0) ::close(client);
  }
  {
    // Silent client and a client that stops after its hello.
    const uint64_t before = master.counters.rejectedTimeout.load();
    const int silent = connectLoopback(master.boundPort());
    expect(silent >= 0 && serverClosesWithin(silent, 2000), "runtime closes a silent connection after the handshake timeout");
    if (silent >= 0) ::close(silent);
    const int stalled = connectLoopback(master.boundPort());
    ProdigyAegisSession c;
    std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
    std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
    const bool sent = stalled >= 0 && prodigyManagementClientHello(c, pins.client(), prodigyManagementWallMs(), hello) &&
                      prodigyManagementWriteAll(stalled, hello.data(), hello.size(), prodigyManagementSteadyMs() + 1000) &&
                      prodigyManagementReadExact(stalled, reply.data(), reply.size(), prodigyManagementSteadyMs() + 2000);
    expect(sent && serverClosesWithin(stalled, 2000) && waitCounter(master.counters.rejectedTimeout, before + 2),
           "runtime closes a connection that never confirms");
    if (stalled >= 0) ::close(stalled);
  }

  // --- Relay from a non-master Brain ---
  {
    sockaddr_in target = {};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target.sin_port = htons(master.boundPort());
    sockaddr_storage storage = {};
    std::memcpy(&storage, &target, sizeof(target));
    // The master accepts relays only from registered Brain peers.
    master.setRelayPeers({});
    follower.setRelayTarget(storage, sizeof(target));
    const uint64_t refusedBefore = master.counters.relayRefused.load();
    expect(clientRoundTrip(follower.boundPort(), pins.client()) == 0 && waitCounter(master.counters.relayRefused, refusedBefore + 1),
           "master refuses a relay from an unregistered peer");
    in6_addr loopbackMapped = {};
    (void)inet_pton(AF_INET6, "::ffff:127.0.0.1", &loopbackMapped);
    master.setRelayPeers({loopbackMapped});
    expect(clientRoundTrip(follower.boundPort(), pins.client()) == 'M', "non-master relays the stream to the master");
    {
      const int client = connectLoopback(follower.boundPort());
      ProdigyAegisSession session;
      const bool relayed = client >= 0 &&
          prodigyManagementClientHandshake(client, session, pins.client(), prodigyManagementSteadyMs() + 3000, nullptr);
      const std::vector<int> upstream = socketsConnectedTo(master.boundPort());
      expect(relayed && !upstream.empty() && std::all_of(upstream.begin(), upstream.end(), noticesDeadPeer), "relay notices that the master's machine vanished");
      if (client >= 0) ::close(client);
    }
    expect(follower.counters.relayed.load() >= 1 && follower.counters.authenticated.load() == 0,
           "the relaying Brain never terminates the session");
    // Master change: the old master steps down and relays to the new one.
    master.setMaster(false);
    follower.setMaster(true);
    follower.setRelayPeers({loopbackMapped});
    sockaddr_in newTarget = target;
    newTarget.sin_port = htons(follower.boundPort());
    std::memcpy(&storage, &newTarget, sizeof(newTarget));
    master.setRelayTarget(storage, sizeof(newTarget));
    expect(clientRoundTrip(master.boundPort(), pins.client()) == 'F', "old master relays to the new master after a master change");
    expect(clientRoundTrip(follower.boundPort(), pins.client()) == 'F', "new master serves directly");
    // A relayed stream that lands on a non-master is never relayed again.
    follower.setMaster(false);
    sockaddr_in loopTarget = target;
    loopTarget.sin_port = htons(master.boundPort());
    std::memcpy(&storage, &loopTarget, sizeof(loopTarget));
    follower.setRelayTarget(storage, sizeof(loopTarget));
    const uint64_t loopRefused = master.counters.relayRefused.load() + follower.counters.relayRefused.load();
    master.setRelayPeers({loopbackMapped});
    expect(clientRoundTrip(master.boundPort(), pins.client()) == 0 &&
               master.counters.relayRefused.load() + follower.counters.relayRefused.load() > loopRefused,
           "no Brain relays a relayed stream twice");
  }

  // --- Rate limit ---
  {
    ProdigyManagementEndpointRuntime limited;
    auto config = runtimeConfig(pins, masterControl.path);
    config.handshakeBurst = 2;
    config.handshakesPerSecond = 1;
    expect(limited.start(config, &failure), "rate-limited runtime starts");
    limited.setMaster(true);
    int fds[4] = {};
    for (int& fd : fds) fd = connectLoopback(limited.boundPort());
    expect(waitCounter(limited.counters.rejectedRate, 2), "runtime rate-limits handshakes beyond the burst");
    for (int fd : fds) if (fd >= 0) ::close(fd);
    limited.stop();
  }

  // --- stop() on the Ring while the control socket is not drained ---
  {
    // A session's pump is blocked writing to a control socket that only the
    // (now stopping) Ring would drain.
    StalledControlSocket stalled;
    expect(stalled.start("stalled-reader", true), "stalled control socket starts");
    ProdigyManagementEndpointRuntime runtime;
    expect(runtime.start(runtimeConfig(pins, stalled.path), &failure), "runtime over a stalled control socket starts");
    runtime.setMaster(true);
    const int client = floodAuthenticatedSession(runtime.boundPort(), pins.client(), 16ull << 20);
    expect(client >= 0 && runtime.counters.authenticated.load() == 1, "flooding session authenticated");
    expect(stopsWithin(runtime, 3000, "stop() returns while a session is blocked writing to the control socket"),
           "stop() returns while a session is blocked writing to the control socket");
    if (client >= 0) ::close(client);
  }
  {
    // The control socket's backlog is full: connecting to it would block.
    StalledControlSocket full;
    expect(full.start("full-backlog", false), "full-backlog control socket starts");
    ProdigyManagementEndpointRuntime runtime;
    expect(runtime.start(runtimeConfig(pins, full.path), &failure), "runtime over a full control backlog starts");
    runtime.setMaster(true);
    const int client = connectLoopback(runtime.boundPort());
    ProdigyAegisSession session;
    const bool handshaken = client >= 0 &&
        prodigyManagementClientHandshake(client, session, pins.client(), prodigyManagementSteadyMs() + 3000, nullptr);
    expect(handshaken && serverClosesWithin(client, 2000), "session closes when the control socket refuses a connection");
    expect(stopsWithin(runtime, 3000, "stop() returns with a full control socket backlog"),
           "stop() returns with a full control socket backlog");
    if (client >= 0) ::close(client);
  }

  {
    // A relaying Brain is still dialing a master that answers nothing, such as
    // a machine that lost power. The dial has the whole handshake timeout.
    UnansweringListener silent;
    expect(silent.start(), "a listener that answers no dial starts");
    ProdigyManagementEndpointRuntime runtime;
    auto config = runtimeConfig(pins, masterControl.path);
    config.handshakeTimeoutMs = 20'000;
    expect(runtime.start(config, &failure), "runtime relaying to an unanswering master starts");
    sockaddr_storage storage = {};
    std::memcpy(&storage, &silent.address, sizeof(silent.address));
    runtime.setRelayTarget(storage, sizeof(silent.address));
    const int client = connectLoopback(runtime.boundPort());
    std::array<uint8_t, prodigyManagementHelloBytes> hello = {};
    std::memcpy(hello.data(), prodigyManagementHelloMagic, 4);
    expect(client >= 0 && prodigyManagementWriteAll(client, hello.data(), hello.size(), prodigyManagementSteadyMs() + 1000),
           "client asks the relaying Brain for a session");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    expect(runtime.counters.accepted.load() == 1 && runtime.counters.relayRefused.load() == 0, "the relaying Brain is still dialing");
    expect(stopsWithin(runtime, 2000, "stop() returns while a relay dials a master that answers nothing"),
           "stop() returns while a relay dials a master that answers nothing");
    if (client >= 0) ::close(client);
  }

  runDeviceFixtures(pins);

  master.stop();
  follower.stop();
  masterControl.stop();
  followerControl.stop();
  std::printf("%s (%d failure%s)\n", failures == 0 ? "ALL PASS" : "FAILED", failures, failures == 1 ? "" : "s");
  return failures == 0 ? 0 : 1;
}
