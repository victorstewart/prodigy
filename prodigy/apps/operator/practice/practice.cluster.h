#pragma once

// A pretend cluster for building and testing the operator apps.
//
// The listener, handshake, record layer and message types are the Brain's own
// (prodigy/brain/mothership.management.runtime.h); only the answers are made
// up. It runs no machines, touches no network but its own listener, and is
// never part of a release.

#include <prodigy/brain/mothership.management.runtime.h>
#include <prodigy/operator.monitoring.h>
#include <prodigy/operator.panels.h>
#include <prodigy/ingress.validation.h>

#include <cmath>
#include <fstream>
#include <string>

class PracticeCluster {
public:
  ProdigyManagementStaticKey key, mothership;
  std::array<uint8_t, 32> psk = {};
  uint128_t clusterUUID = 0;
  // Claims are approved by themselves after this long; negative never does.
  int64_t approveAfterMs = -1;
  // How many raises commit and then answer that their outcome is unknown.
  int unsureRaises = 0;
  // The first application's panel comes from a web server on this port of
  // 127.0.0.1; 0 for none.
  uint16_t panelPort = 0;

  ~PracticeCluster() { stop(); }

  // Keeps its identity and devices in a file, so an enrolled app stays so.
  bool start(uint16_t port, const std::string& statePath, String& failure)
  {
    stateFile = statePath;
    if (!load())
    {
      std::array<uint8_t, 16> id = {};
      if (!prodigyManagementGenerateStaticKey(key) || !prodigyManagementGenerateStaticKey(mothership) || !prodigyManagementGeneratePSK(psk) ||
          RAND_bytes(id.data(), 16) != 1) return false;
      clusterUUID = prodigyManagementGet128(id.data());
      save();
    }
    path = "/tmp/prodigy-practice-" + std::to_string(::getpid()) + ".sock";
    (void)::unlink(path.c_str());
    listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    if (listener < 0 || ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || ::listen(listener, 16) != 0) return false;
    accepting = std::thread([this] {
      for (;;)
      {
        const int client = ::accept(listener, nullptr, nullptr);
        if (client < 0) return;
        std::lock_guard<std::mutex> guard(lock);
        streams.insert(client);
        threads.emplace_back([this, client] { serve(client); });
      }
    });

    ProdigyManagementEndpointRuntime::Config config;
    config.port = port;
    config.binding.clusterUUID = clusterUUID;
    config.binding.localPrivateKey = key.privateKey;
    config.binding.peerPublicKey = mothership.publicKey;
    config.binding.psk = psk;
    config.controlSocketPath.assign(path.c_str());
    config.bindFrame = [](const ProdigyManagementPrincipal& principal, String& frame) {
      OperatorDeviceAccess bind = {};
      bind.action = OperatorDeviceAccess::Action::bind;
      bind.principalKind = uint8_t(principal.kind);
      bind.id = principal.identity;
      bind.publicKey = principal.publicKey;
      String bytes = {};
      BitseryEngine::serialize(bytes, bind);
      Message::construct(frame, MothershipTopic::deviceAccess, bytes);
      return true;
    };
    if (!runtime.start(config, &failure)) return false;
    runtime.setMaster(true);
    publish();
    return true;
  }

  void stop(void)
  {
    runtime.stop();
    if (listener >= 0) { ::shutdown(listener, SHUT_RDWR); ::close(listener); listener = -1; }
    // Closing a listening Unix socket does not wake accept() on macOS.
    if (accepting.joinable())
    {
      sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
      const int wake = ::socket(AF_UNIX, SOCK_STREAM, 0);
      (void)::connect(wake, reinterpret_cast<sockaddr *>(&address), sizeof(address));
      ::close(wake);
      accepting.join();
    }
    {
      std::lock_guard<std::mutex> guard(lock);
      for (int stream : streams) (void)::shutdown(stream, SHUT_RDWR);
    }
    for (std::thread& thread : threads) thread.join();
    threads.clear();
    if (!path.empty()) (void)::unlink(path.c_str());
  }

  uint16_t port(void) const { return runtime.boundPort(); }

  OperatorDeviceAccess::Pending invite(OperatorRole role, std::array<uint8_t, 32>& secret)
  {
    std::lock_guard<std::mutex> guard(lock);
    Invitation invitation = {};
    std::array<uint8_t, 16> id = {};
    (void)RAND_bytes(id.data(), 16);
    invitation.row.invitationID = prodigyManagementGet128(id.data());
    invitation.row.role = role;
    invitation.row.state = OperatorDeviceAccess::State::open;
    invitation.row.expiresAtMs = int64_t(prodigyManagementWallMs()) + 10 * 60 * 1000;
    (void)prodigyManagementGeneratePSK(invitation.secret);
    secret = invitation.secret;
    invitations.push_back(invitation);
    publishLocked();
    return invitation.row;
  }

  static std::string base64(const uint8_t *bytes, size_t size)
  {
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    uint32_t bits = 0;
    int count = 0;
    for (size_t index = 0; index < size; ++index)
      for (bits = (bits << 8) | bytes[index], count += 8; count >= 6; count -= 6) out += alphabet[(bits >> (count - 6)) & 63];
    if (count > 0) out += alphabet[(bits << (6 - count)) & 63];
    return out;
  }

  // As mothershipEnrollmentLink writes it.
  std::string link(OperatorRole role)
  {
    std::array<uint8_t, 32> secret = {};
    const auto invitation = invite(role, secret);
    std::array<uint8_t, 16> cluster = {}, id = {};
    prodigyManagementPut128(cluster.data(), clusterUUID);
    prodigyManagementPut128(id.data(), invitation.invitationID);
    return "prodigy-enroll:?v=1&c=" + base64(cluster.data(), 16) + "&k=" + base64(key.publicKey.data(), 32) + "&i=" + base64(id.data(), 16) +
           "&s=" + base64(secret.data(), 32) + "&e=" + std::to_string(invitation.expiresAtMs) + "&n=Production&a=127.0.0.1:" + std::to_string(port());
  }

private:
  struct Invitation {
    OperatorDeviceAccess::Pending row;
    std::array<uint8_t, 32> secret = {}, publicKey = {};
    int64_t claimedAtMs = 0;
  };
  struct Node {
    const char *name, *address, *zone;
    int cpu, memory;
    std::vector<std::pair<int, int>> containers; // application index, GB
  };

  std::string stateFile, path;
  ProdigyManagementEndpointRuntime runtime;
  int listener = -1;
  std::thread accepting;
  std::vector<std::thread> threads;
  std::set<int> streams;
  std::mutex lock;
  std::vector<OperatorDevice> devices;
  std::vector<Invitation> invitations;
  std::map<std::string, uint32_t> raises;
  uint32_t budget = 6;
  int64_t raisedAtMs = 0;

  static constexpr const char *names[] = {"Web", "Search", "Feed", "Links", "Push", "Metrics"};
  static constexpr int metricsApplicationID = 6; // An application's ID is its place in names, from 1.
  static constexpr uint32_t versions[] = {214, 88, 41, 19, 33, 6};
  static constexpr double cores[] = {3.0, 6.0, 2.7, 0.55, 0.4, 0.1};

  std::vector<Node> nodes(void) const
  {
    std::vector<Node> out = {
        {"sfo-1", "10.4.0.11", "us-west", 61, 72, {{1, 32}, {0, 23}, {0, 23}, {2, 13}}},
        {"sfo-2", "10.4.0.12", "us-west", 38, 64, {{1, 32}, {0, 23}, {3, 10}, {5, 8}}},
        {"sfo-3", "10.4.0.13", "us-west", 44, 58, {{1, 32}, {0, 23}, {4, 10}}},
        {"ewr-1", "10.6.0.11", "us-east", 57, 81, {{1, 32}, {0, 23}, {0, 24}, {2, 13}, {3, 10}}},
        {"ewr-2", "10.6.0.12", "us-east", 35, 49, {{1, 32}, {0, 23}}},
        {"ewr-3", "10.6.0.13", "us-east", 49, 66, {{1, 32}, {2, 13}, {0, 23}, {4, 10}}}};
    if (raisedAtMs != 0) out.push_back({"sfo-4", "10.4.0.14", "us-west", 12, 24, {}});
    if (healed()) out.back().containers.push_back({0, 23});
    return out;
  }
  bool healed(void) const { return raisedAtMs != 0 && prodigyManagementSteadyMs() - raisedAtMs > 12'000; }
  static uint128_t machineID(size_t index) { return (uint128_t(0x6d61'6368'696e'6500) << 64) | (index + 1); }
  static uint128_t containerID(size_t node, size_t index) { return (uint128_t(0x636f'6e74'6169'6e00) << 64) | ((node + 1) << 16) | (index + 1); }
  static uint64_t deploymentID(int application) { return (uint64_t(application + 1) << 48) | versions[application]; }

  static double wave(double seconds, double seed)
  {
    return 0.55 * std::sin(seconds / 9 + seed) + 0.3 * std::sin(seconds / 3.7 + 2 * seed) + 0.15 * std::sin(seconds / 1.3 + 5 * seed);
  }

  bool load(void)
  {
    std::ifstream in(stateFile, std::ios::binary);
    uint32_t count = 0;
    std::array<uint8_t, 16> id = {};
    if (stateFile.empty() || !in.read(reinterpret_cast<char *>(key.privateKey.data()), 32) ||
        !in.read(reinterpret_cast<char *>(mothership.privateKey.data()), 32) || !in.read(reinterpret_cast<char *>(psk.data()), 32) ||
        !in.read(reinterpret_cast<char *>(id.data()), 16) || !in.read(reinterpret_cast<char *>(&count), 4)) return false;
    clusterUUID = prodigyManagementGet128(id.data());
    std::string rest((std::istreambuf_iterator<char>(in)), {});
    size_t at = 0;
    for (uint32_t index = 0; index < count; ++index)
    {
      uint32_t size = 0;
      if (at + 4 > rest.size()) return false;
      std::memcpy(&size, rest.data() + at, 4);
      if (at + 4 + size > rest.size()) return false;
      String bytes = {};
      bytes.assign(reinterpret_cast<const uint8_t *>(rest.data()) + at + 4, size);
      OperatorDevice device = {};
      if (!BitseryEngine::deserializeSafe(bytes, device)) return false;
      device.name = String(device.name.data(), device.name.size(), Copy::yes);
      devices.push_back(std::move(device));
      at += 4 + size;
    }
    return prodigyManagementPublicFromPrivate(key.privateKey.data(), key.publicKey.data()) &&
           prodigyManagementPublicFromPrivate(mothership.privateKey.data(), mothership.publicKey.data());
  }

  void save(void)
  {
    if (stateFile.empty()) return;
    std::ofstream out(stateFile, std::ios::binary | std::ios::trunc);
    std::array<uint8_t, 16> id = {};
    prodigyManagementPut128(id.data(), clusterUUID);
    const uint32_t count = uint32_t(devices.size());
    out.write(reinterpret_cast<const char *>(key.privateKey.data()), 32).write(reinterpret_cast<const char *>(mothership.privateKey.data()), 32);
    out.write(reinterpret_cast<const char *>(psk.data()), 32).write(reinterpret_cast<const char *>(id.data()), 16);
    out.write(reinterpret_cast<const char *>(&count), 4);
    for (OperatorDevice& device : devices)
    {
      String bytes = {};
      BitseryEngine::serialize(bytes, device);
      const uint32_t size = uint32_t(bytes.size());
      out.write(reinterpret_cast<const char *>(&size), 4).write(reinterpret_cast<const char *>(bytes.data()), size);
    }
  }

  void publish(void)
  {
    std::lock_guard<std::mutex> guard(lock);
    publishLocked();
  }

  void publishLocked(void)
  {
    std::vector<ProdigyManagementEndpointRuntime::KnownPrincipal> known;
    for (const OperatorDevice& device : devices) known.push_back({ProdigyManagementPrincipalKind::device, device.deviceID, device.publicKey, {}});
    for (const Invitation& row : invitations)
      known.push_back({ProdigyManagementPrincipalKind::enrollment, row.row.invitationID, {}, row.secret});
    runtime.setPrincipals(std::move(known));
  }

  void serve(int fd)
  {
    std::string received;
    std::vector<uint8_t> buffer(64 * 1024);
    OperatorDeviceAccess bound = {};
    bool isBound = false;
    for (;;)
    {
      const ssize_t got = ::recv(fd, buffer.data(), buffer.size(), 0);
      if (got <= 0) break;
      received.append(reinterpret_cast<const char *>(buffer.data()), size_t(got));
      bool keep = true;
      while (keep && received.size() >= 16)
      {
        uint32_t size = 0;
        std::memcpy(&size, received.data(), 4);
        if (size < 16 || size > 1024 * 1024) { keep = false; break; }
        if (received.size() < size) break;
        String frame = {};
        frame.assign(reinterpret_cast<const uint8_t *>(received.data()), size);
        received.erase(0, size);
        auto *message = reinterpret_cast<Message *>(frame.data());
        uint8_t *args = message->args;
        String body = {}, reply = {};
        const auto topic = MothershipTopic(message->topic);
        if (topic != MothershipTopic::pullClusterReport) Message::extractToStringView(args, body);
        if (!isBound)
        {
          keep = isBound = topic == MothershipTopic::deviceAccess && BitseryEngine::deserializeSafe(body, bound) &&
                           bound.action == OperatorDeviceAccess::Action::bind;
          continue;
        }
        std::lock_guard<std::mutex> guard(lock);
        keep = answer(bound, topic, body, reply) && prodigyManagementWriteAll(fd, reply.data(), reply.size(), prodigyManagementSteadyMs() + 5000);
      }
      if (!keep) break;
    }
    std::lock_guard<std::mutex> guard(lock);
    streams.erase(fd);
    ::close(fd);
  }

  template <typename Answer>
  static bool send(MothershipTopic topic, Answer& answer, String& reply)
  {
    String bytes = {};
    BitseryEngine::serialize(bytes, answer);
    Message::construct(reply, topic, bytes);
    return true;
  }

  bool answer(const OperatorDeviceAccess& bound, MothershipTopic topic, String& body, String& reply)
  {
    const bool enrolling = bound.principalKind == uint8_t(ProdigyManagementPrincipalKind::enrollment);
    OperatorRole role = OperatorRole::none;
    OperatorDevice *caller = nullptr;
    for (OperatorDevice& device : devices) if (!enrolling && device.deviceID == bound.id) { caller = &device; role = device.role; }
    // The Brain confines every stream this way before it reads a payload.
    if (enrolling ? topic != MothershipTopic::deviceAccess : caller == nullptr || operatorRoleForTopic(topic) == OperatorRole::none || role < operatorRoleForTopic(topic))
      return false;
    if (topic == MothershipTopic::pullClusterReport)
    {
      ClusterStatusReport report = {};
      fill(report);
      return send(topic, report, reply);
    }
    if (topic == MothershipTopic::monitorCluster)
    {
      OperatorMonitoring monitoring = {};
      if (!BitseryEngine::deserializeSafe(body, monitoring) || !operatorMonitoringRequestValid(monitoring)) return false;
      fill(monitoring, role);
      return send(topic, monitoring, reply);
    }
    if (topic == MothershipTopic::panel)
    {
      OperatorPanelExchange exchange = {};
      if (!BitseryEngine::deserializeSafe(body, exchange) || !operatorPanelRequestValid(exchange)) return false;
      exchange.target = String(exchange.target.data(), exchange.target.size(), Copy::yes);
      fill(exchange);
      return send(topic, exchange, reply);
    }
    if (topic == MothershipTopic::deltaMachineBudget)
    {
      DeltaMachineBudget change = {};
      if (!BitseryEngine::deserializeSafe(body, change)) return false;
      const std::string operation(reinterpret_cast<const char *>(change.operationID.data()), change.operationID.size());
      const auto earlier = raises.find(operation);
      change.success = change.schema.equals("large"_ctv) && int64_t(budget) + change.delta >= 0;
      if (!change.success) change.failure.assign("no such machine"_ctv);
      else if (earlier != raises.end()) { change.budget = earlier->second; change.replayed = true; }
      else
      {
        budget = uint32_t(int64_t(budget) + change.delta);
        raises.emplace(operation, budget);
        if (budget > 6 && raisedAtMs == 0) raisedAtMs = prodigyManagementSteadyMs();
        change.budget = budget;
        if (unsureRaises > 0)
        {
          --unsureRaises;
          change.success = false;
          change.failure.assign("machine budget outcome is indeterminate. Retry with the same machine budget operation ID"_ctv);
        }
      }
      return send(topic, change, reply);
    }
    if (topic != MothershipTopic::deviceAccess) return false;
    OperatorDeviceAccess access = {};
    if (!BitseryEngine::deserializeSafe(body, access) || !operatorDeviceAccessRequestValid(access)) return false;
    access.name = String(access.name.data(), access.name.size(), Copy::yes);
    String failure = {};
    access.success = apply(bound, enrolling, caller, access, failure);
    access.failure.assign(failure);
    return send(topic, access, reply);
  }

  bool approve(Invitation& invitation)
  {
    OperatorDevice device = {};
    device.deviceID = invitation.row.invitationID;
    device.publicKey = invitation.publicKey;
    device.role = invitation.row.role;
    device.name = invitation.row.name;
    device.enrolledAtMs = int64_t(prodigyManagementWallMs());
    devices.push_back(std::move(device));
    std::sort(devices.begin(), devices.end(), [](const auto& a, const auto& b) { return a.deviceID < b.deviceID; });
    invitation.row.state = OperatorDeviceAccess::State::approved;
    save();
    publishLocked();
    return true;
  }

  bool apply(const OperatorDeviceAccess& bound, bool enrolling, const OperatorDevice *caller, OperatorDeviceAccess& access, String& failure)
  {
    using Action = OperatorDeviceAccess::Action;
    using State = OperatorDeviceAccess::State;
    const auto refuse = [&](const char *why) { failure.assign(why); return false; };
    const auto find = [&](uint128_t id) -> Invitation * {
      for (Invitation& row : invitations) if (row.row.invitationID == id) return &row;
      return nullptr;
    };
    if (enrolling != (access.action == Action::claim)) return refuse("not permitted on this connection");
    if (enrolling)
    {
      Invitation *invitation = find(bound.id);
      if (invitation == nullptr) return refuse("invitation expired or was rejected");
      if (invitation->row.state == State::open)
      {
        invitation->row.state = State::claimed;
        invitation->row.name = access.name;
        invitation->publicKey = bound.publicKey;
        invitation->claimedAtMs = prodigyManagementSteadyMs();
        (void)prodigyManagementEnrollmentCode(clusterUUID, bound.id, invitation->secret, bound.publicKey, key.publicKey, invitation->row.code);
      }
      if (invitation->publicKey != bound.publicKey) return refuse("another device claimed this invitation");
      if (invitation->row.state == State::claimed && approveAfterMs >= 0 && prodigyManagementSteadyMs() - invitation->claimedAtMs >= approveAfterMs)
        approve(*invitation);
      access.id = bound.id;
      access.role = invitation->row.role;
      access.state = invitation->row.state;
      access.name = invitation->row.name;
      access.expiresAtMs = invitation->row.expiresAtMs;
      return true;
    }
    if (access.action == Action::self)
    {
      access.id = caller->deviceID;
      access.role = caller->role;
      access.name = caller->name;
      return true;
    }
    if (caller->role != OperatorRole::administrator) return refuse("requires the admin role");
    if (access.action == Action::list)
    {
      for (const OperatorDevice& device : devices) access.devices.push_back(device);
      for (const Invitation& row : invitations) if (row.row.state != State::approved) access.pending.push_back(row.row);
      return true;
    }
    if (access.action == Action::invite)
    {
      Invitation invitation = {};
      std::array<uint8_t, 16> id = {};
      (void)RAND_bytes(id.data(), 16);
      invitation.row = {prodigyManagementGet128(id.data()), access.role, State::open, int64_t(prodigyManagementWallMs()) + 600'000, {}, 0};
      (void)prodigyManagementGeneratePSK(invitation.secret);
      access.id = invitation.row.invitationID;
      access.secret = invitation.secret;
      access.expiresAtMs = invitation.row.expiresAtMs;
      invitations.push_back(std::move(invitation));
      publishLocked();
      return true;
    }
    if (access.action == Action::approve)
    {
      Invitation *invitation = find(access.id);
      if (invitation == nullptr || invitation->row.state != State::claimed) return refuse("no device claimed this invitation");
      if (invitation->row.code != access.code) return refuse("the codes do not match");
      return approve(*invitation);
    }
    if (access.action == Action::reject) std::erase_if(invitations, [&](const Invitation& row) { return row.row.invitationID == access.id; });
    else
    {
      if (std::erase_if(devices, [&](const OperatorDevice& device) { return device.deviceID == access.id; }) == 0) return refuse("no such device");
      save();
    }
    publishLocked();
    return true;
  }

  static bool fetch(uint16_t port, const String& target, std::string& whole)
  {
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    std::string ask = "GET " + std::string(reinterpret_cast<const char *>(target.data()), target.size()) + " HTTP/1.0\r\n\r\n";
    bool ok = fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
              ::send(fd, ask.data(), ask.size(), 0) == ssize_t(ask.size());
    char bytes[65536];
    for (ssize_t got = 0; ok && (got = ::recv(fd, bytes, sizeof(bytes), 0)) != 0;)
    {
      ok = got > 0;
      if (ok) whole.append(bytes, size_t(got));
    }
    if (fd >= 0) ::close(fd);
    return ok;
  }

  void fill(OperatorPanelExchange& exchange) const
  {
    if (exchange.action == OperatorPanelExchange::Action::list)
    {
      exchange.success = true;
      if (panelPort == 0) return;
      auto& panel = exchange.panels.emplace_back();
      panel.applicationID = 1;
      panel.deploymentID = deploymentID(0);
      panel.title.assign("Globe"_ctv);
      panel.path.assign("/globe/"_ctv);
      return;
    }
    std::string whole;
    const bool answered = panelPort != 0 && fetch(panelPort, exchange.target, whole);
    exchange.target.clear();
    exchange.applicationID = 0;
    const size_t head = whole.find("\r\n\r\n");
    if (!answered || head == std::string::npos || whole.size() < 12 || exchange.offset > whole.size() - head - 4)
    {
      exchange.failure.assign("the application did not answer"_ctv);
      return;
    }
    exchange.success = true;
    exchange.status = uint16_t(std::atoi(whole.c_str() + 9));
    exchange.totalBytes = whole.size() - head - 4;
    const uint64_t part = std::min<uint64_t>(exchange.totalBytes - exchange.offset, ProdigyPanelAnswer::maximumBytes);
    exchange.bytes = String(reinterpret_cast<uint8_t *>(whole.data()) + head + 4 + exchange.offset, part, Copy::yes);
  }

  void fill(ClusterStatusReport& report) const
  {
    const auto machines = nodes();
    report.nMachines = uint32_t(machines.size());
    report.nSpotMachines = 0;
    report.nApplications = std::size(names);
    std::vector<uint32_t> counts(std::size(names), 0);
    for (size_t application = 0; application < std::size(names); ++application)
    {
      auto& row = report.applicationReports.emplace_back();
      row.applicationID = uint16_t(application + 1);
      row.applicationName.assign(names[application]);
      auto& deployment = row.deploymentReports.emplace_back();
      deployment = {};
      deployment.versionID = versions[application];
      deployment.deploymentID = deploymentID(int(application));
      deployment.state = DeploymentState::running;
      deployment.stateSinceMs = int64_t(prodigyManagementWallMs()) - int64_t(application + 1) * 86'400'000;
    }
    for (size_t node = 0; node < machines.size(); ++node)
    {
      auto& machine = report.machineReports.emplace_back();
      machine.state.assign("healthy"_ctv);
      machine.isBrain = node < 3;
      machine.currentMaster = node == 0;
      machine.controlPlaneReachable = machine.runtimeReady = true;
      machine.uptimeMs = int64_t(41 - node * 3) * 86'400'000;
      machine.machineUUID.assignItoh(machineID(node));
      machine.backing.assign("cloud"_ctv);
      machine.lifetime.assign("reserved"_ctv);
      machine.region.assign(machines[node].zone);
      machine.hasCloud = true;
      machine.cloud.schema.assign("large"_ctv);
      machine.cloud.providerMachineType.assign("bare-32-128"_ctv);
      ClusterMachineAddress address = {};
      address.address.assign(machines[node].address);
      machine.addresses.privateAddresses.push_back(address);
      machine.totalLogicalCores = machine.ownedLogicalCores = 32;
      machine.totalMemoryMB = machine.ownedMemoryMB = 128 * 1024;
      machine.totalStorageMB = machine.ownedStorageMB = 1900 * 1024;
      machine.runningProdigyVersion.assign("21"_ctv);
      // One machine has no hostname, as after a bare install.
      if (node != 1) prodigyRecordMachineHostname(machines[node].name, machine.hardware.captures);
      machine.hardware.cpu.vendor.assign("AMD"_ctv);
      machine.hardware.cpu.model.assign("AMD EPYC 9355P"_ctv);
      machine.hardware.cpu.logicalCores = machine.hardware.cpu.physicalCores = 32;
      machine.hardware.memory.totalMB = 128 * 1024;
      for (int index = 0; index < 2; ++index)
      {
        auto& nic = machine.hardware.network.nics.emplace_back();
        nic.name.assign(index ? "eth1" : "eth0");
        nic.linkSpeedMbps = 25'000;
        nic.up = true;
      }
      auto& disk = machine.hardware.disks.emplace_back();
      disk.kind = MachineDiskKind::nvme;
      disk.sizeMB = 1900 * 1024;
      disk.name.assign("nvme0n1"_ctv);
      MachineDiskWear wear = {};
      wear.usedPercent = node == 5 ? 83 : uint32_t(3 + node * 4);
      prodigySetDiskWear(disk, wear);
      for (size_t index = 0; index < machines[node].containers.size(); ++index)
      {
        const auto [application, gigabytes] = machines[node].containers[index];
        String id = {};
        id.assignItoh(containerID(node, index));
        machine.deployedContainers.push_back(id);
        report.applicationReports[application].deploymentReports[0].containerRuntimes.push_back(
            {containerID(node, index), 6, uint32_t(gigabytes * 1024 * 5 / 4), 20 * 1024});
        ++counts[application];
      }
    }
    for (size_t application = 0; application < counts.size(); ++application)
    {
      auto& deployment = report.applicationReports[application].deploymentReports[0];
      deployment.nDeployed = deployment.nHealthy = counts[application];
      deployment.nTarget = application == 0 ? 9 : counts[application];
      if (application == 0 && deployment.nHealthy > 8 && !healed()) deployment.nHealthy = 8;
    }
  }

  void fill(OperatorMonitoring& monitoring, OperatorRole role) const
  {
    using Action = OperatorMonitoring::Action;
    using Kind = OperatorIssue::Kind;
    monitoring.success = true;
    const int64_t wall = int64_t(prodigyManagementWallMs());
    const double seconds = double(wall % 86'400'000) / 1000;
    if (monitoring.action == Action::issues)
    {
      const auto add = [&](uint64_t id, Kind kind, uint16_t application, const char *subject, const char *detail, int64_t openedMinutes, int64_t resolvedMinutes) {
        if (role < operatorRoleForIssue(kind)) return;
        OperatorIssue& issue = monitoring.issues.emplace_back();
        issue.id = id;
        issue.kind = kind;
        issue.applicationID = application;
        issue.subject.assign(subject);
        issue.detail.assign(detail);
        issue.openedAtMs = wall - openedMinutes * 60'000;
        issue.resolvedAtMs = resolvedMinutes < 0 ? 0 : wall - resolvedMinutes * 60'000;
      };
      add(11, Kind::applicationDegraded, 2, "Search", "5 of 6 containers healthy", 4320, 4317);
      add(12, Kind::deploymentFailed, 4, "Links version 18", "The canary crashed three times", 2900, 2880);
      add(13, Kind::credential, 5, "Push credential apple-push", "Expires soon", 2880, -1);
      add(14, Kind::machineUnavailable, 0, "ewr-2", "Not answering, state missing", 1500, 1494);
      add(15, Kind::machineHardware, 0, "ewr-3 disk wear", "Nearly worn out: nvme0n1 has 83% of its rated writes used, 2910.4 TB written, 2.1 TB a day, about 280 days left. Replace the machine", 240, -1);
      add(16, Kind::machineBudget, 1, "Web on large", "Needs 1 more, the budget has 0 left", 12, healed() ? 0 : -1);
      if (healed()) monitoring.issues.back().resolvedAtMs = wall - 1000;
    }
    else if (monitoring.action == Action::budgets)
    {
      monitoring.success = role >= OperatorRole::operatorRole;
      if (!monitoring.success) { monitoring.failure.assign("requires the operator role"_ctv); return; }
      OperatorMachineBudget& large = monitoring.budgets.emplace_back();
      large.schema.assign("large"_ctv);
      large.providerMachineType.assign("bare-32-128"_ctv);
      large.budget = budget;
      large.machines = uint32_t(nodes().size());
    }
    else if (monitoring.action == Action::load)
    {
      const auto machines = nodes();
      for (size_t node = 0; node < machines.size(); ++node)
      {
        MachineLoad& load = monitoring.machines.emplace_back();
        load.machineUUID = machineID(node);
        load.ageMs = 400;
        load.spanMs = 2000;
        load.cpuPermille = uint32_t(std::clamp(machines[node].cpu * 10 + 90 * wave(seconds, double(node)), 10.0, 1000.0));
        load.memoryTotalBytes = 128ull << 30;
        load.memoryUsedBytes = uint64_t(double(load.memoryTotalBytes) * (machines[node].memory + 1.5 * wave(seconds / 5, double(node))) / 100);
        load.storageTotalBytes = 1900ull << 30;
        load.storageUsedBytes = (780ull + node * 40) << 30;
        load.receivedBytesPerSecond = uint64_t(18e6 + 3e6 * wave(seconds, node + 0.5));
        load.sentBytesPerSecond = uint64_t(20e6 + 3e6 * wave(seconds, node + 1.5));
        for (size_t index = 0; index < machines[node].containers.size(); ++index)
        {
          const auto [application, gigabytes] = machines[node].containers[index];
          auto& row = load.containers.emplace_back();
          row.uuid = containerID(node, index);
          row.deploymentID = deploymentID(application);
          row.cpuMillis = uint32_t(1000 * cores[application] * (1 + 0.18 * wave(seconds, double(node * 7 + index))));
          row.memoryBytes = uint64_t(gigabytes) << 30;
          row.offersMetrics = application + 1 == metricsApplicationID;
        }
      }
    }
    else
    {
      if (monitoring.applicationID != metricsApplicationID) { monitoring.success = false; monitoring.failure.assign("no container offers metrics"_ctv); return; }
      using Unit = ProdigyApplicationMetric::Unit;
      const auto add = [&](const char *group, const char *name, Unit unit, double value) -> ProdigyApplicationMetric& {
        ProdigyApplicationMetric& metric = monitoring.metrics.emplace_back();
        metric.group.assign(group);
        metric.name.assign(name);
        metric.unit = unit;
        metric.value = value;
        return metric;
      };
      monitoring.metricsAgeMs = 2000;
      auto& users = add("Users", "New users today", Unit::count, 186);
      users.stepSeconds = 86'400;
      for (int value : {212, 198, 240, 251, 263, 190, 184, 231, 245, 262, 270, 288, 203, 195, 250, 266, 281, 290, 305, 221, 214, 276, 289, 301, 318, 330, 240, 229, 297})
        users.history.push_back(value);
      add("Users", "Total users", Unit::count, 48'210);
      add("Users", "Active today", Unit::count, 3'904);
      add("Users", "Online now", Unit::count, std::round(1'122 + 12 * wave(seconds, 1)));
      add("Users", "Invites accepted", Unit::percent, 12.4);
    }
  }
};
