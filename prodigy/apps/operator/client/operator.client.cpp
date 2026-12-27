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
#include <networking/message.h>
#include <prodigy/types.h>
#include <prodigy/operator.monitoring.h>
#include <prodigy/operator.panels.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/mothership.management.io.h>
#include <prodigy/apps/operator/client/operator.client.h>

#include <cmath>
#include <memory>
#include <string>
#include <string_view>

static constexpr int64_t connectTimeoutMs = 4'000;
static constexpr int64_t answerTimeoutMs = 15'000;
static constexpr uint32_t maximumAnswerBytes = 64 * 1024 * 1024;
static constexpr uint64_t maximumPanelFileBytes = 64 * 1024 * 1024;
static constexpr std::string_view lostText = "The connection to the cluster ended";

// Builds one JSON value. Text that is not UTF-8 or printable is escaped.
class JSON {
public:
  std::string out;

  JSON& key(std::string_view name)
  {
    comma();
    string(name);
    out += ':';
    fresh = true;
    return *this;
  }
  JSON& open(char bracket) { comma(); out += bracket; fresh = true; return *this; }
  JSON& close(char bracket) { out += bracket; fresh = false; return *this; }
  JSON& value(const String& text) { comma(); string({reinterpret_cast<const char *>(text.data()), size_t(text.size())}); return *this; }
  JSON& value(std::string_view text) { comma(); string(text); return *this; }
  JSON& value(const char *text) { return value(std::string_view(text)); }
  JSON& value(bool yes) { comma(); out += yes ? "true" : "false"; return *this; }
  JSON& value(double number)
  {
    comma();
    char text[32];
    std::snprintf(text, sizeof(text), "%.17g", number);
    out += std::isfinite(number) ? text : "null";
    return *this;
  }
  template <typename T> requires (std::is_integral_v<T> && !std::is_same_v<T, bool>)
  JSON& value(T number) { comma(); out += std::to_string(number); return *this; }
  template <typename T>
  JSON& field(std::string_view name, const T& item) { key(name); return value(item); }

private:
  bool fresh = true;

  void comma(void)
  {
    if (!fresh) out += ',';
    fresh = false;
  }

  static size_t sequence(std::string_view text, size_t at)
  {
    const uint8_t lead = uint8_t(text[at]);
    const size_t bytes = lead < 0x80 ? 1 : lead >= 0xC2 && lead < 0xE0 ? 2 : lead >= 0xE0 && lead < 0xF0 ? 3 : lead >= 0xF0 && lead < 0xF5 ? 4 : 0;
    if (bytes == 0 || at + bytes > text.size()) return 0;
    uint32_t point = bytes == 1 ? lead : lead & (0x7F >> bytes);
    for (size_t index = 1; index < bytes; ++index)
    {
      const uint8_t next = uint8_t(text[at + index]);
      if ((next & 0xC0) != 0x80) return 0;
      point = (point << 6) | (next & 0x3F);
    }
    const bool valid = bytes == 3 ? point >= 0x800 && (point < 0xD800 || point > 0xDFFF) : bytes == 4 ? point >= 0x10000 && point <= 0x10FFFF : true;
    return valid ? bytes : 0;
  }

  void string(std::string_view text)
  {
    out += '"';
    for (size_t at = 0; at < text.size();)
    {
      const uint8_t byte = uint8_t(text[at]);
      const size_t bytes = sequence(text, at);
      if (bytes == 0) { out += "\\ufffd"; ++at; continue; }
      if (byte == '"' || byte == '\\') { out += '\\'; out += char(byte); }
      else if (byte < 0x20 || byte == 0x7F)
      {
        char escaped[8];
        std::snprintf(escaped, sizeof(escaped), "\\u%04x", byte);
        out += escaped;
      }
      else out.append(text.substr(at, bytes));
      at += bytes;
    }
    out += '"';
  }
};

// Every ID is 32 lowercase hexadecimal digits, whichever form it came in.
static std::string idText(uint128_t id)
{
  static constexpr char hex[] = "0123456789abcdef";
  std::string text(32, '0');
  for (unsigned index = 0; index < 32; ++index) text[index] = hex[unsigned(id >> (124 - 4 * index)) & 15];
  return text;
}

static std::string idText(const String& printed)
{
  std::string text(reinterpret_cast<const char *>(printed.data()), printed.size());
  if (text.starts_with("0x")) text.erase(0, 2);
  for (char& letter : text) if (letter >= 'A' && letter <= 'F') letter = char(letter - 'A' + 'a');
  return text.size() < 32 ? std::string(32 - text.size(), '0') + text : text;
}

static bool parseID(std::string_view text, uint128_t& id)
{
  id = 0;
  if (text.size() != 32) return false;
  for (char letter : text)
  {
    const int digit = letter >= '0' && letter <= '9' ? letter - '0' : letter >= 'a' && letter <= 'f' ? letter - 'a' + 10 : -1;
    if (digit < 0) return false;
    id = (id << 4) | unsigned(digit);
  }
  return id != 0;
}

static char *copied(const std::string& text)
{
  char *out = static_cast<char *>(std::malloc(text.size() + 1));
  if (out != nullptr) std::memcpy(out, text.c_str(), text.size() + 1);
  return out;
}

struct ProdigyOperatorSession {
  int fd = -1;
  ProdigyAegisSession session;
  ProdigyManagementRecordReader reader;
  std::string received;
  // The current answer. Decoded text may borrow it.
  std::unique_ptr<std::max_align_t[]> frame;

  ~ProdigyOperatorSession()
  {
    if (fd >= 0) ::close(fd);
  }

  bool open(const ProdigyOperatorPeer& peer, const std::string& address, std::string& failure)
  {
    sockaddr_storage target = {};
    socklen_t length = 0;
    String text = {};
    text.assign(address.c_str());
    if (!prodigyManagementParseEndpoint(text, target, length)) { failure = address + " is not an address"; return false; }
    const int64_t deadline = prodigyManagementSteadyMs() + connectTimeoutMs;
    fd = prodigyManagementConnectTCP(reinterpret_cast<sockaddr *>(&target), length, deadline);
    if (fd < 0) { failure = "Could not reach " + address + ": " + std::strerror(errno); return false; }
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    const auto kind = ProdigyManagementPrincipalKind(peer.kind);
    ProdigyManagementBinding binding = {};
    binding.clusterUUID = prodigyManagementGet128(peer.cluster);
    std::memcpy(binding.localPrivateKey.data(), peer.private_key, 32);
    std::memcpy(binding.peerPublicKey.data(), peer.cluster_key, 32);
    std::array<uint8_t, 32> secret = {};
    std::memcpy(secret.data(), peer.secret, 32);
    const uint128_t identity = prodigyManagementGet128(peer.identity);
    std::array<uint8_t, prodigyManagementHelloBytes + prodigyManagementDeviceTailBytes> hello = {};
    std::array<uint8_t, prodigyManagementReplyBytes> reply = {};
    std::array<uint8_t, prodigyManagementConfirmationBytes> theirs = {};
    String ours = {};
    errno = 0;
    const bool sent = prodigyManagementDevicePSK(kind, identity, secret, binding.psk) &&
                      prodigyManagementDeviceHello(session, binding, kind, identity, prodigyManagementWallMs(), hello) &&
                      prodigyManagementWriteAll(fd, hello.data(), hello.size(), deadline);
    binding.clear();
    OPENSSL_cleanse(secret.data(), secret.size());
    // The cluster closes without a word when it does not accept the device.
    if (!sent || !prodigyManagementReadExact(fd, reply.data(), reply.size(), deadline)) failure = "The cluster did not accept this device";
    else if (!prodigyManagementClientFinish(session, reply.data(), reply.size(), ours) ||
             !prodigyManagementWriteAll(fd, ours.data(), ours.size(), deadline) ||
             !prodigyManagementReadExact(fd, theirs.data(), theirs.size(), deadline) ||
             !prodigyManagementVerifyConfirmation(session, theirs.data(), theirs.size()))
      failure = "The cluster could not prove who it is";
    else return true;
    // An unanswered device was not refused, and can try again.
    if (errno == ETIMEDOUT) failure = "Could not reach " + address + ": " + std::strerror(ETIMEDOUT);
    return false;
  }

  bool send(MothershipTopic topic, const String *body)
  {
    String message = {}, record = {};
    if (body) Message::construct(message, topic, *body);
    else Message::construct(message, topic);
    const int64_t deadline = prodigyManagementSteadyMs() + answerTimeoutMs;
    for (uint64_t at = 0; at < message.size();)
    {
      const uint32_t bytes = uint32_t(std::min<uint64_t>(message.size() - at, ProdigyAegisSession::maximumPayloadBytes));
      if (!session.encrypt(ProdigyAegisSession::Record::application, message.data() + at, bytes, record) ||
          !prodigyManagementWriteAll(fd, record.data(), record.size(), deadline)) return false;
      at += bytes;
    }
    return true;
  }

  // The next message of this topic; others were not asked for.
  bool receive(MothershipTopic topic, String& body)
  {
    static constexpr uint32_t headerBytes = sizeof(uint32_t) + 4;
    const int64_t deadline = prodigyManagementSteadyMs() + answerTimeoutMs;
    String plaintext = {};
    std::array<uint8_t, 64 * 1024> buffer;
    for (;;)
    {
      if (received.size() >= headerBytes)
      {
        uint32_t size = 0;
        std::memcpy(&size, received.data(), sizeof(size));
        if (size < 16 || size % 16 != 0 || size > maximumAnswerBytes) return false;
        if (received.size() >= size)
        {
          frame = std::make_unique<std::max_align_t[]>(size / sizeof(std::max_align_t) + 3);
          uint8_t *start = reinterpret_cast<uint8_t *>((reinterpret_cast<uintptr_t>(frame.get()) + 15) & ~uintptr_t(15));
          std::memcpy(start, received.data(), size);
          received.erase(0, size);
          auto *message = reinterpret_cast<Message *>(start);
          if (MothershipTopic(message->topic) != topic) continue;
          if (message->padding > 15 || message->padding > size - headerBytes) return false;
          uint8_t *args = message->args;
          return ProdigyIngressValidation::extractVariableStringView(args, message->terminal(), body);
        }
      }
      auto result = reader.next(session, plaintext);
      if (result == ProdigyManagementRecordReader::Result::application)
      {
        received.append(reinterpret_cast<const char *>(plaintext.data()), plaintext.size());
        continue;
      }
      if (result != ProdigyManagementRecordReader::Result::needMore || !prodigyManagementWait(fd, POLLIN, deadline)) return false;
      const ssize_t got = ::recv(fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
      if (got == 0 || (got < 0 && errno != EAGAIN && errno != EINTR)) return false;
      if (got > 0) reader.inbound.append(buffer.data(), uint64_t(got));
    }
  }

  template <typename Request>
  bool roundTrip(MothershipTopic topic, Request& exchanged)
  {
    String serialized = {}, body = {};
    BitseryEngine::serialize(serialized, exchanged);
    exchanged = {};
    return send(topic, &serialized) && receive(topic, body) && BitseryEngine::deserializeSafe(body, exchanged);
  }
};

static void writeCounts(JSON& json, const DeploymentStatusReport& report)
{
  json.field("target", report.nTarget).field("deployed", report.nDeployed).field("healthy", report.nHealthy);
  json.field("surge", report.nDeployedSurge).field("canary", report.nDeployedCanary).field("crashes", report.nCrashes);
}

static const char *deploymentStateText(DeploymentState state)
{
  switch (state)
  {
    case DeploymentState::none: return "none";
    case DeploymentState::waitingToDeploy: return "waiting";
    case DeploymentState::canaries: return "canaries";
    case DeploymentState::deploying: return "deploying";
    case DeploymentState::running: return "running";
    case DeploymentState::decommissioning: return "retiring";
    case DeploymentState::failed: return "failed";
  }
  return "none";
}

static void writeMachine(JSON& json, const MachineStatusReport& machine)
{
  json.open('{').field("id", idText(machine.machineUUID)).field("hostname", prodigyMachineHostname(machine.hardware)).field("state", machine.state).field("brain", machine.isBrain);
  json.field("master", machine.currentMaster).field("reachable", machine.controlPlaneReachable).field("ready", machine.runtimeReady);
  json.field("retiring", machine.decommissioning).field("rebooting", machine.rebooting).field("updatingOS", machine.updatingOS);
  json.field("hardwareFailure", machine.hardwareFailure).field("uptimeMs", machine.uptimeMs).field("backing", machine.backing);
  json.field("lifetime", machine.lifetime).field("provider", machine.provider).field("region", machine.region).field("zone", machine.zone);
  json.field("rack", machine.rackUUID).field("schema", machine.cloud.schema).field("type", machine.cloud.providerMachineType);
  json.key("addresses").open('[');
  for (const auto *addresses : {&machine.addresses.publicAddresses, &machine.addresses.privateAddresses})
    for (const auto& address : *addresses) json.value(address.address);
  json.close(']');
  json.field("cores", machine.totalLogicalCores).field("memoryMB", machine.totalMemoryMB).field("storageMB", machine.totalStorageMB);
  json.field("ownedCores", machine.ownedLogicalCores).field("ownedMemoryMB", machine.ownedMemoryMB).field("ownedStorageMB", machine.ownedStorageMB);
  json.field("version", machine.runningProdigyVersion).field("updateStage", machine.updateStage);
  json.key("containers").open('[');
  for (const String& container : machine.deployedContainers) json.value(idText(container));
  json.close(']');

  const MachineHardwareProfile& hardware = machine.hardware;
  json.key("hardware").open('{').field("cpu", hardware.cpu.model).field("cpuVendor", hardware.cpu.vendor);
  json.field("physicalCores", hardware.cpu.physicalCores).field("sockets", hardware.cpu.sockets).field("l3CacheMB", hardware.cpu.l3CacheMB);
  json.field("singleThread", hardware.cpu.singleThreadScore).field("multiThread", hardware.cpu.multiThreadScore);
  json.field("memoryMB", hardware.memory.totalMB).field("memoryReadMBps", hardware.memory.readBandwidthMBps);
  json.key("disks").open('[');
  for (const auto& disk : hardware.disks)
  {
    const char *kind = disk.kind == MachineDiskKind::nvme ? "NVMe" : disk.kind == MachineDiskKind::ssd ? "SSD" : disk.kind == MachineDiskKind::hdd ? "HDD" : "";
    json.open('{').field("name", disk.name).field("model", disk.model).field("kind", kind).field("sizeMB", disk.sizeMB);
    // usedPercent of the writes the maker rates it for, unless the drive hides it.
    if (MachineDiskWear wear = {}; prodigyDiskWear(disk, wear) && wear.applies)
    {
      if (wear.measured()) json.field("usedPercent", wear.usedPercent);
      else json.field("wearUnknown", true);
    }
    json.close('}');
  }
  json.close(']').key("nics").open('[');
  for (const auto& nic : hardware.network.nics)
    json.open('{').field("name", nic.name).field("model", nic.model).field("mbps", nic.linkSpeedMbps).field("up", nic.up).close('}');
  json.close(']').key("gpus").open('[');
  for (const auto& gpu : hardware.gpus) json.open('{').field("model", gpu.model).field("memoryMB", gpu.memoryMB).close('}');
  json.close(']').close('}').close('}');
}

static void writeReport(JSON& json, const ClusterStatusReport& report)
{
  json.key("machines").open('[');
  for (const MachineStatusReport& machine : report.machineReports) writeMachine(json, machine);
  json.close(']').key("applications").open('[');
  for (const ApplicationStatusReport& application : report.applicationReports)
  {
    json.open('{').field("id", application.applicationID).field("name", application.applicationName).key("deployments").open('[');
    for (const DeploymentStatusReport& deployment : application.deploymentReports)
    {
      json.open('{').field("id", deployment.deploymentID).field("version", deployment.versionID);
      json.field("state", deploymentStateText(deployment.state)).field("sinceMs", deployment.stateSinceMs).field("stateful", deployment.isStateful);
      writeCounts(json, deployment);
      json.field("hold", deployment.rolloutHold).key("containers").open('[');
      for (const auto& container : deployment.containerRuntimes)
        json.open('{').field("id", idText(container.uuid)).field("cores", container.nLogicalCores).field("memoryMB", container.memoryMB)
            .field("storageMB", container.storageMB).close('}');
      json.close(']').key("failures").open('[');
      for (const auto& failure : deployment.failureReports) json.open('{').field("text", failure.report).close('}');
      json.close(']').close('}');
    }
    json.close(']').close('}');
  }
  json.close(']');
}

static void writeMonitoring(JSON& json, const OperatorMonitoring& answer)
{
  using Action = OperatorMonitoring::Action;
  json.field("pending", answer.pending);
  if (answer.action == Action::issues)
  {
    json.key("issues").open('[');
    for (const OperatorIssue& issue : answer.issues)
      json.open('{').field("id", issue.id).field("kind", operatorIssueKindName(issue.kind)).field("application", issue.applicationID)
          .field("subject", issue.subject).field("detail", issue.detail).field("openedAtMs", issue.openedAtMs)
          .field("resolvedAtMs", issue.resolvedAtMs).close('}');
    json.close(']');
  }
  else if (answer.action == Action::load)
  {
    json.key("machines").open('[');
    for (const MachineLoad& load : answer.machines)
    {
      json.open('{').field("id", idText(load.machineUUID)).field("ageMs", load.ageMs).field("spanMs", load.spanMs);
      json.field("cpuPermille", load.cpuPermille).field("memoryTotal", load.memoryTotalBytes).field("memoryUsed", load.memoryUsedBytes);
      json.field("storageTotal", load.storageTotalBytes).field("storageUsed", load.storageUsedBytes);
      json.field("received", load.receivedBytesPerSecond).field("sent", load.sentBytesPerSecond).key("containers").open('[');
      for (const MachineLoad::Container& row : load.containers)
        json.open('{').field("id", idText(row.uuid)).field("deployment", row.deploymentID).field("cpuMillis", row.cpuMillis)
            .field("memory", row.memoryBytes).field("offersMetrics", row.offersMetrics).close('}');
      json.close(']').close('}');
    }
    json.close(']');
  }
  else if (answer.action == Action::applicationMetrics)
  {
    json.field("ageMs", answer.metricsAgeMs).key("metrics").open('[');
    for (const ProdigyApplicationMetric& metric : answer.metrics)
    {
      json.open('{').field("group", metric.group).field("name", metric.name).field("unit", prodigyApplicationMetricUnitName(metric.unit));
      json.field("value", metric.value).field("stepSeconds", metric.stepSeconds).key("history").open('[');
      for (double value : metric.history) json.value(value);
      json.close(']').close('}');
    }
    json.close(']');
  }
  else
  {
    json.key("budgets").open('[');
    for (const OperatorMachineBudget& budget : answer.budgets)
    {
      const char *lifetime = budget.lifetime == MachineLifetime::spot ? "spot" : budget.lifetime == MachineLifetime::ondemand ? "on demand" :
          budget.lifetime == MachineLifetime::owned ? "owned" : "reserved";
      json.open('{').field("schema", budget.schema).field("type", budget.providerMachineType).field("lifetime", lifetime)
          .field("budget", budget.budget).field("machines", budget.machines).close('}');
    }
    json.close(']');
  }
}

static void writeDevices(JSON& json, const OperatorDeviceAccess& access)
{
  using State = OperatorDeviceAccess::State;
  const auto stateText = [](State state) {
    return state == State::open ? "open" : state == State::claimed ? "claimed" : state == State::approved ? "approved" : "none";
  };
  json.field("id", idText(access.id)).field("name", access.name).field("role", operatorRoleName(access.role));
  json.field("state", stateText(access.state)).field("expiresAtMs", access.expiresAtMs);
  if (operatorDeviceKeyPresent(access.secret))
  {
    static constexpr char hex[] = "0123456789abcdef";
    std::string secret;
    for (uint8_t byte : access.secret) { secret += hex[byte >> 4]; secret += hex[byte & 15]; }
    json.field("secret", std::string_view(secret));
  }
  json.key("devices").open('[');
  for (const OperatorDevice& device : access.devices)
    json.open('{').field("id", idText(device.deviceID)).field("name", device.name).field("role", operatorRoleName(device.role))
        .field("enrolledAtMs", device.enrolledAtMs).close('}');
  json.close(']').key("waiting").open('[');
  for (const OperatorDeviceAccess::Pending& row : access.pending)
    json.open('{').field("id", idText(row.invitationID)).field("name", row.name).field("role", operatorRoleName(row.role))
        .field("state", stateText(row.state)).field("code", row.code).field("expiresAtMs", row.expiresAtMs).close('}');
  json.close(']');
}

static std::string failed(std::string_view why, bool lost)
{
  JSON json;
  json.open('{').field("ok", false).field("failure", why).field("lost", lost).close('}');
  return json.out;
}

static std::string failed(const String& why)
{
  if (why.size() == 0) return failed("The cluster refused", false);
  return failed({reinterpret_cast<const char *>(why.data()), size_t(why.size())}, false);
}

static std::string ask(ProdigyOperatorSession& session, std::string_view question, const char *text, int64_t number, const char *operation)
{
  JSON json;
  json.open('{').field("ok", true);
  if (question == "report")
  {
    String body = {};
    ClusterStatusReport report = {};
    if (!session.send(MothershipTopic::pullClusterReport, nullptr) || !session.receive(MothershipTopic::pullClusterReport, body) ||
        !BitseryEngine::deserializeSafe(body, report)) return failed(lostText, true);
    writeReport(json, report);
  }
  else if (question == "issues" || question == "load" || question == "metrics" || question == "budgets")
  {
    using Action = OperatorMonitoring::Action;
    OperatorMonitoring exchange = {};
    exchange.action = question == "issues" ? Action::issues : question == "load" ? Action::load : question == "metrics" ? Action::applicationMetrics : Action::budgets;
    const Action asked = exchange.action;
    if (asked == Action::applicationMetrics) exchange.applicationID = uint16_t(number);
    if (!operatorMonitoringRequestValid(exchange)) return failed("Invalid request", false);
    if (!session.roundTrip(MothershipTopic::monitorCluster, exchange) || exchange.action != asked) return failed(lostText, true);
    if (!exchange.success) return failed(exchange.failure);
    writeMonitoring(json, exchange);
  }
  else if (question == "panels")
  {
    OperatorPanelExchange exchange = {};
    if (!session.roundTrip(MothershipTopic::panel, exchange) || exchange.action != OperatorPanelExchange::Action::list) return failed(lostText, true);
    if (!exchange.success) return failed(exchange.failure);
    json.key("panels").open('[');
    for (const auto& panel : exchange.panels)
      json.open('{').field("application", panel.applicationID).field("deployment", panel.deploymentID).field("title", panel.title)
          .field("path", panel.path).close('}');
    json.close(']');
  }
  else if (question == "raise")
  {
    DeltaMachineBudget exchange = {};
    exchange.schema.assign(text);
    exchange.delta = number;
    exchange.operationID.assign(operation);
    if (number == 0 || exchange.schema.empty() || !prodigyCanonicalOperationUUID(exchange.operationID)) return failed("Invalid request", false);
    const String asked = exchange.operationID;
    if (!session.roundTrip(MothershipTopic::deltaMachineBudget, exchange) || !exchange.operationID.equals(asked)) return failed(lostText, true);
    if (!exchange.success)
    {
      // The Brain says this when the change may already be in force. It is no
      // refusal: a new operation could raise the budget a second time.
      const std::string_view why = {reinterpret_cast<const char *>(exchange.failure.data()), size_t(exchange.failure.size())};
      return failed(why.empty() ? "The cluster refused" : why, why.find("Retry with the same") != why.npos);
    }
    json.field("schema", exchange.schema).field("budget", exchange.budget);
  }
  else
  {
    using Action = OperatorDeviceAccess::Action;
    OperatorDeviceAccess exchange = {};
    bool valid = true;
    if (question == "self") exchange.action = Action::self;
    else if (question == "devices") exchange.action = Action::list;
    else if (question == "claim") { exchange.action = Action::claim; exchange.name.assign(text); }
    else if (question == "invite") { exchange.action = Action::invite; exchange.role = OperatorRole(uint8_t(number)); }
    else if (question == "approve") { exchange.action = Action::approve; exchange.code = uint32_t(number); valid = parseID(text, exchange.id); }
    else if (question == "reject") { exchange.action = Action::reject; valid = parseID(text, exchange.id); }
    else if (question == "revoke") { exchange.action = Action::revoke; valid = parseID(text, exchange.id); }
    else valid = false;
    if (!valid || !operatorDeviceAccessRequestValid(exchange)) return failed("Invalid request", false);
    if (!session.roundTrip(MothershipTopic::deviceAccess, exchange)) return failed(lostText, true);
    if (!exchange.success) return failed(exchange.failure);
    writeDevices(json, exchange);
  }
  json.close('}');
  return json.out;
}

extern "C" int prodigy_operator_generate_key(uint8_t private_key[32], uint8_t public_key[32])
{
  ProdigyManagementStaticKey key = {};
  const bool ok = prodigyManagementGenerateStaticKey(key);
  if (ok)
  {
    std::memcpy(private_key, key.privateKey.data(), 32);
    std::memcpy(public_key, key.publicKey.data(), 32);
  }
  key.clear();
  return ok;
}

extern "C" int prodigy_operator_code(const ProdigyOperatorPeer *peer, uint32_t *code)
{
  std::array<uint8_t, 32> secret = {}, devicePublic = {}, clusterPublic = {};
  std::memcpy(secret.data(), peer->secret, 32);
  std::memcpy(clusterPublic.data(), peer->cluster_key, 32);
  const bool ok = prodigyManagementPublicFromPrivate(peer->private_key, devicePublic.data()) &&
                  prodigyManagementEnrollmentCode(prodigyManagementGet128(peer->cluster), prodigyManagementGet128(peer->identity), secret,
                                                  devicePublic, clusterPublic, *code);
  OPENSSL_cleanse(secret.data(), secret.size());
  return ok;
}

extern "C" ProdigyOperatorSession *prodigy_operator_connect(const ProdigyOperatorPeer *peer, char **failure)
{
  std::string why = "The cluster has no address", addresses = peer->addresses ? peer->addresses : "";
  for (size_t at = 0; at < addresses.size();)
  {
    const size_t end = std::min(addresses.find(',', at), addresses.size());
    const std::string address = addresses.substr(at, end - at);
    at = end + 1;
    if (address.empty()) continue;
    auto session = std::make_unique<ProdigyOperatorSession>();
    if (session->open(*peer, address, why)) return session.release();
  }
  if (failure) *failure = copied(why);
  return nullptr;
}

extern "C" char *prodigy_operator_call(ProdigyOperatorSession *session, const char *question, const char *text, int64_t number, const char *operation)
{
  return copied(ask(*session, question, text ? text : "", number, operation ? operation : ""));
}

extern "C" int prodigy_operator_read_panel(ProdigyOperatorSession *session, uint16_t application, const char *target, uint8_t **bytes,
                                           size_t *length, char **failure, int *lost)
{
  const auto refuse = [&](const std::string& why, bool ended) { *failure = copied(why); *lost = ended; return 0; };
  std::string whole;
  uint64_t total = 0;
  int status = 0;
  do
  {
    OperatorPanelExchange exchange = {};
    exchange.action = OperatorPanelExchange::Action::read;
    exchange.applicationID = application;
    exchange.target.assign(target);
    exchange.offset = whole.size();
    exchange.sequence = 1;
    if (!operatorPanelRequestValid(exchange)) return refuse("Invalid request", false);
    if (!session->roundTrip(MothershipTopic::panel, exchange) || exchange.action != OperatorPanelExchange::Action::read || exchange.sequence != 1 ||
        exchange.offset != whole.size()) return refuse(std::string(lostText), true);
    if (!exchange.success)
      return refuse(std::string(reinterpret_cast<const char *>(exchange.failure.data()), exchange.failure.size()), false);
    const bool first = whole.empty();
    // Another copy of the application may have answered with another version.
    if (!first && (exchange.totalBytes != total || exchange.status != status)) return refuse("The panel changed while it was read", false);
    total = exchange.totalBytes;
    status = exchange.status;
    if (total > maximumPanelFileBytes || exchange.bytes.size() > total - whole.size() || (exchange.bytes.size() == 0 && whole.size() < total))
      return refuse("The application sent a panel that cannot be read", false);
    whole.append(reinterpret_cast<const char *>(exchange.bytes.data()), exchange.bytes.size());
  } while (whole.size() < total);
  *length = whole.size();
  *bytes = static_cast<uint8_t *>(std::malloc(whole.size() + 1));
  if (*bytes == nullptr) return refuse("Out of memory", false);
  std::memcpy(*bytes, whole.data(), whole.size());
  return status;
}

extern "C" void prodigy_operator_close(ProdigyOperatorSession *session) { delete session; }
extern "C" void prodigy_operator_free(char *text) { std::free(text); }
