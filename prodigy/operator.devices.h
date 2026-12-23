#pragma once

// Operator devices: phones, tablets and Macs that view and manage a cluster
// with their own key instead of Mothership's.
//
// A device enrolls in three steps. An administrator opens an invitation, whose
// ID and one-time secret reach the device out of band (a QR code). The device
// connects with a key pair it generated and claims the invitation. The
// administrator compares a six-digit code with the device and approves it.
// Only the approved device is durable: open invitations live in the master
// Brain's memory and end with its term.
//
// The master authority stores each device's public key and role, never a
// secret. See prodigy/mothership.management.h for how a device authenticates.

#include <array>
#include <cstdint>
#include <prodigy/enums/datacenter.h>
#include <prodigy/persistent.codec.h>

enum class OperatorRole : uint8_t {
  none = 0,
  viewer = 1,   // read reports
  operatorRole = 2, // also change machine budgets, cancel deployments, read logs
  administrator = 3 // also manage devices
};

static inline const char *operatorRoleName(OperatorRole role)
{
  switch (role)
  {
    case OperatorRole::none: return "none";
    case OperatorRole::viewer: return "viewer";
    case OperatorRole::operatorRole: return "operator";
    case OperatorRole::administrator: return "admin";
  }
  return "invalid";
}

static inline bool operatorRoleValid(OperatorRole role)
{
  return role >= OperatorRole::viewer && role <= OperatorRole::administrator;
}

static inline bool parseOperatorRole(const String& text, OperatorRole& role)
{
  for (OperatorRole candidate : {OperatorRole::viewer, OperatorRole::operatorRole, OperatorRole::administrator})
    if (text.equals(String(operatorRoleName(candidate)))) { role = candidate; return true; }
  return false;
}

// The least role a device needs for a topic. none means no device may use it:
// deploying, membership, credentials, upgrades and every topic not listed
// stay with Mothership's own key. A new topic is refused until listed here.
static constexpr OperatorRole operatorRoleForTopic(MothershipTopic topic)
{
  switch (topic)
  {
    case MothershipTopic::pullClusterReport:
    case MothershipTopic::pullApplicationReport:
    case MothershipTopic::pullDeploymentIdentity:
    case MothershipTopic::pullUpgradeRolloutReport:
    case MothershipTopic::pullRoutableSubnets:
    case MothershipTopic::pullRoutableResourceLeases:
    case MothershipTopic::pullDNSBindings:
    case MothershipTopic::listMachinePurchases:
    // Every action inside deviceAccess checks its own role, and
    // monitorCluster leaves out the issues a role may not see.
    case MothershipTopic::deviceAccess:
    case MothershipTopic::monitorCluster:
    // What a panel shows is for whoever may see the application's metrics.
    case MothershipTopic::panel:
      return OperatorRole::viewer;
    // Logs and task results are application data.
    case MothershipTopic::pullContainerLogs:
    case MothershipTopic::pullTaskReport:
    case MothershipTopic::credentialExpiryNotices:
    case MothershipTopic::deltaMachineBudget:
    case MothershipTopic::cancelDeployment:
      return OperatorRole::operatorRole;
    default:
      return OperatorRole::none;
  }
}

struct OperatorDevice {
  static constexpr uint32_t nameLimit = 64;
  static constexpr uint32_t maximumDevices = 128;

  uint128_t deviceID = 0;
  std::array<uint8_t, 32> publicKey = {};
  OperatorRole role = OperatorRole::none;
  String name;
  int64_t enrolledAtMs = 0;

  bool operator==(const OperatorDevice& other) const
  {
    return deviceID == other.deviceID && publicKey == other.publicKey && role == other.role &&
           name.equals(other.name) && enrolledAtMs == other.enrolledAtMs;
  }
};

template <typename S>
static void serialize(S&& serializer, OperatorDevice& device)
{
  serializer.value16b(device.deviceID);
  for (uint8_t& byte : device.publicKey) serializer.value1b(byte);
  serializer.value1b(device.role);
  serializer.text1b(device.name, OperatorDevice::nameLimit);
  serializer.value8b(device.enrolledAtMs);
}

// A name is shown to administrators and logged, so it is printable: no control
// bytes that could forge a line.
static inline bool operatorDeviceNameValid(const String& name)
{
  if (name.size() == 0 || name.size() > OperatorDevice::nameLimit) return false;
  for (uint64_t index = 0; index < name.size(); ++index)
    if (name.data()[index] < 0x20 || name.data()[index] == 0x7f) return false;
  return true;
}

static inline bool operatorDeviceKeyPresent(const std::array<uint8_t, 32>& key)
{
  uint8_t bits = 0;
  for (uint8_t byte : key) bits |= byte;
  return bits != 0;
}

// Canonical by device ID; every key belongs to one device.
static inline bool operatorDevicesValid(const Vector<OperatorDevice>& devices)
{
  if (devices.size() > OperatorDevice::maximumDevices) return false;
  uint128_t previous = 0;
  for (uint32_t index = 0; index < devices.size(); ++index)
  {
    const OperatorDevice& device = devices[index];
    if (device.deviceID <= previous || !operatorDeviceKeyPresent(device.publicKey) || !operatorRoleValid(device.role) ||
        !operatorDeviceNameValid(device.name) || device.enrolledAtMs <= 0) return false;
    for (uint32_t other = 0; other < index; ++other)
      if (devices[other].publicKey == device.publicKey) return false;
    previous = device.deviceID;
  }
  return true;
}

// MothershipTopic::deviceAccess, request and reply.
struct OperatorDeviceAccess {
  enum class Action : uint8_t {
    // The first frame of a device's stream, written by the Brain's own
    // management listener. It confines the stream; nothing can widen it again.
    bind = 1,
    self,    // the calling device's own record
    list,    // devices and claimed invitations
    invite,  // open an invitation for a role
    claim,   // the enrolling device names itself, then repeats this to wait
    approve, // enroll the device that claimed an invitation
    reject,  // close an invitation
    revoke   // remove a device
  };
  enum class State : uint8_t { none = 0, open, claimed, approved };
  static constexpr uint32_t currentVersion = 1;
  static constexpr uint32_t failureLimit = 512;
  static constexpr uint32_t maximumInvitations = 16;
  static constexpr uint32_t maximumRequestBytes = 512;

  struct Pending {
    uint128_t invitationID = 0;
    OperatorRole role = OperatorRole::none;
    State state = State::none;
    int64_t expiresAtMs = 0;
    String name;
    uint32_t code = 0;
  };

  uint32_t version = currentVersion;
  Action action = Action::self;
  bool success = false;
  String failure;
  // The device or invitation. An approved device keeps its invitation's ID.
  uint128_t id = 0;
  // bind only: a ProdigyManagementPrincipalKind.
  uint8_t principalKind = 0;
  std::array<uint8_t, 32> publicKey = {};
  OperatorRole role = OperatorRole::none;
  State state = State::none;
  String name;
  // approve: the code the administrator compared. claim reply: unused.
  uint32_t code = 0;
  int64_t expiresAtMs = 0;
  // invite reply only.
  std::array<uint8_t, 32> secret = {};
  Vector<OperatorDevice> devices;
  Vector<Pending> pending;
};

template <typename S>
static void serialize(S&& serializer, OperatorDeviceAccess& access)
{
  serializer.value4b(access.version);
  serializer.value1b(access.action);
  serializer.value1b(access.success);
  serializer.text1b(access.failure, OperatorDeviceAccess::failureLimit);
  serializer.value16b(access.id);
  serializer.value1b(access.principalKind);
  for (uint8_t& byte : access.publicKey) serializer.value1b(byte);
  serializer.value1b(access.role);
  serializer.value1b(access.state);
  serializer.text1b(access.name, OperatorDevice::nameLimit);
  serializer.value4b(access.code);
  serializer.value8b(access.expiresAtMs);
  for (uint8_t& byte : access.secret) serializer.value1b(byte);
  serializer.container(access.devices, OperatorDevice::maximumDevices, [](auto& nested, OperatorDevice& device) { nested.object(device); });
  serializer.container(access.pending, OperatorDeviceAccess::maximumInvitations,
      [](auto& nested, OperatorDeviceAccess::Pending& row) {
        nested.value16b(row.invitationID);
        nested.value1b(row.role);
        nested.value1b(row.state);
        nested.value8b(row.expiresAtMs);
        nested.text1b(row.name, OperatorDevice::nameLimit);
        nested.value4b(row.code);
      });
}

// A request never carries a reply's fields.
static inline bool operatorDeviceAccessRequestValid(const OperatorDeviceAccess& request)
{
  using Action = OperatorDeviceAccess::Action;
  if (request.version != OperatorDeviceAccess::currentVersion || request.success || request.failure.size() > 0 ||
      request.state != OperatorDeviceAccess::State::none || request.expiresAtMs != 0 ||
      operatorDeviceKeyPresent(request.secret) || !request.devices.empty() || !request.pending.empty()) return false;
  const bool binds = request.action == Action::bind;
  if (!binds && (request.principalKind != 0 || operatorDeviceKeyPresent(request.publicKey))) return false;
  if (request.action != Action::invite && request.role != OperatorRole::none) return false;
  if (request.action != Action::claim && request.name.size() > 0) return false;
  if (request.action != Action::approve && request.code != 0) return false;
  switch (request.action)
  {
    case Action::bind: return request.id != 0 && operatorDeviceKeyPresent(request.publicKey);
    case Action::self:
    case Action::list: return request.id == 0;
    case Action::invite: return request.id == 0 && operatorRoleValid(request.role);
    case Action::claim: return request.id == 0 && operatorDeviceNameValid(request.name);
    case Action::approve: return request.id != 0 && request.code < 1'000'000;
    case Action::reject:
    case Action::revoke: return request.id != 0;
  }
  return false;
}
