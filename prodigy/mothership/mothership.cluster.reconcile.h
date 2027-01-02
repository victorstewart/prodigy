#pragma once

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/moved.addresses.h>
#include <string>

static inline void mothershipFillAdoptedClusterMachine(const MothershipProdigyClusterMachine& source, ClusterMachine& target)
{
  target = {};
  target.source = ClusterMachineSource::adopted;
  target.backing = source.backing;
  target.kind = source.kind;
  target.lifetime = source.lifetime;
  target.isBrain = source.isBrain;
  target.hasCloud = source.cloudPresent();
  target.cloud = source.cloud;
  target.ssh = source.ssh;
  target.addresses = source.addresses;
  target.ownership = source.ownership;
  target.uuid = source.uuid;
  target.rackUUID = source.rackUUID;
}

// Finds this machine's topology entry, or returns false and leaves the probe
// in localMachine; failure is empty then unless the answer is unknown. Prodigy
// runs here if its store is in use. The probe has no UUID then, and only its
// addresses name the machine, so exactly one entry has to have one of them.
static inline bool mothershipFindLocalMachineInTopology(
    const ClusterTopology& topology,
    const ClusterMachine& probe,
    bool storeInUse,
    ClusterMachine& localMachine,
    String *failure = nullptr)
{
  if (failure) failure->clear();
  localMachine = probe;
  uint32_t matches = 0;
  for (const ClusterMachine& machine : topology.machines)
  {
    if (machine.sameIdentityAs(probe) == false) continue;
    if (++matches == 1) localMachine = machine;
  }
  if (storeInUse && matches != 1)
  {
    localMachine = probe;
    if (failure && matches == 0)
    {
      failure->assign("Prodigy runs on this machine, but no machine of the cluster has one of its addresses; if this machine left the cluster, stop Prodigy here and repeat the command"_ctv);
    }
    else if (failure)
    {
      failure->assign("Prodigy runs on this machine, but its addresses match more than one machine of the cluster"_ctv);
    }
    return false;
  }
  return matches > 0;
}

// A public host key without the comment that its line can end with.
static inline std::string mothershipSSHHostKeyIdentity(const std::string& line)
{
  const size_t type = line.find(' ');
  return type == std::string::npos ? std::string() : line.substr(0, line.find_first_of(" \t\r\n", type + 1));
}

static inline std::string mothershipSSHHostKeyIdentity(const String& line)
{
  return mothershipSSHHostKeyIdentity(std::string(reinterpret_cast<const char *>(line.data()), line.size()));
}

// Whether this is the declared machine. Without a UUID its address decides.
// But a moved member can hold an address that the cluster still has on record
// for one that is away. Then the pinned host key tells the two apart.
static inline bool mothershipDeclaredMachineIsMember(const ClusterMachine& declared, const ClusterMachine& member, const Vector<ClusterMachine>& members)
{
  if (member.sameIdentityAs(declared) == false) return false;
  const std::string key = mothershipSSHHostKeyIdentity(declared.ssh.hostPublicKeyOpenSSH);
  return declared.uuid != 0 || key.empty() || mothershipSSHHostKeyIdentity(member.ssh.hostPublicKeyOpenSSH) == key ||
         std::none_of(members.begin(), members.end(), [&](const ClusterMachine& other) {
           return mothershipSSHHostKeyIdentity(other.ssh.hostPublicKeyOpenSSH) == key && other.sameIdentityAs(declared);
         });
}

// Two pinned host keys that both belong to members name two machines, also if
// one of these moved to an address that is still on record for the other.
static inline bool mothershipAreDifferentMembers(const ClusterMachine& lhs, const Vector<ClusterMachine>& lhsMembers, const ClusterMachine& rhs, const Vector<ClusterMachine>& rhsMembers)
{
  const std::string lhsKey = mothershipSSHHostKeyIdentity(lhs.ssh.hostPublicKeyOpenSSH), rhsKey = mothershipSSHHostKeyIdentity(rhs.ssh.hostPublicKeyOpenSSH);
  const auto isMember = [](const std::string& key, const Vector<ClusterMachine>& members) {
    return key.empty() == false && std::any_of(members.begin(), members.end(), [&](const ClusterMachine& member) { return mothershipSSHHostKeyIdentity(member.ssh.hostPublicKeyOpenSSH) == key; });
  };
  return (lhs.uuid == 0 || lhs.uuid != rhs.uuid) && lhsKey != rhsKey && isMember(lhsKey, lhsMembers) && isMember(rhsKey, rhsMembers);
}

// The members of a cluster, and the machines that its stored record declares.
// The host key of a declared one can be newer than the member's.
static inline Vector<ClusterMachine> mothershipMachinesOnRecord(const ClusterTopology& topology, const Vector<MothershipProdigyClusterMachine>& declared)
{
  Vector<ClusterMachine> machines = topology.machines;
  for (const MothershipProdigyClusterMachine& machine : declared) mothershipFillAdoptedClusterMachine(machine, machines.emplace_back());
  return machines;
}

// Whether an SSH connection cannot tell these two machines apart.
static inline bool mothershipIsSameSSHEndpoint(const ClusterMachineSSH& lhs, const ClusterMachineSSH& rhs)
{
  const std::string key = mothershipSSHHostKeyIdentity(lhs.hostPublicKeyOpenSSH);
  return key.empty() == false && key == mothershipSSHHostKeyIdentity(rhs.hostPublicKeyOpenSSH) && lhs.port == rhs.port && lhs.address.equals(rhs.address);
}

// A machine that has to be wiped is reached by its address and proves only its
// host key. So a member with the same key could be wiped in its place.
// Not so a member that this command `wiped` at another address already.
static inline const ClusterMachine *mothershipMemberWithHostKeyOf(const MothershipProdigyClusterMachine& machine, const Vector<ClusterMachine>& members, const Vector<uint128_t>& wiped = {})
{
  const std::string key = mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH);
  for (const ClusterMachine& member : members)
    if (key.empty() == false && member.uuid != machine.uuid && mothershipSSHHostKeyIdentity(member.ssh.hostPublicKeyOpenSSH) == key &&
        (member.ssh.address.equals(machine.ssh.address) || std::find(wiped.begin(), wiped.end(), member.uuid) == wiped.end())) return &member;
  return nullptr;
}

// The member that each of these machines is, or nullptr if that is not clear.
// Each member is one machine only, so all are told apart together: first by
// UUID, then by address and host key. Whoever is left at an address can be the
// machine that is declared there under a key that the cluster does not have.
static inline Vector<const ClusterMachine *> mothershipMatchDeclaredMachines(const Vector<MothershipProdigyClusterMachine>& machines, const Vector<ClusterMachine>& members)
{
  enum class Proof { uuid, hostKey, address };
  Vector<const ClusterMachine *> found = {};
  Vector<ClusterMachine> declared = {};
  for (const MothershipProdigyClusterMachine& machine : machines)
  {
    mothershipFillAdoptedClusterMachine(machine, declared.emplace_back());
    found.push_back(nullptr);
  }
  for (const Proof proof : {Proof::uuid, Proof::hostKey, Proof::address})
    for (bool again = true; again;)
    {
      again = false;
      for (uint32_t index = 0; index < declared.size(); ++index)
      {
        const std::string key = mothershipSSHHostKeyIdentity(declared[index].ssh.hostPublicKeyOpenSSH);
        const ClusterMachine *match = nullptr;
        uint32_t matches = 0;
        for (const ClusterMachine& member : members)
        {
          if (found[index] != nullptr || std::find(found.begin(), found.end(), &member) != found.end() ||
              mothershipDeclaredMachineIsMember(declared[index], member, members) == false ||
              (proof == Proof::uuid && (declared[index].uuid == 0 || declared[index].uuid != member.uuid)) ||
              (proof == Proof::hostKey && (key.empty() || mothershipSSHHostKeyIdentity(member.ssh.hostPublicKeyOpenSSH) != key))) continue;
          match = &member;
          matches += 1;
        }
        if (matches != 1) continue;
        found[index] = match;
        again = true;
      }
    }
  return found;
}

// The members, and those that a declared machine gives another host key by now
// also under that one. A declared machine that is no member for certain can be
// each member that none of them is.
static inline Vector<ClusterMachine> mothershipMembersUnderEveryKey(const Vector<MothershipProdigyClusterMachine>& declared, const Vector<ClusterMachine>& members)
{
  const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(declared, members);
  Vector<ClusterMachine> all = members;
  for (uint32_t index = 0; index < declared.size(); ++index)
    for (const ClusterMachine& member : members)
    {
      const std::string key = mothershipSSHHostKeyIdentity(declared[index].ssh.hostPublicKeyOpenSSH);
      if (key.empty() || key == mothershipSSHHostKeyIdentity(member.ssh.hostPublicKeyOpenSSH)) continue;
      const bool ofAnother = std::any_of(members.begin(), members.end(), [&](const ClusterMachine& other) { return mothershipSSHHostKeyIdentity(other.ssh.hostPublicKeyOpenSSH) == key; });
      if (found[index] != &member && (found[index] != nullptr || ofAnother == false || std::find(found.begin(), found.end(), &member) != found.end())) continue;
      all.push_back(member);
      all.back().ssh.hostPublicKeyOpenSSH = declared[index].ssh.hostPublicKeyOpenSSH;
    }
  return all;
}

// The members that Mothership wiped at the addresses of these machines. The
// `others` are the ones that it could not wipe.
static inline Vector<uint128_t> mothershipMembersOf(const Vector<MothershipProdigyClusterMachine>& machines, const Vector<ClusterMachine>& members, const Vector<MothershipProdigyClusterMachine>& others = {})
{
  Vector<MothershipProdigyClusterMachine> all = machines;
  all.insert(all.end(), others.begin(), others.end());
  const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(all, members);
  Vector<uint128_t> uuids = {};
  for (uint32_t index = 0; index < machines.size(); ++index)
    if (found[index] != nullptr && found[index]->uuid != 0) uuids.push_back(found[index]->uuid);
  return uuids;
}

// Takes out the declared machines that the operator confirmed `gone`. Another
// machine can have the address of one by now, and its own address or host key
// can have changed since it was declared. So for one that is no member any
// more, either of the two proves it, unless a machine that is left has it too.
static inline void mothershipDropGoneMachines(Vector<MothershipProdigyClusterMachine>& machines, Vector<MothershipProdigyClusterMachine> gone, const Vector<ClusterMachine>& members)
{
  const auto keyOf = [](const auto& machine) { return mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH); };
  const auto isGone = [&](uint128_t uuid) { return uuid != 0 && std::any_of(gone.begin(), gone.end(), [&](const auto& entry) { return entry.uuid == uuid; }); };
  Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(machines, members);
  Vector<MothershipProdigyClusterMachine> left = {};
  Vector<uint128_t> settled = {};
  for (uint32_t index = 0; index < machines.size(); ++index)
  {
    const uint128_t uuid = found[index] != nullptr ? found[index]->uuid : machines[index].uuid;
    if (isGone(uuid)) settled.push_back(uuid);
    else left.push_back(machines[index]);
  }
  Vector<ClusterMachine> living = {};
  for (const ClusterMachine& member : members)
    if (isGone(member.uuid) == false) living.push_back(member);
  std::erase_if(gone, [&](const auto& entry) { return std::find(settled.begin(), settled.end(), entry.uuid) != settled.end(); });

  found = mothershipMatchDeclaredMachines(left, living);
  machines.clear();
  Vector<MothershipProdigyClusterMachine> unknown = {};
  for (uint32_t index = 0; index < left.size(); ++index)
  {
    const bool known = left[index].uuid != 0 || (found[index] != nullptr && (keyOf(left[index]).empty() || keyOf(*found[index]) == keyOf(left[index])));
    (known ? machines : unknown).push_back(left[index]);
    if (known == false) found[index] = nullptr;
  }
  for (const MothershipProdigyClusterMachine& machine : unknown)
  {
    ClusterMachine declared = {};
    mothershipFillAdoptedClusterMachine(machine, declared);
    const std::string key = keyOf(machine);
    const auto hasKey = [&](const auto& other) { return keyOf(other) == key; };
    const bool byKey = key.empty() == false && std::count_if(unknown.begin(), unknown.end(), hasKey) <= std::count_if(gone.begin(), gone.end(), hasKey) &&
                       std::none_of(living.begin(), living.end(), [&](const ClusterMachine& member) { return hasKey(member) && std::find(found.begin(), found.end(), &member) == found.end(); });
    const bool byAddress = std::none_of(living.begin(), living.end(), [&](const ClusterMachine& member) { return member.sameIdentityAs(declared); }) &&
                           std::any_of(gone.begin(), gone.end(), [&](const auto& entry) { return entry.ssh.address.equals(machine.ssh.address) && entry.ssh.port == machine.ssh.port; });
    if (byKey == false && byAddress == false) machines.push_back(machine);
  }
}

// Brings the declared addresses of each adopted machine up to date with the
// cluster's topology, which follows a machine that got another address. The
// pinned host key names the machine. It cannot if another machine has the same
// key, or if it was declared anew. Then the member is the one that the stored
// `record`, from before the move, has at the declared address. An address that
// the topology lacks stays if it has no new one in its place. So does one of
// two machines with one host key that would then be declared like the other:
// a member that is away keeps its address on record, also if its twin took it.
// Once that one is back, it is the only one of them that is left, if the
// machines are `recorded` ones and not what an operator declares now. The
// record then has the two at one address. Any other member that no declared
// machine is joined unrecorded, and has moved from nowhere.
static inline bool mothershipFollowMovedAdoptedMachines(Vector<MothershipProdigyClusterMachine>& machines, const ClusterTopology& topology, const MothershipProdigyCluster *record = nullptr, bool recorded = false)
{
  const auto lists = [](const Vector<ClusterMachineAddress>& addresses, const String& address) {
    return std::any_of(addresses.begin(), addresses.end(), [&](const ClusterMachineAddress& entry) { return entry.address.equals(address); });
  };
  const auto only = [](const Vector<ClusterMachine>& members, const auto& matches) -> const ClusterMachine * {
    return std::count_if(members.begin(), members.end(), matches) == 1 ? &*std::find_if(members.begin(), members.end(), matches) : nullptr;
  };
  const Vector<MothershipProdigyClusterMachine> before = machines;
  const Vector<const ClusterMachine *> matched = mothershipMatchDeclaredMachines(before, topology.machines);
  const Vector<const ClusterMachine *> formerly = record != nullptr ? mothershipMatchDeclaredMachines(record->machines, record->topology.machines) : Vector<const ClusterMachine *> {};
  Vector<uint32_t> followed = {};
  for (uint32_t index = 0; index < machines.size(); ++index)
  {
    MothershipProdigyClusterMachine& declared = machines[index];
    const std::string key = mothershipSSHHostKeyIdentity(declared.ssh.hostPublicKeyOpenSSH);
    const auto hasKey = [&](const auto& machine) { return mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH) == key; };
    const auto isSame = [&](const auto& machine) { return hasKey(machine) && machine.ssh.address.equals(declared.ssh.address) && machine.ssh.port == declared.ssh.port; };
    if (declared.source != MothershipClusterMachineSource::adopted || key.empty()) continue;
    const ClusterMachine *found = std::count_if(machines.begin(), machines.end(), hasKey) == 1 ? only(topology.machines, hasKey) : nullptr;
    if (found == nullptr && record != nullptr && std::count_if(record->machines.begin(), record->machines.end(), isSame) == 1)
    {
      const ClusterMachine *former = formerly[std::find_if(record->machines.begin(), record->machines.end(), isSame) - record->machines.begin()];
      if (former != nullptr && former->uuid != 0) found = only(topology.machines, [&](const ClusterMachine& member) { return member.uuid == former->uuid; });
    }
    if (found == nullptr && recorded && record != nullptr && matched[index] == nullptr)
    {
      const auto wasAway = [&](const ClusterMachine& member) {
        const ClusterMachine *was = only(record->topology.machines, [&](const ClusterMachine& other) { return other.uuid == member.uuid; });
        return was != nullptr && std::any_of(record->topology.machines.begin(), record->topology.machines.end(), [&](const ClusterMachine& other) {
          return other.uuid != was->uuid && mothershipIsSameSSHEndpoint(other.ssh, was->ssh);
        });
      };
      uint32_t unmatched = 0;
      for (uint32_t other = 0; other < before.size(); ++other) unmatched += matched[other] == nullptr && hasKey(before[other]);
      if (unmatched == 1)
        found = only(topology.machines, [&](const ClusterMachine& member) {
          return hasKey(member) && wasAway(member) && member.isBrain == declared.isBrain && (declared.rackUUID == 0 || declared.rackUUID == member.rackUUID) &&
                 std::find(matched.begin(), matched.end(), &member) == matched.end();
        });
    }
    if (found == nullptr) continue;
    const ClusterMachine& member = *found;
    if (member.source != ClusterMachineSource::adopted || (declared.uuid != 0 && declared.uuid != member.uuid)) continue;

    const Vector<ClusterMachineAddress>& current = member.addresses.privateAddresses;
    const String sshAddress = declared.ssh.address;
    IPAddress address = {}, successor = {};
    for (ClusterMachineAddress& entry : declared.addresses.privateAddresses)
    {
      if (lists(current, entry.address) || ClusterMachine::parseIPAddressLiteral(entry.address, address) == false) continue;
      for (const ClusterMachineAddress& candidate : current)
      {
        if (lists(declared.addresses.privateAddresses, candidate.address) || ClusterMachine::parseIPAddressLiteral(candidate.address, successor) == false ||
            successor.is6 != address.is6) continue;
        if (sshAddress.equals(entry.address)) declared.ssh.address = candidate.address;
        entry = candidate;
        followed.push_back(index);
        break;
      }
    }
    // The SSH address can be the only one declared.
    ClusterMachinePeerAddress endpoint = {};
    endpoint.address = declared.ssh.address;
    if (ClusterMachine::parseIPAddressLiteral(endpoint.address, address) && prodigyClusterMachinePeerAddressIsPrivate(endpoint) &&
        lists(current, endpoint.address) == false && lists(declared.addresses.privateAddresses, endpoint.address) == false &&
        lists(current, member.ssh.address))
    {
      declared.ssh.address = member.ssh.address;
      followed.push_back(index);
    }
  }
  const auto isDeclaredTwice = [&](uint32_t index) {
    ClusterMachine machine = {}, other = {};
    mothershipFillAdoptedClusterMachine(machines[index], machine);
    for (uint32_t entry = 0; entry < machines.size(); ++entry)
    {
      mothershipFillAdoptedClusterMachine(machines[entry], other);
      if (entry != index && machine.sameIdentityAs(other) &&
          mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH) == mothershipSSHHostKeyIdentity(other.ssh.hostPublicKeyOpenSSH)) return true;
    }
    return false;
  };
  while (std::any_of(followed.begin(), followed.end(), isDeclaredTwice))
  {
    const uint32_t index = *std::find_if(followed.begin(), followed.end(), isDeclaredTwice);
    machines[index] = before[index];
    std::erase(followed, index);
  }
  return followed.empty() == false;
}

// The operator can have an address of a machine from the cluster as it is now
// or from an older record. If several machines have one host key, those two can
// name different members, and the wrong one would leave the cluster.
static inline bool mothershipRefuseAddressOfTwoMembers(const Vector<MothershipProdigyClusterMachine>& machines, const ClusterTopology& live, const ClusterTopology& record, String *failure)
{
  const Vector<const ClusterMachine *> now = mothershipMatchDeclaredMachines(machines, live.machines), before = mothershipMatchDeclaredMachines(machines, record.machines);
  for (uint32_t index = 0; index < machines.size(); ++index)
  {
    const std::string key = mothershipSSHHostKeyIdentity(machines[index].ssh.hostPublicKeyOpenSSH);
    if (key.empty() || now[index] == nullptr || before[index] == nullptr || now[index]->uuid == before[index]->uuid ||
        mothershipSSHHostKeyIdentity(now[index]->ssh.hostPublicKeyOpenSSH) != key || mothershipSSHHostKeyIdentity(before[index]->ssh.hostPublicKeyOpenSSH) != key) continue;
    String holds = {}, held = {};
    holds.assignItoh(now[index]->uuid);
    held.assignItoh(before[index]->uuid);
    if (failure)
      failure->snprintf<"two members have the SSH host key of the machine declared at {}: {} has that address now, and {} had it when Mothership last read the cluster. Nothing was changed. Run clusterReport, which records the current addresses, then repeat this command with those"_ctv>(
          machines[index].ssh.address, holds, held);
    return false;
  }
  return true;
}

// Takes over the addresses that the cluster itself has for its adopted members.
// It takes nothing else: the stored record can name machines that left it since
// and still need work. Answers whether anything changed.
static inline bool mothershipTakeMemberAddresses(MothershipProdigyCluster& cluster, const ClusterTopology& live)
{
  if (live.version < cluster.topology.version) return false;
  const MothershipProdigyCluster record = cluster;
  for (ClusterMachine& member : cluster.topology.machines)
    for (const ClusterMachine& now : live.machines)
    {
      if (member.uuid == 0 || member.uuid != now.uuid || member.source != ClusterMachineSource::adopted || now.source != ClusterMachineSource::adopted) continue;
      member.ssh.address = now.ssh.address;
      member.addresses = now.addresses;
      member.peerAddresses = now.peerAddresses;
      member.hardware = now.hardware;
    }
  const bool followed = mothershipFollowMovedAdoptedMachines(cluster.machines, cluster.topology, &record, true);
  return followed || !(cluster.topology == record.topology);
}

// Whether this is one of the host keys that this machine's SSH server proves.
static inline bool mothershipIsOwnSSHHostKey(const String& hostPublicKey, const std::filesystem::path& directory)
{
  const std::string expected = mothershipSSHHostKeyIdentity(hostPublicKey);
  std::error_code error;
  for (std::filesystem::directory_iterator entry(directory, error), end; !expected.empty() && !error && entry != end; entry.increment(error))
  {
    const std::string name = entry->path().filename().string();
    std::string line;
    if (name.starts_with("ssh_host_") && name.ends_with("_key.pub") && std::getline(std::ifstream(entry->path()), line) && mothershipSSHHostKeyIdentity(line) == expected) return true;
  }
  return false;
}

// Whether an SSH connection to this address ends on the machine that makes it.
// A name is looked up as the connection would do it. A port other than 22 is
// often forwarded to a virtual machine. There the host key decides: the
// connection accepts no other one, so it need not be made to know its end.
static inline bool mothershipSSHReachesThisMachine(const ClusterMachineSSH& ssh, const std::filesystem::path& hostKeys = "/etc/ssh")
{
  String host = {};
  host.assign(ssh.address);
  addrinfo hints = {}, *found = nullptr;
  hints.ai_socktype = SOCK_STREAM;
  if (host.empty() || ::getaddrinfo(host.c_str(), nullptr, &hints, &found) != 0) return false;
  ifaddrs *interfaces = nullptr;
  if (::getifaddrs(&interfaces) != 0) interfaces = nullptr;
  bool own = false;
  for (const addrinfo *entry = found; entry != nullptr && own == false; entry = entry->ai_next)
  {
    const auto *v4 = reinterpret_cast<const sockaddr_in *>(entry->ai_addr);
    const auto *v6 = reinterpret_cast<const sockaddr_in6 *>(entry->ai_addr);
    own = entry->ai_family == AF_INET ? (ntohl(v4->sin_addr.s_addr) >> 24) == 127
                                      : entry->ai_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr);
    for (const ifaddrs *interface = interfaces; interface != nullptr && own == false; interface = interface->ifa_next)
    {
      if (interface->ifa_addr == nullptr || interface->ifa_addr->sa_family != entry->ai_family) continue;
      own = entry->ai_family == AF_INET
          ? reinterpret_cast<const sockaddr_in *>(interface->ifa_addr)->sin_addr.s_addr == v4->sin_addr.s_addr
          : entry->ai_family == AF_INET6 &&
              std::memcmp(&reinterpret_cast<const sockaddr_in6 *>(interface->ifa_addr)->sin6_addr, &v6->sin6_addr, sizeof(v6->sin6_addr)) == 0;
    }
  }
  if (interfaces != nullptr) ::freeifaddrs(interfaces);
  ::freeaddrinfo(found);
  return own && (ssh.port == 22 || mothershipIsOwnSSHHostKey(ssh.hostPublicKeyOpenSSH, hostKeys));
}

// Where SSH reaches a machine on one of this machine's own private networks
// (`held` has its interfaces), whatever its other addresses are. A provider's
// machine, one with a public address, and one behind a forwarded port are
// elsewhere.
static inline void mothershipLinkLocalSSHAddresses(
    const ClusterMachine& machine, const ClusterMachineSSH& ssh, const Vector<ProdigyInterfaceAddress>& held, Vector<String>& addresses)
{
  addresses.clear();
  IPAddress recorded = {};
  ClusterMachinePeerAddress endpoint = {};
  endpoint.address = ssh.address;
  if (machine.backing == ClusterMachineBacking::cloud || ssh.port != 22 || ClusterMachine::parseIPAddressLiteral(ssh.address, recorded) == false ||
      prodigyClusterMachinePeerAddressIsPrivate(endpoint) == false) return;
  Vector<IPAddress> linkLocal = {};
  prodigyCollectMachineLinkLocalAddresses(machine.hardware, linkLocal);
  for (const IPAddress& address : linkLocal)
    for (const ProdigyInterfaceAddress& own : held)
    {
      String text = {}, scoped = {};
      if (own.loopback || prodigyAddressIsLinkLocal6(own.address) == false || own.address.equals(address) ||
          std::none_of(held.begin(), held.end(), [&](const auto& entry) { return entry.interface.equals(own.interface) && prodigyAddressIsPrivateUnderlay(entry.address); }) ||
          ClusterMachine::renderIPAddressLiteral(address, text) == false) continue;
      scoped.snprintf<"{}%{}"_ctv>(text, own.interface);
      if (std::none_of(addresses.begin(), addresses.end(), [&](const String& known) { return known.equals(scoped); })) addresses.push_back(scoped);
    }
}

static inline bool mothershipRejectOwnMachine(const ClusterMachineSSH& ssh, String *failure)
{
  if (failure) failure->snprintf<"{} is the machine that runs Mothership, which cannot be part of a cluster; list other machines"_ctv>(ssh.address);
  return false;
}

// Refuses to make the machine that runs Mothership a member. Machines that
// are in `current` already may stay.
static inline bool mothershipRefuseOwnMachine(const Vector<MothershipProdigyClusterMachine>& machines,
                                              const Vector<MothershipProdigyClusterMachine>& current, String *failure = nullptr)
{
  for (const MothershipProdigyClusterMachine& machine : machines)
  {
    if (std::any_of(current.begin(), current.end(), [&](const auto& known) { return known.ssh.address.equals(machine.ssh.address) && known.ssh.port == machine.ssh.port; })) continue;
    if (mothershipSSHReachesThisMachine(machine.ssh) == false) continue;
    return mothershipRejectOwnMachine(machine.ssh, failure);
  }
  return true;
}

// A cluster that was created with includeLocalMachine does not name that
// machine in its record. It is the one member that nothing else declares.
static inline bool mothershipFindIncludedLocalMember(const MothershipProdigyCluster& cluster, ClusterMachine& member)
{
  member = {};
  uint32_t found = 0;
  if (mothershipClusterIncludesLocalMachine(cluster) == false) return false;
  for (const ClusterMachine& machine : cluster.topology.machines)
  {
    if (std::any_of(cluster.machines.begin(), cluster.machines.end(), [&](const MothershipProdigyClusterMachine& declared) {
          ClusterMachine filled = {};
          mothershipFillAdoptedClusterMachine(declared, filled);
          return mothershipDeclaredMachineIsMember(filled, machine, cluster.topology.machines);
        })) continue;
    member = machine;
    ++found;
  }
  if (found == 1) return true;
  member = {};
  return false;
}

// Adds the machines that a command declares under a host key that the cluster's
// record has too. So a member that moved is known where the command declares it,
// also if its host key could not bring the record up to date.
static inline void mothershipAddRedeclaredMachines(Vector<MothershipProdigyClusterMachine>& recorded, const Vector<MothershipProdigyClusterMachine>& desired)
{
  const Vector<MothershipProdigyClusterMachine> known = recorded;
  for (const MothershipProdigyClusterMachine& machine : desired)
  {
    const std::string key = mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH);
    if (key.empty() == false && std::any_of(known.begin(), known.end(), [&](const auto& other) { return mothershipSSHHostKeyIdentity(other.ssh.hostPublicKeyOpenSSH) == key; }))
      recorded.push_back(machine);
  }
}

// What this machine's own Prodigy state says about it.
struct MothershipThisMachine {
  ClusterMachine probe; // its addresses, and its UUID if the state has one
  uint128_t ownerClusterUUID = 0;
  bool hasState = false;
};

// The registry can move to another machine, so the local member of a cluster
// need not be this machine. State names its cluster. Without state, as after a
// removal that stopped halfway, or while Prodigy holds it, the addresses do.
static inline bool mothershipThisMachineIsLocalMember(const MothershipProdigyCluster& cluster, const MothershipThisMachine& here)
{
  if (here.hasState && here.ownerClusterUUID != 0) return here.ownerClusterUUID == cluster.clusterUUID;
  uint32_t matches = 0;
  for (const ClusterMachine& machine : cluster.topology.machines) matches += machine.sameIdentityAs(here.probe);
  return matches == 1;
}

// The one member that this machine is, or 0.
static inline uint128_t mothershipThisMachineAmongMembers(const Vector<ClusterMachine>& members, const MothershipThisMachine& here)
{
  const auto isThis = [&](const ClusterMachine& member) { return member.sameIdentityAs(here.probe); };
  return std::count_if(members.begin(), members.end(), isThis) == 1 ? std::find_if(members.begin(), members.end(), isThis)->uuid : 0;
}

static inline void mothershipDescribeAbsentLocalMember(const MothershipProdigyCluster& cluster, const ClusterMachine& member, String& text)
{
  String uuid = {}, address = {};
  IPAddress resolved = {};
  uuid.assignItoh(member.uuid);
  address = member.ssh.address;
  if (address.empty()) (void)member.resolvePeerAddress(resolved, &address);
  text.snprintf<"cluster {} includes the machine that ran Mothership when it was created, and that is not this machine. That member, {} ({}), still has the cluster's keys and data"_ctv>(
      cluster.name, uuid, address.empty() ? "no recorded address"_ctv : address);
}

static inline void mothershipAppendRemovedAdoptedClusterMachines(
    const MothershipProdigyCluster& cluster,
    const ClusterTopology& topology,
    AddMachines& request,
    const ClusterMachine *localMachine = nullptr)
{
  const Vector<const ClusterMachine *> wanted = mothershipMatchDeclaredMachines(cluster.machines, topology.machines);
  for (const ClusterMachine& existingMachine : topology.machines)
  {
    if (existingMachine.source != ClusterMachineSource::adopted)
    {
      continue;
    }

    // Local-machine membership is handled explicitly by the caller so it
    // does not get double-counted by the generic adopted-machine sweep.
    if (localMachine != nullptr && existingMachine.sameIdentityAs(*localMachine))
    {
      continue;
    }

    if (std::find(wanted.begin(), wanted.end(), &existingMachine) != wanted.end())
    {
      continue;
    }

    request.removedMachines.push_back(existingMachine);
  }
}

static inline bool mothershipDeclaredAddressesMatchTopology(
    const Vector<ClusterMachineAddress>& declaredAddresses,
    const Vector<ClusterMachineAddress>& topologyAddresses)
{
  Vector<ClusterMachineAddress> normalizedDeclared = {};
  for (const ClusterMachineAddress& address : declaredAddresses)
  {
    prodigyAppendUniqueClusterMachineAddress(normalizedDeclared, address);
  }

  for (const ClusterMachineAddress& declaredAddress : normalizedDeclared)
  {
    bool found = false;
    for (const ClusterMachineAddress& topologyAddress : topologyAddresses)
    {
      ClusterMachineAddress normalizedTopologyAddress = {};
      if (prodigyNormalizeClusterMachineAddress(topologyAddress, normalizedTopologyAddress) &&
          normalizedTopologyAddress.address.equals(declaredAddress.address) &&
          normalizedTopologyAddress.cidr == declaredAddress.cidr)
      {
        found = true;
        break;
      }
    }

    if (found == false)
    {
      return false;
    }
  }

  return true;
}

static inline bool mothershipCanUpdateAdoptedMachineRack(
    const ClusterMachine& existingMachine,
    const ClusterMachine& requestedMachine)
{
  ClusterMachine candidate = existingMachine;
  candidate.source = requestedMachine.source;
  candidate.backing = requestedMachine.backing;
  candidate.kind = requestedMachine.kind;
  candidate.lifetime = requestedMachine.lifetime;
  candidate.isBrain = requestedMachine.isBrain;
  candidate.hasCloud = requestedMachine.hasCloud;
  candidate.cloud = requestedMachine.cloud;
  candidate.ssh = requestedMachine.ssh;
  candidate.ownership = requestedMachine.ownership;
  return existingMachine.source == ClusterMachineSource::adopted &&
         mothershipDeclaredAddressesMatchTopology(requestedMachine.addresses.privateAddresses, existingMachine.addresses.privateAddresses) &&
         mothershipDeclaredAddressesMatchTopology(requestedMachine.addresses.publicAddresses, existingMachine.addresses.publicAddresses) &&
         existingMachine.preservesIdentityAndConfigurationForRackUpdate(candidate);
}

static inline bool mothershipBuildClusterAddMachinesRequest(const MothershipProdigyCluster& cluster, const ClusterTopology& topology, AddMachines& request, String *failure = nullptr)
{
  request = {};
  if (failure)
  {
    failure->clear();
  }

  request.bootstrapSshUser = cluster.bootstrapSshUser;
  request.bootstrapSshKeyPackage = cluster.bootstrapSshKeyPackage;
  request.bootstrapSshHostKeyPackage = cluster.bootstrapSshHostKeyPackage;
  request.bootstrapSshPrivateKeyPath = cluster.bootstrapSshPrivateKeyPath;
  request.remoteProdigyPath = cluster.remoteProdigyPath;
  request.clusterUUID = cluster.clusterUUID;
  request.architecture = cluster.architecture;

  for (const MothershipProdigyClusterControl& control : cluster.controls)
  {
    if (control.kind == MothershipClusterControlKind::unixSocket && control.path.size() > 0)
    {
      request.controlSocketPath = control.path;
      break;
    }
  }

  const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(cluster.machines, topology.machines);
  for (uint32_t index = 0; index < cluster.machines.size(); ++index)
  {
    ClusterMachine requestedMachine = {};
    mothershipFillAdoptedClusterMachine(cluster.machines[index], requestedMachine);
    if (requestedMachine.uuid != 0 &&
        (std::count_if(topology.machines.begin(), topology.machines.end(),
            [&](const auto& machine) { return machine.uuid == requestedMachine.uuid; }) > 1 ||
         std::count_if(cluster.machines.begin(), cluster.machines.end(),
            [&](const auto& machine) { return machine.uuid == requestedMachine.uuid; }) > 1)) {
      if (failure) failure->assign("adopted machine UUID is ambiguous"_ctv); request = {}; return false;
    }

    bool alreadyPresent = false;
    String candidates = {};
    uint32_t free = 0;
    for (const ClusterMachine& existingMachine : topology.machines)
    {
      if (found[index] != nullptr || mothershipDeclaredMachineIsMember(requestedMachine, existingMachine, topology.machines) == false) continue;
      alreadyPresent = true;
      if (std::find(found.begin(), found.end(), &existingMachine) != found.end()) continue;
      String uuid = {};
      uuid.assignItoh(existingMachine.uuid);
      if (free++ > 0) candidates.append(", "_ctv);
      candidates.append(uuid);
    }
    if (free > 1)
    {
      // One of them would stay as if it were declared, and nothing would ever
      // wipe it.
      if (failure)
        failure->snprintf<"the machine declared at {} can be each of these members, which are on record at one address: {}. Add the uuid of the one that you mean to its entry. The others then leave the cluster, unless you list them too"_ctv>(
            requestedMachine.ssh.address, candidates);
      request = {};
      return false;
    }
    for (const ClusterMachine& existingMachine : topology.machines)
    {
      if (&existingMachine == found[index])
      {
        alreadyPresent = true;
        // Its UUID names the member. As for one that its address names, the
        // new host key stays with the declaration.
        if (requestedMachine.uuid != 0 && requestedMachine.uuid == existingMachine.uuid)
          requestedMachine.ssh.hostPublicKeyOpenSSH = existingMachine.ssh.hostPublicKeyOpenSSH;
        if (requestedMachine.uuid != 0 && existingMachine.uuid == requestedMachine.uuid)
        {
          ClusterMachine unchanged = requestedMachine;
          unchanged.addresses = existingMachine.addresses;
          if (mothershipCanUpdateAdoptedMachineRack(existingMachine, unchanged))
          {
            ClusterMachine update = existingMachine;
            if (update.peerAddresses.empty()) prodigyCollectClusterMachinePeerAddresses(existingMachine, update.peerAddresses);
            bool added = false;
            for (const auto *declared : {&requestedMachine.addresses.privateAddresses, &requestedMachine.addresses.publicAddresses})
              for (const auto& address : *declared)
              {
                IPAddress parsed = {};
                if (!ClusterMachine::parseIPAddressLiteral(address.address, parsed)) { request = {}; return false; }
                const bool present = mothershipDeclaredAddressesMatchTopology({address},
                    declared == &requestedMachine.addresses.privateAddresses ? existingMachine.addresses.privateAddresses : existingMachine.addresses.publicAddresses);
                if (present) continue;
                if (existingMachine.peerAddressMatches(parsed)) {
                  if (failure) failure->assign("adopted address addition changes an existing endpoint"_ctv); request = {}; return false;
                }
                if (!parsed.is6) { if (failure) failure->assign("adopted address addition requires IPv6"_ctv); request = {}; return false; }
                for (const auto& other : topology.machines)
                  if (other.uuid != existingMachine.uuid && other.peerAddressMatches(parsed)) {
                    if (failure) failure->assign("adopted address addition conflicts with another machine"_ctv); request = {}; return false;
                  }
                for (const auto& other : request.adoptedMachines)
                  if (other.uuid != existingMachine.uuid && other.peerAddressMatches(parsed)) {
                    if (failure) failure->assign("adopted address addition conflicts with another machine"_ctv); request = {}; return false;
                  }
                auto& destination = declared == &requestedMachine.addresses.privateAddresses ? update.addresses.privateAddresses : update.addresses.publicAddresses;
                prodigyAppendUniqueClusterMachineAddress(destination, address);
                prodigyAppendUniqueClusterMachinePeerAddress(update.peerAddresses, {address.address, address.cidr, address.gateway});
                added = true;
              }
            if (added) {
              if (requestedMachine.rackUUID != 0) update.rackUUID = requestedMachine.rackUUID;
              request.adoptedMachines.push_back(std::move(update));
              break;
            }
          }
        }
        if (requestedMachine.uuid != 0 &&
            existingMachine.uuid == requestedMachine.uuid &&
            mothershipCanUpdateAdoptedMachineRack(existingMachine, requestedMachine) == false)
        {
          if (failure)
          {
            failure->assign("adopted explicit UUID requires an unchanged known machine"_ctv);
          }
          request = {};
          return false;
        }
        if (requestedMachine.rackUUID != 0 && requestedMachine.rackUUID != existingMachine.rackUUID)
        {
          if (mothershipCanUpdateAdoptedMachineRack(existingMachine, requestedMachine) == false)
          {
            if (failure)
            {
              failure->assign("adopted rack update requires an unchanged known machine"_ctv);
            }
            request = {};
            return false;
          }

          ClusterMachine rackUpdate = existingMachine;
          rackUpdate.rackUUID = requestedMachine.rackUUID;
          request.adoptedMachines.push_back(std::move(rackUpdate));
        }
        break;
      }
    }

    if (alreadyPresent == false)
    {
      request.adoptedMachines.push_back(std::move(requestedMachine));
    }
  }

  return true;
}

static inline bool mothershipBuildDesiredClusterReconcileRequest(
    const MothershipProdigyCluster& controlCluster,
    const MothershipProdigyCluster& desiredCluster,
    const ClusterTopology& topology,
    AddMachines& request,
    bool& changed,
    String *failure = nullptr,
    const ClusterMachine *localMachine = nullptr,
    bool localMachineKnown = false)
{
  request = {};
  changed = false;
  if (failure)
  {
    failure->clear();
  }

  if (mothershipBuildClusterAddMachinesRequest(desiredCluster, topology, request, failure) == false)
  {
    return false;
  }

  if (desiredCluster.deploymentMode == MothershipClusterDeploymentMode::local)
  {
    if (desiredCluster.includeLocalMachine || mothershipClusterIncludesLocalMachine(controlCluster))
    {
      if (localMachine == nullptr)
      {
        if (failure)
        {
          failure->assign("local cluster reconcile requires local machine identity");
        }
        request = {};
        return false;
      }

      if (desiredCluster.includeLocalMachine && localMachineKnown == false)
      {
        // A member needs credentials that only the cluster's Brain can issue,
        // and it installs them over SSH. Installing Prodigy here without them
        // would replace local state and then never join.
        if (failure)
        {
          failure->assign("includeLocalMachine cannot add a machine to a cluster: the machine that runs Mothership is never part of one. List other machines in machines and leave includeLocalMachine false"_ctv);
        }
        request = {};
        return false;
      }
      else if (desiredCluster.includeLocalMachine == false && localMachineKnown)
      {
        request.removedMachines.push_back(*localMachine);
      }
    }

    mothershipAppendRemovedAdoptedClusterMachines(desiredCluster, topology, request, localMachine);
  }
  else
  {
    mothershipAppendRemovedAdoptedClusterMachines(desiredCluster, topology, request);
  }

  // Removal wipes a machine. One that is still declared, at an address the
  // cluster does not have for it, must not be mistaken for one that left. A
  // declared machine with the same key is another one only if it is a member
  // that stays.
  const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(desiredCluster.machines, topology.machines);
  for (const ClusterMachine& removed : request.removedMachines)
  {
    const std::string key = mothershipSSHHostKeyIdentity(removed.ssh.hostPublicKeyOpenSSH);
    for (uint32_t index = 0; index < desiredCluster.machines.size(); ++index)
    {
      const MothershipProdigyClusterMachine& machine = desiredCluster.machines[index];
      const ClusterMachine *member = found[index];
      if (key.empty() || mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH) != key) continue;
      if (member != nullptr && (machine.uuid != 0 || mothershipSSHHostKeyIdentity(member->ssh.hostPublicKeyOpenSSH) == key) &&
          std::none_of(request.removedMachines.begin(), request.removedMachines.end(), [&](const ClusterMachine& other) { return other.sameIdentityAs(*member); })) continue;
      if (failure)
      {
        failure->snprintf<"the machine declared at {} and the member at {}, which would leave the cluster, have the same SSH host key, so they can be one machine that got another address. Declare it at {}, or remove the one before you add the other"_ctv>(
            machine.ssh.address, removed.ssh.address, removed.ssh.address);
      }
      request = {};
      return false;
    }
  }

  // The key of a declared machine can be a newer one than the cluster has. If
  // another declared machine is the member at its address, the member that it
  // was itself looks like one that left.
  for (uint32_t index = 0; index < desiredCluster.machines.size(); ++index)
  {
    if (request.removedMachines.empty()) break;
    if (desiredCluster.machines[index].uuid != 0 || found[index] != nullptr) continue;
    ClusterMachine declared = {};
    mothershipFillAdoptedClusterMachine(desiredCluster.machines[index], declared);
    if (std::none_of(topology.machines.begin(), topology.machines.end(), [&](const ClusterMachine& member) { return mothershipDeclaredMachineIsMember(declared, member, topology.machines); })) continue;
    String leaving = {};
    for (const ClusterMachine& removed : request.removedMachines)
    {
      if (leaving.empty() == false) leaving.append(", "_ctv);
      leaving.append(removed.ssh.address);
    }
    if (failure)
    {
      failure->snprintf<"the member at {} is another machine that you declare too, so the one declared there with a new SSH host key can be a member that would leave the cluster: {}. Declare it at the address of that member, or remove the one before you change the other"_ctv>(
          declared.ssh.address, leaving);
    }
    request = {};
    return false;
  }

  changed = request.adoptedMachines.empty() == false || request.removedMachines.empty() == false;

  return true;
}
