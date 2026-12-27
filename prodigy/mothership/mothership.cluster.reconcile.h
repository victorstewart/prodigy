#pragma once

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <prodigy/mothership/mothership.cluster.types.h>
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

// Whether this is one of the host keys that this machine's SSH server proves.
// A key file can end with a comment, so only its type and key count.
static inline bool mothershipIsOwnSSHHostKey(const String& hostPublicKey, const std::filesystem::path& directory)
{
  const auto identity = [](const std::string& line) {
    const size_t type = line.find(' ');
    return type == std::string::npos ? std::string() : line.substr(0, line.find_first_of(" \t\r\n", type + 1));
  };
  const std::string expected = identity(std::string(reinterpret_cast<const char *>(hostPublicKey.data()), hostPublicKey.size()));
  std::error_code error;
  for (std::filesystem::directory_iterator entry(directory, error), end; !expected.empty() && !error && entry != end; entry.increment(error))
  {
    const std::string name = entry->path().filename().string();
    std::string line;
    if (name.starts_with("ssh_host_") && name.ends_with("_key.pub") && std::getline(std::ifstream(entry->path()), line) && identity(line) == expected) return true;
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

// Refuses to make the machine that runs Mothership a member. Machines that
// are in `current` already may stay.
static inline bool mothershipRefuseOwnMachine(const Vector<MothershipProdigyClusterMachine>& machines,
                                              const Vector<MothershipProdigyClusterMachine>& current, String *failure = nullptr)
{
  for (const MothershipProdigyClusterMachine& machine : machines)
  {
    if (std::any_of(current.begin(), current.end(), [&](const auto& known) { return known.ssh.address.equals(machine.ssh.address) && known.ssh.port == machine.ssh.port; })) continue;
    if (mothershipSSHReachesThisMachine(machine.ssh) == false) continue;
    if (failure) failure->snprintf<"{} is the machine that runs Mothership, which cannot be part of a cluster; list other machines"_ctv>(machine.ssh.address);
    return false;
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
          return filled.sameIdentityAs(machine);
        })) continue;
    member = machine;
    ++found;
  }
  if (found == 1) return true;
  member = {};
  return false;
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

static inline bool mothershipClusterWantsAdoptedMachine(
    const MothershipProdigyCluster& cluster,
    const ClusterMachine& existingMachine,
    const ClusterMachine *localMachine = nullptr)
{
  if (localMachine != nullptr && existingMachine.sameIdentityAs(*localMachine))
  {
    return mothershipClusterIncludesLocalMachine(cluster);
  }

  for (const MothershipProdigyClusterMachine& desiredMachine : cluster.machines)
  {
    ClusterMachine requestedMachine = {};
    mothershipFillAdoptedClusterMachine(desiredMachine, requestedMachine);
    if (existingMachine.sameIdentityAs(requestedMachine))
    {
      return true;
    }
  }

  return false;
}

static inline void mothershipAppendRemovedAdoptedClusterMachines(
    const MothershipProdigyCluster& cluster,
    const ClusterTopology& topology,
    AddMachines& request,
    const ClusterMachine *localMachine = nullptr)
{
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

    if (mothershipClusterWantsAdoptedMachine(cluster, existingMachine, localMachine))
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

  for (const MothershipProdigyClusterMachine& desiredMachine : cluster.machines)
  {
    ClusterMachine requestedMachine = {};
    mothershipFillAdoptedClusterMachine(desiredMachine, requestedMachine);
    if (requestedMachine.uuid != 0 &&
        (std::count_if(topology.machines.begin(), topology.machines.end(),
            [&](const auto& machine) { return machine.uuid == requestedMachine.uuid; }) > 1 ||
         std::count_if(cluster.machines.begin(), cluster.machines.end(),
            [&](const auto& machine) { return machine.uuid == requestedMachine.uuid; }) > 1)) {
      if (failure) failure->assign("adopted machine UUID is ambiguous"_ctv); request = {}; return false;
    }

    bool alreadyPresent = false;
    for (const ClusterMachine& existingMachine : topology.machines)
    {
      if (existingMachine.sameIdentityAs(requestedMachine))
      {
        alreadyPresent = true;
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

  changed = request.adoptedMachines.empty() == false || request.removedMachines.empty() == false;

  return true;
}
