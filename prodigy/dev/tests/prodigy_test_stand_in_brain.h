#pragma once

#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/machine.leave.h>
#include <prodigy/mothership/mothership.fleet.h>
#include <prodigy/version.h>
#include <services/debug.h>

#include <array>
#include <atomic>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// A master Brain on a Unix socket, for tests of the real Mothership binary. It
// answers the requests of the fleet and machine commands as Prodigy does, and
// notes any other in `trouble`.
class StandInBrain {
public:

  std::string path;
  uint128_t clusterUUID = 0;
  std::mutex mutex; // guards everything below
  std::array<uint8_t, 32> fleetPublicKey = {};
  std::array<uint8_t, 32> privateKey = {};
  ProdigyFleetRoster roster;
  std::map<uint16_t, String> applications;
  RoutableSubnetRegistryReport subnets;
  RoutableResourceLeaseReport leases;
  ClusterTopology topology;
  uint64_t version = ProdigyBinaryVersion;
  std::vector<ProdigyMachinesLeave> leaves; // what drainMachines asked
  ProdigyMachineLeaveState leaveState = ProdigyMachineLeaveState::busy;
  uint32_t busyLooks = 0; // so often a leaving machine is not empty yet
  std::vector<std::pair<uint32_t, uint32_t>> changes; // machines added and removed, by request
  uint32_t looks = 0;
  bool peerLinkUp = true;
  std::string trouble;

  explicit StandInBrain(const std::string& path)
      : path(path)
  {
    prodigyTestRequireSocketPathFits(path);
    subnets.success = leases.success = true;
    start();
  }

  ~StandInBrain() { stop(); }

  void start(void)
  {
    struct sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size());
    (void)::unlink(path.c_str());
    listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (::bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 || ::listen(listener, 16) != 0) std::abort();
    stopping = false;
    thread = std::thread([this]() {
      while (!stopping)
      {
        struct pollfd ready = {listener, POLLIN, 0};
        if (::poll(&ready, 1, 50) <= 0) continue;
        const int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) continue;
        while (!stopping && serve(fd)) {}
        ::close(fd);
      }
    });
  }

  void stop(void)
  {
    if (!thread.joinable()) return;
    stopping = true;
    thread.join();
    ::close(listener);
    (void)::unlink(path.c_str());
  }

private:

  int listener = -1;
  std::atomic<bool> stopping = false;
  std::thread thread;
  uint128_t lastMachineUUID = 0xa000;

  bool receive(int fd, uint8_t *data, size_t size)
  {
    while (size > 0)
    {
      struct pollfd ready = {fd, POLLIN, 0};
      if (stopping) return false;
      if (::poll(&ready, 1, 50) == 0) continue;
      const ssize_t got = ::recv(fd, data, size, 0);
      if (got <= 0) return false;
      data += got;
      size -= size_t(got);
    }
    return true;
  }

  template <typename Payload>
  static bool read(Message *message, Payload& payload)
  {
    uint8_t *args = message->args;
    String serialized = {};
    return ProdigyIngressValidation::extractVariableStringView(args, message->terminal(), serialized) && args == message->terminal() &&
           BitseryEngine::deserializeSafe(serialized, payload);
  }

  template <typename Payload>
  static bool answer(int fd, uint16_t topic, Payload& payload)
  {
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, payload);
    Message::construct(frame, MothershipTopic(topic), serialized);
    return ::send(fd, frame.data(), frame.size(), MSG_NOSIGNAL) == ssize_t(frame.size());
  }

  bool serve(int fd)
  {
    uint32_t size = 0;
    if (!receive(fd, reinterpret_cast<uint8_t *>(&size), sizeof(size)) || size < sizeof(Message) || size > (1u << 20)) return false;
    std::vector<uint8_t> frame(size);
    std::memcpy(frame.data(), &size, sizeof(size));
    if (!receive(fd, frame.data() + sizeof(size), size - sizeof(size))) return false;
    Message *message = reinterpret_cast<Message *>(frame.data());
    std::lock_guard guard(mutex);
    switch (MothershipTopic(message->topic))
    {
      case MothershipTopic::credentialExpiryNotices:
        {
          ApiCredentialExpiryNoticePayload notices = {};
          notices.clusterUUID = clusterUUID;
          notices.snapshotComplete = true;
          return answer(fd, message->topic, notices);
        }
      case MothershipTopic::configureFleet:
        {
          ProdigyFleetConfigure request = {}, reply = {};
          if (!read(message, request)) break;
          configure(request, reply);
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullFleetStatus:
        {
          ProdigyFleetStatus request = {}, reply = {};
          if (!read(message, request)) break;
          ++looks;
          if (const ProdigyFleetCluster *own = roster.findUUID(clusterUUID); own != nullptr)
          {
            reply.tag = own->tag;
            reply.state = own->state;
            reply.rosterGeneration = roster.generation;
            reply.advertisingSlice = true;
            reply.advertisingShared = own->state == ProdigyFleetClusterState::serving;
            if (!reply.advertisingShared) reply.sharedReason.assign("not serving"_ctv);
            for (const ProdigyFleetCluster& other : roster.clusters)
              if (other.tag != own->tag)
              {
                ProdigyFleetPeerStatus& peer = reply.peers.emplace_back();
                peer.tag = other.tag;
                peer.linkUp = peerLinkUp;
                peer.lastHeardMs = peerLinkUp ? 20 : 90'000;
                ProdigyFleetReplicationProgress progress = {7, 0, own->tag, other.tag, ProdigyCousinStreamState::streaming, 4096, 90'000};
                reply.progress.push_back(progress);
              }
          }
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullApplicationIDs:
        {
          ProdigyReservedApplications request = {}, reply = {};
          if (!read(message, request)) break;
          prodigyBuildReservedApplications(applications, reply);
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::reserveApplicationID:
        {
          ApplicationIDReserveRequest request = {};
          ApplicationIDReserveResponse reply = {};
          if (!read(message, request)) break;
          uint16_t id = request.requestedApplicationID;
          if (id == 0) id = uint16_t(applications.empty() ? 1 : applications.rbegin()->first + 1);
          applications[id].assign(request.applicationName);
          reply.success = reply.created = true;
          reply.applicationName.assign(request.applicationName);
          reply.applicationID = id;
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::addMachines:
        {
          AddMachines request = {}, reply = {};
          if (!read(message, request)) break;
          changeMachines(request);
          reply.success = reply.hasTopology = true;
          reply.topology = topology;
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullClusterReport:
        {
          ClusterStatusReport report = {};
          MachineStatusReport& master = report.machineReports.emplace_back();
          master.currentMaster = true;
          master.runningProdigyVersion.assign(std::to_string(version).c_str());
          return answer(fd, message->topic, report);
        }
      case MothershipTopic::drainMachines:
        {
          ProdigyMachinesLeave request = {};
          if (!read(message, request) || !prodigyMachinesLeaveRequestValid(request)) break;
          leaves.push_back(request);
          const bool wait = request.action == ProdigyMachineLeaveAction::drain && busyLooks > 0;
          if (wait) --busyLooks;
          for (ProdigyLeavingMachine& machine : request.machines)
          {
            machine.state = wait ? leaveState : ProdigyMachineLeaveState::empty;
            machine.containers = wait ? 2 : 0;
            if (wait) machine.reason.assign("stand-in reason"_ctv);
          }
          request.success = true;
          return answer(fd, message->topic, request);
        }
      case MothershipTopic::pullRoutableSubnets: return answer(fd, message->topic, subnets);
      case MothershipTopic::pullRoutableResourceLeases: return answer(fd, message->topic, leases);
      default: break;
    }
    trouble += "unexpected request " + std::to_string(message->topic) + "\n";
    return false;
  }

  // Takes every listed machine as its own word: nothing is installed.
  void changeMachines(const AddMachines& request)
  {
    if (request.adoptedMachines.empty() && request.removedMachines.empty()) return;
    changes.emplace_back(uint32_t(request.adoptedMachines.size()), uint32_t(request.removedMachines.size()));
    for (const ClusterMachine& leaving : request.removedMachines)
      std::erase_if(topology.machines, [&](const ClusterMachine& machine) { return machine.uuid == leaving.uuid; });
    for (const ClusterMachine& arriving : request.adoptedMachines)
    {
      topology.machines.push_back(arriving);
      if (arriving.uuid == 0) topology.machines.back().uuid = ++lastMachineUUID;
    }
    ++topology.version;
  }

  void configure(const ProdigyFleetConfigure& request, ProdigyFleetConfigure& reply)
  {
    if (request.roster.bytes.empty())
    {
      roster = {};
      reply.success = true;
      return;
    }
    if (prodigyManagementNonZero(request.clusterPrivateKey.data(), 32))
    {
      fleetPublicKey = request.fleetPublicKey;
      privateKey = request.clusterPrivateKey;
    }
    ProdigyFleetRoster next = {};
    std::array<uint8_t, 32> publicKey = {};
    if (!prodigyVerifyFleetRoster(request.roster, fleetPublicKey, next, &reply.failure)) return;
    const ProdigyFleetCluster *own = next.findUUID(clusterUUID);
    if (own == nullptr || !prodigyManagementPublicFromPrivate(privateKey.data(), publicKey.data()) || own->publicKey != publicKey)
    {
      reply.failure.assign("the key is not this cluster's"_ctv);
      return;
    }
    roster = next;
    reply.success = true;
    reply.appliedGeneration = next.generation;
  }
};
