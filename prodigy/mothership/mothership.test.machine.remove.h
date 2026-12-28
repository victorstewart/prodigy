#pragma once

#include <sys/stat.h>

#include <cerrno>
#include <cstdint>
#include <string_view>

#include <prodigy/mothership/mothership.cluster.test.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/mothership/mothership.machine.leave.h>
#include <prodigy/mothership/mothership.virtual.datacenter.h>
#include <prodigy/mothership/mothership.virtual.datacenter.recovery.h>
#include <prodigy/persistent.state.h>
#include <prodigy/types.h>

// `removeTestClusterMachine CLUSTER MACHINE_UUID [--wait=seconds]` takes one machine out of a
// live test cluster: the Brain removes it as it would on a real cluster, then
// the provider ends the fake machine and Mothership stores what is left.

static inline bool mothershipParseTestMachineRemovalOptions(int argc, char *argv[], MothershipMachineLeaveOptions& options)
{
  if (!mothershipParseMachineLeaveOptions(argc, argv, options)) return false;
  if (argc == 0) options.mode = MothershipMachineLeaveMode::now;
  return argc == 0 || options.mode == MothershipMachineLeaveMode::whenEmpty;
}

struct MothershipTestMachineSlot {
  uint32_t index = 0;
  uint128_t uuid = 0;
  // The provider has already ended this machine.
  bool ended = false;
};

// Refuses what the removal does not support, before anything is sent.
static inline bool mothershipTestMachineRemovalAllowed(const MothershipProdigyCluster& cluster, uint128_t machineUUID, String& failure)
{
  if (cluster.deploymentMode != MothershipClusterDeploymentMode::test)
  {
    failure.assign("removeTestClusterMachine requires deploymentMode=test"_ctv);
    return false;
  }
  if (cluster.test.spareMachineCount != 0)
  {
    failure.assign("removeTestClusterMachine does not support a cluster with an SSH spare"_ctv);
    return false;
  }
  for (const auto& binding : cluster.test.fakePublicIngressBindings)
  {
    if (binding.machineUUID != machineUUID) continue;
    failure.assign("a public ingress binding routes to this machine; clear it with configureTestClusterPublicIngressSource first"_ctv);
    return false;
  }
  return true;
}

// Finds the one machine that the provider's own records give this UUID: its
// identity record while it exists, its receipt once it has ended. The receipt
// comes first, so a machine never drops out in between.
static inline bool mothershipFindTestMachineSlot(const String& workspaceRoot, uint128_t clusterUUID, uint128_t machineUUID,
                                                 MothershipTestMachineSlot& slot, String& failure)
{
  slot = {};
  uint32_t matches = 0;
  auto present = [](const String& path) -> bool {
    String ownedPath = path;
    struct stat status = {};
    return ::lstat(ownedPath.c_str(), &status) == 0 || errno != ENOENT;
  };
  for (uint32_t index = 1; index <= mothershipVirtualDatacenterMachineSlotsMax; ++index)
  {
    String identityPath = {}, receiptPath = {}, text = {};
    identityPath.snprintf<"{}/transport-tls/{itoa}.json"_ctv>(workspaceRoot, uint64_t(index));
    receiptPath.snprintf<"{}/removed-machine-{itoa}"_ctv>(workspaceRoot, uint64_t(index));
    uint128_t uuid = 0;
    bool ended = false;
    // The identity is read first: the provider writes the receipt before it
    // deletes the identity, so one of the two reads always finds the machine.
    const bool identified = mothershipVDCRead(identityPath, text, 1024 * 1024);
    if (String receipt = {}; mothershipVDCRead(receiptPath, receipt, 64))
    {
      std::string_view value(reinterpret_cast<const char *>(receipt.data()), receipt.size());
      while (value.empty() == false && value.back() == '\n') value.remove_suffix(1);
      String canonical = {};
      canonical.assign(value.data(), value.size());
      if (prodigyParseCanonicalHex128(canonical, uuid) == false)
      {
        failure.snprintf<"the removal receipt of test machine {itoa} is unreadable"_ctv>(uint64_t(index));
        return false;
      }
      ended = true;
    }
    else if (identified)
    {
      ProdigyPersistentLocalBrainState local = {};
      if (parseProdigyPersistentLocalBrainStateJSON(text, local) == false || local.ownerClusterUUID != clusterUUID)
      {
        failure.snprintf<"the identity record of test machine {itoa} is unreadable or belongs to another cluster"_ctv>(uint64_t(index));
        return false;
      }
      uuid = local.uuid;
    }
    else
    {
      if (present(identityPath) || present(receiptPath))
      {
        failure.snprintf<"the records of test machine {itoa} are unreadable"_ctv>(uint64_t(index));
        return false;
      }
      continue;
    }
    if (uuid != machineUUID) continue;
    ++matches;
    slot.index = index;
    slot.uuid = uuid;
    slot.ended = ended;
  }
  if (matches == 1) return true;
  slot = {};
  if (matches == 0) failure.assign("no machine of this test cluster has that UUID"_ctv);
  else failure.assign("several test machines claim that UUID"_ctv);
  return false;
}

// A provider that an older Mothership started ignores the request to end a
// machine, so the cluster must not lose the machine first.
static inline bool mothershipVirtualDatacenterRemovesMachines(const String& workspaceRoot)
{
  String path = {}, manifest = {};
  mothershipVirtualDatacenterPath(workspaceRoot, "test-cluster-manifest.json", path);
  return mothershipVDCRead(path, manifest, 1024 * 1024) &&
      std::string_view(reinterpret_cast<const char *>(manifest.data()), manifest.size()).find("\"machineRemoval\":1,") != std::string_view::npos;
}

// How many machine numbers a cluster's virtual datacenter has handed out. A
// removed machine keeps its number, so the ones behind it stay addressable
// after machineCount shrinks.
static inline uint32_t mothershipVirtualDatacenterMachineSlots(const MothershipProdigyCluster& cluster)
{
  uint32_t slots = 0;
  String path = {}, runtime = {};
  mothershipVirtualDatacenterPath(cluster.test.workspaceRoot, mothershipVirtualDatacenterRuntimeFilename, path);
  if (mothershipVDCRead(path, runtime))
    for (uint64_t index = 0; index < runtime.size(); ++index) slots += runtime[index] == '\n' ? 1 : 0;
  if (slots > mothershipVirtualDatacenterMachineSlotsMax) slots = 0;
  return slots > cluster.test.machineCount ? slots : cluster.test.machineCount;
}

class MothershipTestMachineRemovalHooks {
public:

  virtual ~MothershipTestMachineRemovalHooks() = default;

  virtual bool findSlot(uint128_t machineUUID, MothershipTestMachineSlot& slot, String& failure) = 0;
  virtual bool readTopology(ClusterTopology& topology, String& failure) = 0;
  virtual bool emptyMember(const ClusterMachine& member, const ClusterTopology& topology, String& failure) = 0;
  // The ordinary removal request, repeated after a master hand-over.
  virtual bool removeMember(const ClusterMachine& member, ClusterTopology& topology, String& failure) = 0;
  virtual bool endMachine(const MothershipTestMachineSlot& slot, String& failure) = 0;
  virtual bool store(const ClusterTopology& topology, String& failure) = 0;
};

// Each step looks at what is already done, so the same command finishes a
// removal that was interrupted anywhere. The fake machine ends only once the
// Brain's durable topology no longer lists it.
static inline bool mothershipRemoveTestClusterMachine(uint128_t machineUUID, MothershipMachineLeaveMode mode,
                                                      MothershipTestMachineRemovalHooks& hooks,
                                                      MothershipTestMachineSlot& slot, ClusterTopology& topology, String& failure)
{
  auto findMember = [&]() -> const ClusterMachine * {
    for (const ClusterMachine& machine : topology.machines)
      if (machine.uuid == machineUUID) return &machine;
    return nullptr;
  };

  if (hooks.findSlot(machineUUID, slot, failure) == false || hooks.readTopology(topology, failure) == false) return false;
  if (const ClusterMachine *found = findMember(); found != nullptr)
  {
    if (found->rackUUID != slot.index)
    {
      failure.assign("the cluster and the virtual datacenter disagree about which machine has that UUID"_ctv);
      return false;
    }
    const ClusterMachine member = *found;
    if (mode == MothershipMachineLeaveMode::whenEmpty && !hooks.emptyMember(member, topology, failure)) return false;
    if (hooks.removeMember(member, topology, failure) == false)
    {
      // The answer can be lost after the Brain changed its topology. Only the
      // topology tells whether that happened.
      String readFailure = {};
      if (hooks.readTopology(topology, readFailure) == false)
      {
        failure.append("; no Brain reported the topology afterwards, so the machine may have left the cluster. Repeat the command once a Brain answers: "_ctv);
        failure.append(readFailure);
        return false;
      }
      if (findMember() != nullptr) return false;
      basics_log("machine removal took effect although its request failed: %s\n", failure.c_str());
    }
    if (findMember() != nullptr)
    {
      failure.assign("the cluster answered the removal but still lists the machine"_ctv);
      return false;
    }
  }
  if (topology.machines.empty())
  {
    failure.assign("the cluster reported no machines"_ctv);
    return false;
  }
  if (slot.ended == false && hooks.endMachine(slot, failure) == false)
  {
    failure.append("; the machine has left the cluster, repeat the command to end it"_ctv);
    return false;
  }
  slot.ended = true;
  if (hooks.store(topology, failure) == false) return false;
  failure.clear();
  return true;
}
