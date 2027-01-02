#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.remove.h>
#include <prodigy/mothership/mothership.additional.ingress.retire.h>
#include <prodigy/mothership/mothership.machine.resize.h>
#include <prodigy/additional.ingress.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static MothershipProdigyClusterMachine makeAdoptedMachine(const String& sshAddress, bool isBrain, ClusterMachineBacking backing = ClusterMachineBacking::owned)
{
  MothershipProdigyClusterMachine machine = {};
  machine.source = MothershipClusterMachineSource::adopted;
  machine.backing = backing;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = (backing == ClusterMachineBacking::cloud) ? MachineLifetime::reserved : MachineLifetime::owned;
  machine.isBrain = isBrain;
  machine.ssh.address = sshAddress;
  machine.ssh.port = 22;
  machine.ssh.user = "root"_ctv;
  machine.ssh.privateKeyPath = "/root/.ssh/test"_ctv;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, sshAddress);
  if (backing == ClusterMachineBacking::cloud)
  {
    machine.cloud.schema = "vm"_ctv;
    machine.cloud.cloudID = sshAddress;
    machine.cloud.providerMachineType = "provider-type"_ctv;
  }
  return machine;
}

static ClusterMachine makeTopologyMachine(const String& sshAddress, ClusterMachineSource source, ClusterMachineBacking backing)
{
  ClusterMachine machine = {};
  machine.source = source;
  machine.backing = backing;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = (backing == ClusterMachineBacking::cloud) ? MachineLifetime::reserved : MachineLifetime::owned;
  machine.isBrain = true;
  machine.ssh.address = sshAddress;
  machine.ssh.port = 22;
  machine.ssh.user = "root"_ctv;
  machine.ssh.privateKeyPath = "/root/.ssh/test"_ctv;
  prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, sshAddress);
  if (backing == ClusterMachineBacking::cloud)
  {
    machine.cloud.schema = "vm"_ctv;
    machine.cloud.cloudID = sshAddress;
    machine.cloud.providerMachineType = "provider-type"_ctv;
  }
  return machine;
}

class FakeRemoveHooks final : public MothershipClusterRemoveHooks {
public:

  bool failDNSCleanup = false;
  bool failAdoptedWipe = false;
  bool failAdoptedTagCleanup = false;
  uint32_t dnsRecordsToRemove = 0;

  uint32_t removeDNSCalls = 0;
  uint32_t stopTestClusterCalls = 0;
  uint32_t stopLocalCalls = 0;
  uint32_t stopAdoptedCalls = 0;
  uint32_t clearAdoptedProviderTagsCalls = 0;
  uint32_t destroyCreatedCalls = 0;

  Vector<String> stoppedAdoptedSSHAddresses = {};
  Vector<String> clearedAdoptedProviderCloudIDs = {};
  Vector<String> destroyedCreatedCloudIDs = {};
  Vector<String> callOrder = {};

  // Recorded apart from callOrder so the existing orderings stay as written.
  uint32_t liveTopologyReads = 0;
  bool readLiveTopologyBeforeAnyTeardown = false;
  bool failLiveTopologyRead = false;
  bool hasLiveTopology = false;
  ClusterTopology liveTopology = {};

  FreezeProvisioning frozen = {};
  uint32_t freezes = 0, thaws = 0;
  bool failFreeze = false, failThaw = false, failCommit = false, lostCommit = false;
  // The master answered and refused, rather than never answering.
  bool refuseFreeze = false;
  MothershipProdigyCluster checkpoint = {};

  bool provisioning(const MothershipProdigyCluster& cluster, uint8_t action, FreezeProvisioning& report, String& failure) override
  {
    if (action == FreezeProvisioning::unfreeze)
    {
      ++thaws;
      if (failThaw) failure.assign("thaw failed"_ctv);
      return !failThaw;
    }
    ++freezes;
    if (refuseFreeze)
    {
      report.failure.assign("freeze refused"_ctv);
      failure.assign(report.failure);
      return false;
    }
    if (failFreeze || !callOrder.empty()) { failure.assign("freeze failed"_ctv); return false; }
    report = frozen;
    if (!report.hasTopology) report.topology = cluster.topology;
    return true;
  }

  bool commitFrozenRemoval(const MothershipProdigyCluster& cluster, const Vector<String>& ids, bool& uncertain, String *failure) override
  {
    uncertain = lostCommit;
    if (lostCommit || failCommit || stopAdoptedCalls || destroyCreatedCalls)
    {
      if (failure) failure->assign("commit failed"_ctv);
      return false;
    }
    checkpoint = cluster;
    checkpoint.removalCommitted = true;
    checkpoint.removalCloudIDs = ids;
    return true;
  }

  bool readLiveClusterTopology(const MothershipProdigyCluster& cluster, ClusterTopology& topology, String *failure = nullptr) override
  {
    liveTopologyReads += 1;
    readLiveTopologyBeforeAnyTeardown = callOrder.empty();
    if (failLiveTopologyRead)
    {
      if (failure) failure->assign("brain unreachable"_ctv);
      return false;
    }
    topology = hasLiveTopology ? liveTopology : cluster.topology;
    if (failure) failure->clear();
    return true;
  }

  Vector<DistributableExternalSubnet> subnets = {};
  uint32_t subnetReads = 0;
  bool failSubnetRead = false, failRelease = false;
  bool readSubnetsBeforeAnyTeardown = false;
  Vector<String> releasedAllocations = {};

  bool readRoutableSubnets(const MothershipProdigyCluster& cluster, Vector<DistributableExternalSubnet>& result, String *failure = nullptr) override
  {
    (void)cluster;
    subnetReads += 1;
    readSubnetsBeforeAnyTeardown = callOrder.empty() && fullOrder.empty();
    if (failSubnetRead)
    {
      if (failure) failure->assign("subnets unreadable"_ctv);
      return false;
    }
    result = subnets;
    return true;
  }

  bool releaseElasticPrefix(const MothershipProdigyCluster& cluster, const DistributableExternalSubnet& prefix, String *failure = nullptr) override
  {
    (void)cluster;
    fullOrder.push_back("release"_ctv);
    if (failRelease)
    {
      if (failure) failure->assign("address in use"_ctv);
      return false;
    }
    releasedAllocations.push_back(prefix.providerAllocationID);
    return true;
  }

  String unreachableAddress = {};

  // Machines each destroy call's cluster tag sweep finds beyond the named
  // ones, by call; past the end, 0, or sweepAlwaysFinds when set.
  Vector<uint32_t> sweepFindsByCall = {};
  uint32_t sweepAlwaysFinds = 0;
  bool failList = false;
  bool alreadyShuttingDown = false;
  uint128_t sweptUUID = 0;
  Vector<uint32_t> namedMachinesByCall = {};

  bool removeDNSBindings(const MothershipProdigyCluster& cluster, uint32_t& removed, String *failure = nullptr) override
  {
    (void)cluster;
    removeDNSCalls += 1;
    callOrder.push_back("dns"_ctv);
    if (failDNSCleanup)
    {
      if (failure)
      {
        failure->assign("dns cleanup failed"_ctv);
      }
      return false;
    }

    removed = dnsRecordsToRemove;
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool stopTestCluster(const MothershipProdigyCluster& cluster, String *failure = nullptr) override
  {
    (void)cluster;
    stopTestClusterCalls += 1;
    callOrder.push_back("test"_ctv);
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool stopAndWipeLocalMachine(const MothershipProdigyCluster& cluster, String *failure = nullptr) override
  {
    (void)cluster;
    stopLocalCalls += 1;
    callOrder.push_back("local"_ctv);
    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool stopAndWipeAdoptedMachine(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) override
  {
    (void)cluster;
    stopAdoptedCalls += 1;
    stoppedAdoptedSSHAddresses.push_back(machine.ssh.address);
    callOrder.push_back("adopted"_ctv);
    fullOrder.push_back("wipe"_ctv);
    if (failAdoptedWipe || (unreachableAddress.size() > 0 && machine.ssh.address.equals(unreachableAddress)))
    {
      if (failure)
      {
        failure->assign("adopted wipe failed"_ctv);
      }
      return false;
    }

    if (failure)
    {
      failure->clear();
    }
    return true;
  }

  bool clearReleasedAdoptedMachineProviderTags(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) override
  {
    (void)cluster;
    clearAdoptedProviderTagsCalls += 1;
    clearedAdoptedProviderCloudIDs.push_back(machine.cloud.cloudID);
    callOrder.push_back("clear-provider-tags"_ctv);
    if (failAdoptedTagCleanup)
    {
      if (failure) failure->assign("adopted provider tag cleanup failed"_ctv);
      return false;
    }
    if (failure) failure->clear();
    return true;
  }

  // Every stop, wipe and destroy in order, apart from callOrder so the
  // existing orderings stay as written.
  Vector<String> fullOrder = {};
  Vector<String> stoppedSSHAddresses = {};
  Vector<String> unreachableSSHAddresses = {};
  Vector<bool> sweepRequestedByCall = {};
  Vector<Vector<String>> sweepExclusionsByCall = {};

  Vector<uint32_t> waitsBeforeSweep = {};
  // The next destroy calls that fail.
  uint32_t failDestroyCalls = 0;

  void waitBeforeNextSweep(uint32_t milliseconds) override
  {
    waitsBeforeSweep.push_back(milliseconds);
    fullOrder.push_back("wait"_ctv);
  }

  bool stopProdigyOnMachine(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) override
  {
    (void)cluster;
    fullOrder.push_back("stop"_ctv);
    for (const String& unreachable : unreachableSSHAddresses)
    {
      if (unreachable.equals(machine.ssh.address))
      {
        if (failure) failure->assign("ssh unreachable"_ctv);
        return false;
      }
    }
    stoppedSSHAddresses.push_back(machine.ssh.address);
    if (failure) failure->clear();
    return true;
  }

  bool destroyCreatedCloudMachines(const MothershipProdigyCluster& cluster, const Vector<ClusterMachine>& machines,
                                   bool sweepClusterTag, const Vector<String>& skipCloudIDs, uint32_t& destroyed, String *failure = nullptr, bool *foundMachine = nullptr) override
  {
    sweptUUID = cluster.clusterUUID;
    namedMachinesByCall.push_back(uint32_t(machines.size()));
    sweepRequestedByCall.push_back(sweepClusterTag);
    sweepExclusionsByCall.push_back(skipCloudIDs);
    fullOrder.push_back("destroy"_ctv);
    if (foundMachine && alreadyShuttingDown && !destroyCreatedCalls) *foundMachine = true;
    if (failList)
    {
      ++destroyCreatedCalls;
      if (failure) failure->assign("provider list failed"_ctv);
      return false;
    }
    if (failDestroyCalls > 0)
    {
      if (foundMachine) *foundMachine = true;
      failDestroyCalls -= 1;
      destroyCreatedCalls += 1;
      if (failure) failure->assign("provider destroy failed"_ctv);
      return false;
    }
    uint32_t swept = destroyCreatedCalls < sweepFindsByCall.size() ? sweepFindsByCall[destroyCreatedCalls] : sweepAlwaysFinds;
    if (sweepClusterTag == false) swept = 0;
    if (foundMachine && swept) *foundMachine = true;
    destroyCreatedCalls += 1;
    callOrder.push_back("destroy"_ctv);
    destroyed = uint32_t(machines.size()) + swept;
    for (const ClusterMachine& machine : machines)
    {
      destroyedCreatedCloudIDs.push_back(machine.cloud.cloudID);
    }
    if (failure)
    {
      failure->clear();
    }
    return true;
  }
};

class FakeOfflineDNSRecoveryHooks final : public MothershipOfflineDNSRecoveryHooks {
public:
  uint32_t failPrepareCall = 0;
  uint32_t prepareCalls = 0;
  bool failExport = false;
  bool failDNS = false;
  uint32_t failWipeCall = 0;
  uint32_t wipeCalls = 0;
  MothershipOfflineDNSCleanupInventory inventory = {};
  Vector<MothershipOfflineDNSCleanupInventory> inventories = {};
  uint32_t exportCalls = 0;
  Vector<String> callOrder = {};
  bool prepare(const MothershipProdigyClusterMachine&, String *failure) override { callOrder.push_back("prepare"_ctv); if (++prepareCalls == failPrepareCall) { if (failure) failure->assign("prepare failed"_ctv); return false; } if (failure) failure->clear(); return true; }
  bool quiesce(const MothershipProdigyClusterMachine&, String *failure) override { callOrder.push_back("quiesce"_ctv); if (failure) failure->clear(); return true; }
  bool exportInventory(const MothershipProdigyClusterMachine&, MothershipOfflineDNSCleanupInventory& result, String *failure) override { callOrder.push_back("export"_ctv); if (failExport) { if (failure) failure->assign("export failed"_ctv); return false; } result = inventories.empty() ? inventory : inventories[exportCalls < inventories.size() ? exportCalls : inventories.size() - 1]; exportCalls += 1; if (failure) failure->clear(); return true; }
  bool removeDNS(const MothershipOfflineDNSCleanupInventory&, uint32_t& removed, String *failure) override { callOrder.push_back("dns"_ctv); if (failDNS) { if (failure) failure->assign("dns failed"_ctv); return false; } removed = 1; if (failure) failure->clear(); return true; }
  bool wipe(const MothershipProdigyClusterMachine&, String *failure) override { callOrder.push_back("wipe"_ctv); if (++wipeCalls == failWipeCall) { if (failure) failure->assign("wipe failed"_ctv); return false; } if (failure) failure->clear(); return true; }
};

static bool writeOfflinePublicRecoveryState(const String& statePath, const ProdigyPersistentBrainSnapshot& snapshot, const ProdigyPersistentLocalBrainState *localState, String& failure)
{
  TidesDB db(statePath);
  ProdigyPersistentStoredBrainSnapshot storedSnapshot = {};
  storedSnapshot.state = snapshot;
  String serialized = {};
  BitseryEngine::serialize(serialized, storedSnapshot);
  if (db.write("brain", "snapshot", serialized, &failure) == false) return false;
  if (localState == nullptr) return true;
  ProdigyPersistentStoredLocalBrainState storedLocal = {};
  storedLocal.state = *localState;
  serialized.clear();
  BitseryEngine::serialize(serialized, storedLocal);
  return db.write("brain", "local_brain_state", serialized, &failure);
}

static bool cleanupOfflinePublicRecoveryState(const String& statePath)
{
  std::error_code error = {};
  std::filesystem::remove_all(std::string(reinterpret_cast<const char *>(statePath.data()), statePath.size()), error);
  return !error;
}

static bool equalStrings(const Vector<String>& values, std::initializer_list<const char *> expected)
{
  if (values.size() != expected.size())
  {
    return false;
  }

  uint32_t index = 0;
  for (const char *item : expected)
  {
    String expectedValue = {};
    expectedValue.assign(item);
    if (values[index] != expectedValue)
    {
      return false;
    }

    index += 1;
  }

  return true;
}

static bool stringContains(const String& haystack, const char *needle)
{
  String haystackText = {};
  haystackText.assign(haystack);
  return std::strstr(haystackText.c_str(), needle) != nullptr;
}

static std::string shellQuote(const std::string& value)
{
  std::string quoted = "'";
  for (char c : value)
  {
    if (c == '\'') quoted += "'\\''";
    else quoted += c;
  }
  return quoted + "'";
}

// Wraps a shell command line that runs a generated removal or cleanup script.
// The script's literal host paths are rewritten into the fixture, but a path
// it builds at run time is not. So the command runs in a private mount
// namespace where every mount except the fixture root is remounted read-only,
// and the namespace refuses to start the command unless the host paths the
// scripts name (/, /containers, /run, /var/lib, /etc, /tmp) are read-only
// there. A missed rewrite then fails with EROFS instead of changing the host.
static std::string removalSandboxCommand(const std::string& writableRoot, const std::string& commandLine)
{
  static const char *prelude = R"SH(set -eu
writable=$1
mount --bind "$writable" "$writable"
findmnt -rn -o TARGET | while IFS= read -r target; do
  case "$target" in "$writable"|"$writable"/*) continue;; esac
  mount -o remount,bind,ro "$target" 2>/dev/null || :
done
for host_path in / /containers /run /var/lib /etc /tmp; do
  [ -e "$host_path" ] || continue
  if [ -w "$host_path" ]; then echo "removal sandbox: $host_path is still writable" >&2; exit 125; fi
done
[ -w "$writable" ] || { echo 'removal sandbox: fixture root is not writable' >&2; exit 125; }
exec /bin/sh -c "$2"
)SH";
  const std::string user = ::geteuid() == 0 ? "" : " --user --map-root-user";
  return "unshare --mount --propagation private" + user + " -- /bin/sh -c " + shellQuote(prelude) +
         " prodigy-removal-sandbox " + shellQuote(writableRoot) + " " + shellQuote(commandLine);
}

static void replaceAll(std::string& value, const std::string& from, const std::string& to)
{
  size_t offset = 0;
  while ((offset = value.find(from, offset)) != std::string::npos)
  {
    value.replace(offset, from.size(), to);
    offset += to.size();
  }
}

static bool runStorageCleanupScript(const String& rendered, const char *scenario, bool expectSuccess, bool expectUnmount, bool expectWipe, bool expectContainerKill = false, bool expectNativeCleanup = false, int expectedUnmountCalls = -1)
{
  std::string templatePathPath = prodigyTestScratchTemplate("prodigy-remove-unit-XXXXXX"); char *templatePath = templatePathPath.data();
  char *rootPath = ::mkdtemp(templatePath);
  if (rootPath == nullptr) return false;
  std::string root(rootPath);
  std::string fake = root + "/fake";
  std::string state = root + "/state";
  std::string containers = root + "/containers";
  std::string cgroups = root + "/cgroups";
  std::string run = root + "/run";
  std::string proc = root + "/proc";
  const bool nativeScenario = std::string(scenario) == "native" || std::string(scenario) == "nativebusy" || std::string(scenario) == "nativeabsentruntime";
  ::mkdir(fake.c_str(), 0700); ::mkdir(state.c_str(), 0700); ::mkdir((state + "/fdinfo").c_str(), 0700); ::mkdir(containers.c_str(), 0700); ::mkdir(cgroups.c_str(), 0700); ::mkdir(run.c_str(), 0700); ::mkdir(proc.c_str(), 0700);
  if (std::string(scenario) != "external" && !nativeScenario) std::ofstream(state + "/containers.btrfs.loop").put('x');
  auto write = [&](const char *name, const char *body) { std::ofstream file(fake + "/" + name); file << "#!/bin/sh\n" << body; file.close(); ::chmod((fake + "/" + name).c_str(), 0700); };
  std::filesystem::create_symlink("/usr/bin/awk", fake + "/awk");
  write("systemctl", R"SH(case "$*" in
  *LoadState*) echo loaded;;
  *ActiveState*) { [ "$MOCK_SCENARIO" = stoppedfailed ] || [ "$MOCK_SCENARIO" = failedrunning ]; } && echo failed || echo inactive;;
  *MainPID*) [ "$MOCK_SCENARIO" = failedrunning ] && echo 935 || echo 0;;
  *stop*) echo stop >>"$MOCK_ROOT/log"; [ "$MOCK_SCENARIO" = stopfail ] && exit 1;;
esac
exit 0
)SH");
  write("mountpoint", "[ \"$2\" = \"$MOCK_CONTAINERS\" ] && [ -f \"$MOCK_ROOT/mounted\" ]\n");
  write("findmnt", R"SH(case "$*" in
  *FSTYPE*) echo btrfs;;
  *--target*) case "$MOCK_SCENARIO" in external) echo /dev/sda;; native|nativebusy|nativeabsentruntime) echo /dev/vda3;; *) echo /dev/loop7;; esac;;
  *) echo /dev/sda; [ "$MOCK_SCENARIO" = elsewhere ] && echo /dev/loop7;;
esac
exit 0
)SH");
  write("btrfs", R"SH(case "$*" in
  *"subvolume list"*) case "$MOCK_SCENARIO" in native|nativeabsentruntime) echo "ID 9 gen 1 top level 5 path containers/child"; echo "ID 10 gen 1 top level 5 path containers/child/nested";; esac;;
  *"subvolume delete"*) echo "btrfs-delete $*" >>"$MOCK_ROOT/log";;
esac
exit 0
)SH");
  write("losetup", R"SH(if [ "$1" = -j ]; then
  [ "$MOCK_SCENARIO" = lookupfail ] && exit 1;
  [ "$MOCK_SCENARIO" = ambiguous ] && exit 0;
  [ "$MOCK_SCENARIO" = lostassociation ] && [ -f "$MOCK_ROOT/umount-count" ] && exit 0;
  [ "$MOCK_SCENARIO" = loopchange ] && [ -f "$MOCK_ROOT/umount-count" ] && { echo /dev/loop8; exit 0; };
  [ -f "$MOCK_ROOT/associated" ] && echo /dev/loop7;
else
  echo detach >>"$MOCK_ROOT/log";
  /bin/rm -f "$MOCK_ROOT/associated";
fi
exit 0
)SH");
  write("umount", R"SH(echo umount >>"$MOCK_ROOT/log";
count=0; [ -f "$MOCK_ROOT/umount-count" ] && count=$(cat "$MOCK_ROOT/umount-count"); count=$((count + 1)); echo "$count" >"$MOCK_ROOT/umount-count";
[ "$MOCK_SCENARIO" = umountfail ] && exit 1;
[ "$MOCK_SCENARIO" = persistentbusy ] && exit 1;
[ "$MOCK_SCENARIO" = transientbusy ] && [ "$count" = 1 ] && exit 1;
[ "$MOCK_SCENARIO" = loopchange ] && exit 1;
[ "$MOCK_SCENARIO" = ownerchange ] && { : >"$MOCK_ROOT/owner-changed"; printf '43 1 0:3 / %s rw - ext4 /dev/vda2 rw\n' "$MOCK_CONTAINERS" >"$MOCK_PROC/mountinfo"; printf 'mnt_id:\t43\n' >"$MOCK_ROOT/state/fdinfo/9"; exit 1; };
[ "$MOCK_SCENARIO" = lostassociation ] && {
  /bin/rm -f "$MOCK_ROOT/mounted";
  printf '42 1 0:2 / /elsewhere rw - btrfs /dev/loop7 rw\n' >"$MOCK_PROC/mountinfo";
  exit 1;
};
[ "$MOCK_SCENARIO" = goneafterbusy ] && { /bin/rm -f "$MOCK_ROOT/mounted"; printf '1 0 0:1 / / rw - ext4 /dev/root rw\n' >"$MOCK_PROC/mountinfo"; exit 1; };
/bin/rm -f "$MOCK_ROOT/mounted";
[ "$MOCK_SCENARIO" = autoclear ] && /bin/rm -f "$MOCK_ROOT/associated";
exit 0
)SH");
  write("rm", "case \"$3\" in \"$MOCK_RUN\"/.owned-native-subvolumes.*) exit 0;; esac\necho rm >>\"$MOCK_ROOT/log\"\n");
  write("mkdir", "exec /bin/mkdir \"$@\"\n");
  write("sync", "exit 0\n");
  write("sleep", "exit 0\n");
  write("cat", R"SH(case "$1" in
  "$MOCK_CGROUP"/*.slice/leaf/cgroup.procs)
    case "$MOCK_SCENARIO" in
      cgroup-populated)
        if [ -s "${1%/cgroup.procs}/cgroup.kill" ]; then
          if [ ! -f "$MOCK_ROOT/cgroup-kill-logged" ]; then echo kill >>"$MOCK_ROOT/log"; : >"$MOCK_ROOT/cgroup-kill-logged"; fi;
        else
          echo 123;
        fi;;
      cgroup-remains) echo 123;;
      cgroup-read-fail) exit 1;;
      *) exec /bin/cat "$@";;
    esac;;
  *) exec /bin/cat "$@";;
esac
)SH");
  std::string leaf = cgroups + "/retained.slice/leaf";
  if (std::string(scenario) == "cgroup-populated")
  {
    ::mkdir((cgroups + "/retained.slice").c_str(), 0700); ::mkdir(leaf.c_str(), 0700);
    std::ofstream(leaf + "/cgroup.kill");
    std::ofstream(leaf + "/cgroup.procs"); // Virtual cgroup files report zero stat size.
  }
  else if (std::string(scenario) == "cgroup-kill-fail")
  {
    ::mkdir((cgroups + "/retained.slice").c_str(), 0700); ::mkdir(leaf.c_str(), 0700); ::mkdir((leaf + "/cgroup.kill").c_str(), 0700);
    std::ofstream(leaf + "/cgroup.procs"); // Virtual cgroup files report zero stat size.
  }
  else if (std::string(scenario) == "cgroup-remains" || std::string(scenario) == "cgroup-read-fail")
  {
    ::mkdir((cgroups + "/retained.slice").c_str(), 0700); ::mkdir(leaf.c_str(), 0700);
    std::ofstream(leaf + "/cgroup.kill");
    std::ofstream(leaf + "/cgroup.procs"); // Virtual cgroup files report zero stat size.
  }
  if (!nativeScenario) std::ofstream(root + "/mounted").put('x');
  if (std::string(scenario) == "nativebusy") std::ofstream(root + "/mounted").put('x');
  if (std::string(scenario) != "external" && !nativeScenario) std::ofstream(root + "/associated").put('x');
  if (nativeScenario)
  {
    ::mkdir((containers + "/child").c_str(), 0700); ::mkdir((containers + "/child/nested").c_str(), 0700);
    ::mkdir((containers + "/store").c_str(), 0700); ::mkdir((containers + "/storage").c_str(), 0700); ::mkdir((containers + "/system-store").c_str(), 0700);
  }
  std::ofstream(state + "/fdinfo/9") << "mnt_id:\t42\n";
  std::ofstream(proc + "/mountinfo") << "42 1 0:2 / " << containers << " rw - " << (std::string(scenario) == "external" ? "ext4 /dev/sda" : (nativeScenario ? "btrfs /dev/vda3" : "btrfs /dev/loop7")) << " rw\n";
  String renderedCopy = rendered;
  std::string command(renderedCopy.c_str());
  replaceAll(command, "/var/lib/prodigy/containers.btrfs.loop", "@OWNED_LOOP_IMAGE@");
  replaceAll(command, "/sys/fs/cgroup/containers.slice", cgroups);
  replaceAll(command, "/var/lib/prodigy", state);
  replaceAll(command, "/containers", containers);
  replaceAll(command, "/run/prodigy", run);
  replaceAll(command, "/usr/bin/stat -c %d /)", "/usr/bin/stat -c %d " + root + ")");
  replaceAll(command, "/proc/self/fdinfo/9", state + "/fdinfo/9");
  replaceAll(command, "/proc/self/mountinfo", proc + "/mountinfo");
  replaceAll(command, "@OWNED_LOOP_IMAGE@", state + "/containers.btrfs.loop");
  if (std::string(scenario) == "nativeabsentruntime") ::rmdir(run.c_str());
  // A missing mock must fail closed rather than invoke a real host command.
  std::string invoke = "PATH=" + shellQuote(fake) + " MOCK_ROOT=" + shellQuote(root) + " MOCK_RUN=" + shellQuote(run) + " MOCK_CONTAINERS=" + shellQuote(containers) + " MOCK_CGROUP=" + shellQuote(cgroups) + " MOCK_PROC=" + shellQuote(proc) + " MOCK_SCENARIO=" + shellQuote(scenario) + " /bin/sh -c " + shellQuote(command);
  bool success = ::system(removalSandboxCommand(root, invoke).c_str()) == 0;
  std::ifstream log(root + "/log"); std::string lines((std::istreambuf_iterator<char>(log)), {});
  const size_t stop = lines.find("stop");
  const size_t kill = lines.find("kill");
  const size_t unmount = lines.find("umount");
  const size_t wipe = lines.find("rm");
  int unmountCalls = 0;
  for (size_t offset = 0; (offset = lines.find("umount", offset)) != std::string::npos; offset += 6) ++unmountCalls;
  bool killOrder = expectContainerKill == false || (kill != std::string::npos && unmount != std::string::npos && wipe != std::string::npos && stop != std::string::npos && stop < kill && kill < unmount && unmount < wipe);
  const bool nativeCleanup = lines.find("btrfs-delete") != std::string::npos;
  bool okay = stop != std::string::npos && success == expectSuccess && (unmount != std::string::npos) == expectUnmount && (wipe != std::string::npos) == expectWipe && nativeCleanup == expectNativeCleanup && killOrder && (expectedUnmountCalls < 0 || unmountCalls == expectedUnmountCalls);
  (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str());
  return okay;
}

// The whole removal is one shell script, and after the storage cleanup it finds
// retained backups and drop-ins by pattern. Runs the rendered loop detach, with
// its host commands replaced, and then expands a pattern in the same shell.
static bool loopDetachKeepsPatternExpansion(const String& rendered)
{
  String renderedCopy = rendered;
  const std::string command(renderedCopy.c_str());
  const size_t begin = command.find("if [ -n \"$loop\" ]; then\n  sources=");
  const size_t end = begin == std::string::npos ? begin : command.find("\nfi;\n", begin);
  std::string root = prodigyTestScratchTemplate("prodigy-remove-glob-XXXXXX");
  if (end == std::string::npos || ::mkdtemp(root.data()) == nullptr) return false;
  std::ofstream(root + "/kept").put('x');
  const std::string script = "loop=/dev/loop7; findmnt() { echo /dev/sda; }; losetup() { :; }; query_owned_loop() { loop=; }; cd " + shellQuote(root) + ";\n" +
                             command.substr(begin, end - begin + 5) + "for entry in k*; do echo \"$entry\"; done";
  FILE *pipe = ::popen(("/bin/sh -c " + shellQuote(script)).c_str(), "r");
  char output[64] = {};
  const bool okay = pipe != nullptr && std::fgets(output, sizeof(output), pipe) != nullptr && std::string(output) == "kept\n";
  if (pipe != nullptr) (void)::pclose(pipe);
  std::filesystem::remove_all(root);
  return okay;
}

static bool runMigrationResetCleanupFixture(const char *scenario, const std::string& operation = "0x0123456789abcdef0123456789abcdef")
{
  std::string templatePathPath = prodigyTestScratchTemplate("prodigy-migration-reset-unit-XXXXXX"); char *templatePath = templatePathPath.data();
  char *rootPath = ::mkdtemp(templatePath);
  if (rootPath == nullptr) return false;
  std::string root(rootPath);
  std::string state = root + "/varlib";
  std::string retained = root + "/retained";
  std::string dropins = root + "/dropins";
  std::string fake = root + "/fake";
  std::string source = state + "/state.retained10-0123456789abcdef";
  std::string destination = retained + "/0x1234/state.retained10-0123456789abcdef";
  ::mkdir(state.c_str(), 0700); ::mkdir(dropins.c_str(), 0700); ::mkdir(fake.c_str(), 0700);
  std::ofstream systemctl(fake + "/systemctl"); systemctl << "#!/bin/sh\necho \"$*\" >>\"$MIGRATION_TEST_ROOT/systemctl.log\"\n"; systemctl.close();
  ::chmod((fake + "/systemctl").c_str(), 0700);
  std::ofstream crashEvidence(dropins + "/20-crash-evidence.conf"); crashEvidence << "[Service]\nEnvironment=keep=1\n"; crashEvidence.close();
  const bool invalidOperation = std::string(scenario) == "local-authority-invalid-operation";
  const bool localAuthorityFence = std::string(scenario) == "local-authority";
  std::ofstream migrationFence(dropins + "/99-tidesdb-migration-0123456789abcdef.conf");
  migrationFence << "[Unit]\nConditionPathExists=!" <<
    (localAuthorityFence || invalidOperation ? state + "/mothership-local-authority-runtime/" + operation + "/writers-fenced" : root + "/migration/guest/writers-fenced") << "\n";
  migrationFence.close();

  if (std::string(scenario) == "symlink")
  {
    std::string target = root + "/outside";
    ::mkdir(target.c_str(), 0700);
    if (::symlink(target.c_str(), source.c_str()) != 0) { (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return false; }
  }
  else
  {
    ::mkdir(source.c_str(), 0700);
    std::ofstream payload(source + "/payload", std::ios::binary); payload << "retained migration bytes"; payload.close();
  }
  if (std::string(scenario) == "collision")
  {
    ::mkdir(retained.c_str(), 0700); ::mkdir((retained + "/0x1234").c_str(), 0700); ::mkdir(destination.c_str(), 0700);
  }

  struct stat before = {};
  bool captured = (std::string(scenario) == "normal" || localAuthorityFence) && ::stat((source + "/payload").c_str(), &before) == 0;
  String reset = {}, fence = {};
  mothershipAppendProdigyMigrationResetCleanupCommand(uint128_t(0x1234), reset);
  mothershipAppendProdigyMigrationFenceCleanupCommand(fence);
  std::string command = "set -eu; "; String resetCopy = reset, fenceCopy = fence; command += resetCopy.c_str(); command += "; "; command += fenceCopy.c_str();
  replaceAll(command, "/var/lib/prodigy-retained", retained);
  replaceAll(command, "/var/lib/prodigy", state);
  replaceAll(command, "/etc/systemd/system/prodigy.service.d", dropins);
  auto invoke = [&]() { return ::system(removalSandboxCommand(root, "PATH=" + shellQuote(fake) + ":/usr/bin:/bin MIGRATION_TEST_ROOT=" + shellQuote(root) + " /bin/sh -c " + shellQuote(command)).c_str()) == 0; };
  bool first = invoke();
  bool okay = false;
  if (std::string(scenario) == "normal" || localAuthorityFence)
  {
    struct stat after = {};
    std::ifstream payload(destination + "/payload", std::ios::binary); std::string bytes((std::istreambuf_iterator<char>(payload)), {});
    bool firstState = captured && first && ::stat((destination + "/payload").c_str(), &after) == 0 && before.st_ino == after.st_ino && bytes == "retained migration bytes" &&
                      ::access(source.c_str(), F_OK) != 0 && ::access((dropins + "/99-tidesdb-migration-0123456789abcdef.conf").c_str(), F_OK) != 0 &&
                      ::access((dropins + "/20-crash-evidence.conf").c_str(), F_OK) == 0;
    struct stat retry = {};
    bool simulatedWipe = ::rmdir(state.c_str()) == 0;
    okay = firstState && simulatedWipe && invoke() && ::stat((destination + "/payload").c_str(), &retry) == 0 && retry.st_ino == before.st_ino;
  }
  else if (std::string(scenario) == "symlink")
  {
    okay = first == false && ::access(source.c_str(), F_OK) == 0 && ::access(destination.c_str(), F_OK) != 0;
  }
  else if (invalidOperation)
  {
    okay = first == false && ::access((dropins + "/99-tidesdb-migration-0123456789abcdef.conf").c_str(), F_OK) == 0;
  }
  else
  {
    okay = first == false && ::access(source.c_str(), F_OK) == 0 && ::access(destination.c_str(), F_OK) == 0;
  }
  if (!okay) std::fprintf(stderr, "migration reset fixture failed scenario=%s first=%d command=%s\n", scenario, int(first), command.c_str());
  (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str());
  return okay;
}

static bool runRemoteRecoveryCleanupFixture(bool malformedDropin, bool stagingOnly = false, bool partialDropinArchive = false, const char *rejection = "",
                                            const std::string& operation = "0x0123456789abcdef0123456789abcdef")
{
  std::string templatePathPath = prodigyTestScratchTemplate("prodigy-runtime-recovery-remove-XXXXXX"); char *templatePath = templatePathPath.data();
  char *rootPath = ::mkdtemp(templatePath);
  if (rootPath == nullptr) return false;
  std::string root(rootPath), state = root + "/varlib", retained = root + "/retained", dropins = root + "/dropins", fake = root + "/fake";
  const std::string operationRoot = state + "/runtime-recovery/" + operation;
  ::mkdir(state.c_str(), 0700); ::mkdir((state + "/runtime-recovery").c_str(), 0700); ::mkdir(operationRoot.c_str(), 0700);
  ::mkdir(dropins.c_str(), 0700); ::mkdir(fake.c_str(), 0700);
  if (stagingOnly) { std::ofstream upload(operationRoot + "/request.upload", std::ios::binary); upload << "staged evidence"; }
  else { std::ofstream request(operationRoot + "/request.bin", std::ios::binary); request << "immutable request bytes"; request.close(); ::chmod((operationRoot + "/request.bin").c_str(), 0600); }
  if (stagingOnly)
  {
    String cleanup = {}; mothershipAppendRemoteRuntimeRecoveryCleanupCommand(uint128_t(0x1234), cleanup);
    std::string command(cleanup.c_str()); replaceAll(command, "/var/lib/prodigy-retained", retained); replaceAll(command, "/var/lib/prodigy", state); replaceAll(command, "/etc/systemd/system/prodigy.service.d", dropins);
    const std::string archived = retained + "/0x1234/runtime-recovery/" + operation;
    const bool okay = ::system(removalSandboxCommand(root, "PATH=" + shellQuote(fake) + ":/usr/bin:/bin RECOVERY_TEST_ROOT=" + shellQuote(root) + " /bin/sh -c " + shellQuote(command)).c_str()) == 0 && ::access((archived + "/request.upload").c_str(), F_OK) == 0;
    (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return okay;
  }
  FILE *pipe = ::popen(("sha256sum " + shellQuote(operationRoot + "/request.bin")).c_str(), "r");
  char digest[80] = {}; const bool gotDigest = pipe != nullptr && std::fgets(digest, sizeof(digest), pipe) != nullptr && ::pclose(pipe) == 0;
  if (!gotDigest) { (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return false; }
  const std::string prefix(digest, 16);
  const std::string dropin = dropins + "/99-tidesdb-migration-" + prefix + ".conf";
  std::ofstream fence(dropin); fence << "[Unit]\nConditionPathExists=!" << operationRoot << "/writers-fenced\n[Service]\nRestart=" << (malformedDropin ? "always" : "no") << "\n"; fence.close(); ::chmod(dropin.c_str(), 0600);
  if (partialDropinArchive && ::rename(dropin.c_str(), (operationRoot + "/startup-fence-" + prefix + ".conf.removed").c_str()) != 0) { (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str()); return false; }
  std::ofstream systemctl(fake + "/systemctl"); systemctl << "#!/bin/sh\necho reload >>\"$RECOVERY_TEST_ROOT/log\"\n"; systemctl.close(); ::chmod((fake + "/systemctl").c_str(), 0700);
  String cleanup = {}; mothershipAppendRemoteRuntimeRecoveryCleanupCommand(uint128_t(0x1234), cleanup);
  std::string command(cleanup.c_str());
  replaceAll(command, "/var/lib/prodigy-retained", retained);
  replaceAll(command, "/var/lib/prodigy", state);
  replaceAll(command, "/etc/systemd/system/prodigy.service.d", dropins);
  auto invoke = [&]() { return ::system(removalSandboxCommand(root, "PATH=" + shellQuote(fake) + ":/usr/bin:/bin RECOVERY_TEST_ROOT=" + shellQuote(root) + " /bin/sh -c " + shellQuote(command)).c_str()) == 0; };
  const std::string archived = retained + "/0x1234/runtime-recovery/" + operation;
  const std::string archivedDropin = archived + "/startup-fence-" + prefix + ".conf.removed";
  const bool collision = std::string(rejection) == "collision";
  const bool symlink = std::string(rejection) == "symlink";
  if (collision) std::filesystem::create_directories(archived);
  if (symlink) {
    std::filesystem::rename(operationRoot, operationRoot + ".original");
    std::filesystem::create_directory_symlink(operationRoot + ".original", operationRoot);
  }
  const bool first = invoke();
  const bool invalidOperation = std::string(rejection) == "operation";
  const bool okay = malformedDropin || collision || symlink || invalidOperation
      ? !first && ::access(operationRoot.c_str(), F_OK) == 0 && ::access(dropin.c_str(), F_OK) == 0
      : first && ::access(operationRoot.c_str(), F_OK) != 0 && ::access(archivedDropin.c_str(), F_OK) == 0 &&
          ::access(dropin.c_str(), F_OK) != 0 && invoke();
  (void)::system(("/bin/rm -rf " + shellQuote(root)).c_str());
  return okay;
}

// An update that never reached its exec leaves a whole copy of the runtime
// beside the install root, and the removal takes it along.
static void testInstallStagesAreRemoved(TestSuite& suite)
{
  std::string base = prodigyTestScratchTemplate("prodigy-remove-stages-XXXXXX");
  if (::mkdtemp(base.data()) == nullptr) return suite.expect(false, "remove_stages_scratch");
  // The name of the install root is no pattern.
  const std::string root = base + "/prodigy[1]", other = base + "/prodigy1";
  const std::vector<std::string> stages = {root + ".incoming.aB3dE6", root + ".incoming.000000"};
  const std::vector<std::string> foreign = {root + ".incoming.short", root + ".incoming.toolong", root + ".incoming.ab_def",
                                            other + ".incoming.aB3dE6", base + "/elsewhere"};
  for (const auto *paths : {&stages, &foreign})
    for (const std::string& path : *paths)
    {
      std::filesystem::create_directories(path + "/lib");
      std::ofstream(path + "/lib/content") << "x";
    }
  const std::string link = root + ".incoming.LINK01", file = root + ".incoming.FILE01";
  std::filesystem::create_directory_symlink(base + "/elsewhere", link);
  std::ofstream(file) << "x";

  String installRoot = {}, search = {};
  installRoot.assign(root.c_str());
  mothershipAppendInstallStageSearch(installRoot, search);
  const std::string find(search.c_str());
  auto run = [](const std::string& command) { return ::system(("/bin/sh -c " + shellQuote("set -eu; " + command)).c_str()) == 0; };
  auto left = [&] { return !run("test -z \"$(" + find + " -print)\""); };
  auto keptAll = [&] {
    bool kept = std::filesystem::is_symlink(link) && std::filesystem::exists(file);
    for (const std::string& path : foreign) kept = kept && std::filesystem::exists(path + "/lib/content");
    return kept;
  };
  std::string otherOwner = find;
  replaceAll(otherOwner, "$(id -u)", std::to_string(::geteuid() + 1));
  suite.expect(left() && run(otherOwner + " -exec rm -rf -- {} +") && std::filesystem::exists(stages[0]) && std::filesystem::exists(stages[1]),
               "remove_stages_of_another_owner_stay");
  suite.expect(run(find + " -exec rm -rf -- {} +") && !std::filesystem::exists(stages[0]) && !std::filesystem::exists(stages[1]) && !left(),
               "remove_stages_removed");
  suite.expect(keptAll(), "remove_stages_leaves_everything_else");
  suite.expect(run(find + " -exec rm -rf -- {} +"), "remove_stages_repeats");
  std::filesystem::remove_all(base);

  MothershipProdigyCluster cluster = {};
  cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
  cluster.clusterUUID = 0x1234;
  cluster.remoteProdigyPath = "/srv/prodigy/current"_ctv;
  search.clear();
  mothershipAppendInstallStageSearch(cluster.remoteProdigyPath, search);
  String uninstall = {}, postcondition = {}, failure = {};
  suite.expect(mothershipBuildRemoteProdigyUninstallCommand(cluster, uninstall, &failure) &&
                   std::string(uninstall.c_str()).find(std::string(search.c_str()) + " -exec rm -rf -- {} +") != std::string::npos &&
                   stringContains(uninstall, "'/srv/prodigy/current.install.lock'"),
               "remove_remote_uninstall_removes_stages_and_lock");
  mothershipBuildProdigyRemovalPostconditionCommand(cluster, postcondition);
  suite.expect(std::string(postcondition.c_str()).find("$(" + std::string(search.c_str()) + " -print)") != std::string::npos && stringContains(postcondition, "'/srv/prodigy/current.install.lock'") &&
                   ::system(("/bin/sh -n -c " + shellQuote(std::string(postcondition.c_str()))).c_str()) == 0,
               "remove_remote_postcondition_checks_stages_and_lock");
}

int main(void)
{
  TestSuite suite;
  testInstallStagesAreRemoved(suite);

  {
    // The removal sandbox keeps everything outside the fixture root intact
    // when a script names a host path the rewrite missed. The canary sits
    // beside the fixture, outside its writable root. The real /containers,
    // when the host has one, is the path form the removal scripts use.
    std::string rootPath = prodigyTestScratchTemplate("prodigy-removal-sandbox-XXXXXX");
    const bool created = ::mkdtemp(rootPath.data()) != nullptr;
    const std::string canary = rootPath + "-canary";
    const bool canaryCreated = created && ::mkdir(canary.c_str(), 0700) == 0;
    struct stat before = {}, after = {};
    const bool hostContainers = ::lstat("/containers", &before) == 0;
    const bool fixtureWritable = canaryCreated &&
        ::system(removalSandboxCommand(rootPath, ": > " + shellQuote(rootPath + "/written")).c_str()) == 0 &&
        ::access((rootPath + "/written").c_str(), F_OK) == 0;
    const bool canaryRefused = canaryCreated &&
        ::system(removalSandboxCommand(rootPath, "rmdir " + shellQuote(canary) + " 2>/dev/null").c_str()) != 0;
    const bool containersRefused =
        ::system(removalSandboxCommand(rootPath, "rmdir /containers 2>/dev/null").c_str()) != 0;
    const bool containersSurvive = hostContainers == false ||
        (::lstat("/containers", &after) == 0 && after.st_ino == before.st_ino && after.st_dev == before.st_dev);
    suite.expect(fixtureWritable && canaryRefused && ::access(canary.c_str(), F_OK) == 0 &&
                     containersRefused && containersSurvive,
                 "removal_sandbox_keeps_paths_outside_the_fixture_root");
    ::rmdir(canary.c_str());
    std::error_code ignored;
    std::filesystem::remove_all(rootPath, ignored);
  }

  {
    MothershipOfflineDNSCleanupInventory first = {};
    first.clusterUUID = 77;
    first.machines.push_back({.uuid = 101, .sshAddress = "2001:db8::1"_ctv});
    RoutableResourceLease lease = {};
    lease.kind = RoutableResourceLeaseKind::dnsRecord;
    lease.dnsProvider = "cloudflare"_ctv;
    lease.dnsCredentialName = "credential-reference"_ctv;
    lease.dnsZone = "example.test"_ctv;
    lease.dnsName = "app.example.test"_ctv;
    lease.dnsType = "AAAA"_ctv;
    lease.address.is6 = true;
    first.dnsRecordLeases.push_back(lease);
    MothershipOfflineDNSCleanupInventory same = first;
    MothershipOfflineDNSCleanupInventory wrongUUID = first;
    wrongUUID.clusterUUID = 78;
    MothershipOfflineDNSCleanupInventory wrongMembership = first;
    wrongMembership.machines[0].uuid = 102;
    MothershipOfflineDNSCleanupInventory wrongDNS = first;
    wrongDNS.dnsRecordLeases[0].dnsName = "other.example.test"_ctv;
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, same), "offline_inventory_matching_records_accepted");
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, wrongUUID) == false, "offline_inventory_wrong_uuid_rejected_before_dns_or_wipe");
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, wrongMembership) == false, "offline_inventory_wrong_machine_uuid_mapping_rejected_before_dns_or_wipe");
    suite.expect(mothershipOfflineDNSCleanupInventoryMatches(first, wrongDNS) == false, "offline_inventory_mismatching_dns_rejected_before_dns_or_wipe");
  }

  {
    std::string temporaryPath = prodigyTestScratchTemplate("prodigy-offline-public-recovery-XXXXXX"); char *temporary = temporaryPath.data();
    char *directory = ::mkdtemp(temporary);
    suite.expect(directory != nullptr, "offline_public_recovery_creates_temporary_state");
    if (directory != nullptr)
    {
      String statePath = {}; statePath.assign(directory); statePath.append("/state"_ctv);
      const uint128_t clusterUUID = 77;
      ProdigyPersistentBrainSnapshot snapshot = {};
      snapshot.brainConfig.clusterUUID = clusterUUID;
      ClusterMachine machine = makeTopologyMachine("10.0.3.1"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned);
      machine.uuid = 101;
      snapshot.topology.machines.push_back(machine);
      ProdigyPersistentLocalBrainState local = {};
      local.ownerClusterUUID = clusterUUID;
      local.uuid = machine.uuid;
      String failure = {};
      MothershipOfflineDNSCleanupInventory inventory = {};
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, false, inventory, failure) &&
                   inventory.sourceSnapshotClusterUUID == clusterUUID && inventory.sourceLocalMachineUUID == 0 &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) &&
                   inventory.sourceOwnerClusterUUID == clusterUUID && inventory.sourceLocalMachineUUID == machine.uuid,
                   "offline_public_recovery_strict_configured_and_selected_public_owner_pass");
      String secretsPath = {}; resolveProdigyPersistentSecretsDBPath(statePath, secretsPath);
      suite.expect(::access(secretsPath.c_str(), F_OK) != 0, "offline_public_recovery_never_creates_or_opens_secret_sidecar");

      snapshot.brainConfig.clusterUUID = 0;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, false, inventory, failure) == false &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure),
                   "offline_public_recovery_zero_snapshot_strict_rejects_selected_accepts");
      suite.expect(mothershipBuildOfflineDNSCleanupInventory(statePath, 0, false, inventory, failure) == false &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, 0, true, inventory, failure) == false,
                   "offline_public_recovery_zero_requested_uuid_rejected");

      local.ownerClusterUUID = 0;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_zero_owner_rejected");
      local.ownerClusterUUID = clusterUUID + 1;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_wrong_owner_rejected");
      local.ownerClusterUUID = clusterUUID;
      local.uuid = 0;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_zero_local_uuid_rejected");
      local.uuid = machine.uuid;

      String missingPath = {}; missingPath.assign(directory); missingPath.append("/missing-local"_ctv);
      suite.expect(writeOfflinePublicRecoveryState(missingPath, snapshot, nullptr, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(missingPath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_missing_local_record_rejected");
      String malformedPath = {}; malformedPath.assign(directory); malformedPath.append("/malformed-local"_ctv);
      const String malformedRecord = "not-a-persistent-local-state"_ctv;
      bool wroteMalformedLocalRecord = false;
      if (writeOfflinePublicRecoveryState(malformedPath, snapshot, nullptr, failure))
      {
        TidesDB malformedDB(malformedPath);
        wroteMalformedLocalRecord = malformedDB.write("brain", "local_brain_state", malformedRecord, &failure);
      }
      suite.expect(wroteMalformedLocalRecord &&
                   mothershipBuildOfflineDNSCleanupInventory(malformedPath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_malformed_local_record_rejected");

      snapshot.brainConfig.clusterUUID = clusterUUID + 1;
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_foreign_snapshot_rejected");
      snapshot.brainConfig.clusterUUID = 0;
      snapshot.masterAuthority.deploymentPlans.insert_or_assign(1, DeploymentPlan{});
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_deployment_plan_rejected");
      snapshot.masterAuthority.deploymentPlans.clear();
      RoutableResourceLease dnsLease = {}; dnsLease.kind = RoutableResourceLeaseKind::dnsRecord;
      snapshot.masterAuthority.runtimeState.routableResourceLeases.push_back(dnsLease);
      suite.expect(writeOfflinePublicRecoveryState(statePath, snapshot, &local, failure) &&
                   mothershipBuildOfflineDNSCleanupInventory(statePath, clusterUUID, true, inventory, failure) == false,
                   "offline_public_recovery_dns_lease_rejected");
      suite.expect(cleanupOfflinePublicRecoveryState(statePath) && cleanupOfflinePublicRecoveryState(missingPath) &&
                   cleanupOfflinePublicRecoveryState(malformedPath),
                   "offline_public_recovery_cleans_temporary_public_state");
      std::error_code error = {}; std::filesystem::remove_all(directory, error);
    }
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.clusterUUID = 77;
    cluster.includeLocalMachine = false;
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.machines.push_back(makeAdoptedMachine("10.0.3.1"_ctv, true));
    cluster.machines.push_back(makeAdoptedMachine("10.0.3.2"_ctv, false));
    ClusterMachine topologyA = makeTopologyMachine("10.0.3.1"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned); topologyA.uuid = 101;
    ClusterMachine topologyB = makeTopologyMachine("10.0.3.2"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned); topologyB.uuid = 102;
    cluster.topology.machines.push_back(topologyA); cluster.topology.machines.push_back(topologyB);
    FakeOfflineDNSRecoveryHooks hooks = {};
    hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID;
    hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv});
    String failure = {};
    MothershipClusterRemoveSummary summary = {};
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure), "offline_recovery_happy_path");
    suite.expect(equalStrings(hooks.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export", "export", "dns", "wipe", "wipe"}), "offline_recovery_quiesces_all_before_export_dns_and_wipe");
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID; hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv}); hooks.failExport = true;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false, "offline_recovery_export_failure_rejected");
    suite.expect(equalStrings(hooks.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export"}), "offline_recovery_export_failure_preserves_roots");
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID; hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv}); hooks.failDNS = true;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false, "offline_recovery_dns_failure_rejected");
    suite.expect(equalStrings(hooks.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export", "export", "dns"}), "offline_recovery_dns_failure_preserves_roots");
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID; hooks.inventory.sourceSnapshotClusterUUID = cluster.clusterUUID; hooks.inventory.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv}); hooks.inventory.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv}); hooks.failWipeCall = 2;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false && summary.dnsTeardownCompleted && summary.wipedAdoptedMachines == 1 && summary.wipedMachines.size() == 1, "offline_recovery_partial_wipe_records_completed_dns_and_progress");
    hooks = {}; hooks.failPrepareCall = 2;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false && failure.equals("prepare failed"_ctv) && equalStrings(hooks.callOrder, {"prepare", "prepare"}),
                 "offline_recovery_stops_no_machine_before_every_machine_can_run_it");
    suite.expect(mothershipMachineReportsArchitecture("aarch64\n"_ctv, MachineCpuArchitecture::aarch64) && mothershipMachineReportsArchitecture("x86_64\r\n"_ctv, MachineCpuArchitecture::x86_64) &&
                     !mothershipMachineReportsArchitecture("x86_64\n"_ctv, MachineCpuArchitecture::aarch64, &failure) && !mothershipMachineReportsArchitecture(""_ctv, MachineCpuArchitecture::aarch64),
                 "offline_recovery_compares_a_machine_with_the_architecture_of_the_cluster");
    for (uint32_t invalidCase = 0; invalidCase < 5; ++invalidCase)
    {
      MothershipProdigyCluster invalid = cluster;
      if (invalidCase == 0) invalid.topology.machines.clear();
      if (invalidCase == 1) invalid.topology.machines[0].uuid = 0;
      if (invalidCase == 2) invalid.topology.machines[1].uuid = invalid.topology.machines[0].uuid;
      if (invalidCase == 3) invalid.topology.machines[1].ssh.address = invalid.topology.machines[0].ssh.address;
      if (invalidCase == 4) invalid.includeLocalMachine = true;
      FakeOfflineDNSRecoveryHooks invalidHooks = {};
      suite.expect(mothershipRunOfflineDNSRecovery(invalid, invalidHooks, summary, &failure) == false && invalidHooks.callOrder.empty(),
                   "offline_recovery_invalid_preflight_never_quiesces");
    }
    hooks = {}; hooks.inventory.clusterUUID = cluster.clusterUUID + 1;
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure) == false &&
                 equalStrings(hooks.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export"}) && summary.dnsTeardownCompleted == false,
                 "offline_recovery_foreign_snapshot_never_deletes_dns_or_roots");

    // The explicit configuration-defect mode remains bounded by a public
    // per-machine owner/local-UUID witness and a configured snapshot witness.
    hooks = {};
    MothershipOfflineDNSCleanupInventory configured = {};
    configured.clusterUUID = cluster.clusterUUID;
    configured.sourceSnapshotClusterUUID = cluster.clusterUUID;
    configured.sourceOwnerClusterUUID = cluster.clusterUUID;
    configured.sourceLocalMachineUUID = 101;
    configured.machines.push_back({.uuid = 101, .sshAddress = "10.0.3.1"_ctv});
    configured.machines.push_back({.uuid = 102, .sshAddress = "10.0.3.2"_ctv});
    MothershipOfflineDNSCleanupInventory unconfigured = configured;
    unconfigured.sourceSnapshotClusterUUID = 0;
    unconfigured.sourceLocalMachineUUID = 102;
    hooks.inventories.push_back(configured);
    hooks.inventories.push_back(unconfigured);
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure,
                                                 MothershipOfflineDNSRecoveryMode::strict) == false &&
                 equalStrings(hooks.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export", "export"}) && summary.dnsTeardownCompleted == false,
                 "offline_strict_rejects_unconfigured_snapshot_before_dns_or_wipe");

    hooks = {}; hooks.inventories.push_back(configured); hooks.inventories.push_back(unconfigured);
    suite.expect(mothershipRunOfflineDNSRecovery(cluster, hooks, summary, &failure,
                                                 MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot) &&
                 equalStrings(hooks.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export", "export", "dns", "wipe", "wipe"}),
                 "offline_unconfigured_recovery_requires_public_owner_and_configured_witness");

    auto rejectsUnconfigured = [&](MothershipOfflineDNSCleanupInventory first, MothershipOfflineDNSCleanupInventory second) {
      FakeOfflineDNSRecoveryHooks rejected = {};
      rejected.inventories.push_back(std::move(first)); rejected.inventories.push_back(std::move(second));
      return mothershipRunOfflineDNSRecovery(cluster, rejected, summary, &failure,
                                              MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot) == false &&
             equalStrings(rejected.callOrder, {"prepare", "prepare", "quiesce", "quiesce", "export", "export"}) &&
             summary.dnsTeardownCompleted == false;
    };
    MothershipOfflineDNSCleanupInventory zeroOwner = unconfigured; zeroOwner.sourceOwnerClusterUUID = 0;
    suite.expect(rejectsUnconfigured(configured, zeroOwner), "offline_unconfigured_zero_owner_preserves_roots");
    MothershipOfflineDNSCleanupInventory wrongOwner = unconfigured; wrongOwner.sourceOwnerClusterUUID = cluster.clusterUUID + 1;
    suite.expect(rejectsUnconfigured(configured, wrongOwner), "offline_unconfigured_wrong_owner_preserves_roots");
    MothershipOfflineDNSCleanupInventory foreignSnapshot = unconfigured; foreignSnapshot.sourceSnapshotClusterUUID = cluster.clusterUUID + 1;
    suite.expect(rejectsUnconfigured(configured, foreignSnapshot), "offline_unconfigured_foreign_snapshot_preserves_roots");
    MothershipOfflineDNSCleanupInventory missingLocal = unconfigured; missingLocal.sourceLocalMachineUUID = 0;
    suite.expect(rejectsUnconfigured(configured, missingLocal), "offline_unconfigured_missing_local_uuid_preserves_roots");
    MothershipOfflineDNSCleanupInventory wrongLocal = unconfigured; wrongLocal.sourceLocalMachineUUID = 101;
    suite.expect(rejectsUnconfigured(configured, wrongLocal), "offline_unconfigured_wrong_local_uuid_preserves_roots");
    MothershipOfflineDNSCleanupInventory allZero = configured; allZero.sourceSnapshotClusterUUID = 0;
    suite.expect(rejectsUnconfigured(allZero, unconfigured), "offline_unconfigured_no_authoritative_witness_preserves_roots");
    MothershipOfflineDNSCleanupInventory mismatchedTopology = unconfigured; mismatchedTopology.machines[1].sshAddress = "10.0.3.9"_ctv;
    suite.expect(rejectsUnconfigured(configured, mismatchedTopology), "offline_unconfigured_inventory_mismatch_preserves_roots");
    MothershipOfflineDNSCleanupInventory configuredDNS = configured;
    MothershipOfflineDNSCleanupInventory unconfiguredDNS = unconfigured;
    RoutableResourceLease fakeDNSLease = {}; fakeDNSLease.kind = RoutableResourceLeaseKind::dnsRecord;
    configuredDNS.dnsRecordLeases.push_back(fakeDNSLease);
    unconfiguredDNS.dnsRecordLeases.push_back(fakeDNSLease);
    suite.expect(rejectsUnconfigured(configuredDNS, unconfiguredDNS), "offline_unconfigured_controller_rejects_dns_inventory_preserves_roots");

  }

  {
    String command = {};
    mothershipBuildProdigyStopAndDrainCommand(command);
    suite.expect(runStorageCleanupScript(command, "detach", true, false, false), "offline_quiesce_executes_stop_without_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "stopfail", false, false, false), "offline_quiesce_stop_failure_prevents_inventory_export");
    mothershipBuildProdigyStateWipeCommand("/var/lib/prodigy/state"_ctv, command);
    suite.expect(runStorageCleanupScript(command, "autoclear", true, true, true), "remove_owned_loop_autoclear_before_wipe");
    suite.expect(runStorageCleanupScript(command, "detach", true, true, true), "remove_owned_loop_explicit_detach_before_wipe");
    suite.expect(loopDetachKeepsPatternExpansion(command), "remove_owned_loop_detach_keeps_pattern_expansion");
    suite.expect(runStorageCleanupScript(command, "external", false, false, false), "remove_external_containers_refuse_wipe");
    suite.expect(runStorageCleanupScript(command, "native", true, false, true, false, true), "remove_native_btrfs_children_and_owned_storage_after_drain");
    suite.expect(runStorageCleanupScript(command, "nativeabsentruntime", true, false, true, false, true), "remove_native_btrfs_initializes_missing_runtime_root");
    suite.expect(runStorageCleanupScript(command, "nativebusy", false, false, false), "remove_busy_native_btrfs_root_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "ambiguous", false, false, false), "remove_ambiguous_loop_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "umountfail", false, true, false), "remove_failed_unmount_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "stopfail", false, false, false), "remove_failed_stop_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "stoppedfailed", true, true, true), "remove_stopped_failed_unit_allows_owned_cleanup");
    suite.expect(runStorageCleanupScript(command, "failedrunning", false, false, false), "remove_failed_unit_with_live_pid_refuses_cleanup");
    suite.expect(runStorageCleanupScript(command, "lookupfail", false, false, false), "remove_failed_loop_lookup_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "elsewhere", false, true, false), "remove_loop_mounted_elsewhere_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "transientbusy", true, true, true, false, false, 2), "remove_owned_loop_retries_transient_busy_only_after_same_mount_revalidation");
    suite.expect(runStorageCleanupScript(command, "ownerchange", false, true, false, false, false, 1), "remove_owned_loop_changed_owner_after_busy_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "loopchange", false, true, false, false, false, 1), "remove_owned_loop_changed_association_after_busy_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "persistentbusy", false, true, false, false, false, 3), "remove_owned_loop_persistent_busy_refuses_wipe_after_bounded_retries");
    suite.expect(runStorageCleanupScript(command, "lostassociation", false, true, false, false, false, 1), "remove_lost_loop_mapping_with_visible_original_device_refuses_wipe");
    suite.expect(runStorageCleanupScript(command, "goneafterbusy", true, true, true, false, false, 1), "remove_owned_loop_already_gone_after_busy_requires_no_remaining_owned_mount");
    suite.expect(runStorageCleanupScript(command, "cgroup-populated", true, true, true, true), "remove_populated_owned_cgroup_kills_before_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "cgroup-kill-fail", false, false, false), "remove_owned_cgroup_kill_failure_refuses_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "cgroup-remains", false, false, false), "remove_owned_cgroup_remaining_processes_refuse_storage_wipe");
    suite.expect(runStorageCleanupScript(command, "cgroup-read-fail", false, false, false), "remove_owned_cgroup_read_failure_refuses_storage_wipe");
  }

  {
    suite.expect(runMigrationResetCleanupFixture("normal"), "remove_reset_preserves_backup_bytes_and_inode_removes_only_fence_and_is_idempotent");
    suite.expect(runMigrationResetCleanupFixture("local-authority"), "remove_reset_accepts_exact_local_authority_migration_fence");
    // Operation IDs are written without leading zeros.
    suite.expect(runMigrationResetCleanupFixture("local-authority", "0x2026122501"), "remove_reset_accepts_short_operation_local_authority_migration_fence");
    bool invalidFencesKept = true;
    for (const char *operation : {"0x", "2026122501", "0x2026122G01", "0xABCDEF", "0x12/../34", "0x100000000000000000000000000000000"})
      invalidFencesKept = runMigrationResetCleanupFixture("local-authority-invalid-operation", operation) && invalidFencesKept;
    suite.expect(invalidFencesKept, "remove_reset_rejects_invalid_operation_local_authority_fence");
    suite.expect(runMigrationResetCleanupFixture("symlink"), "remove_reset_rejects_retained_backup_symlink");
    suite.expect(runMigrationResetCleanupFixture("collision"), "remove_reset_rejects_retained_backup_collision");
    suite.expect(runRemoteRecoveryCleanupFixture(false), "remove_remote_runtime_recovery_archives_authenticated_fence_and_evidence_idempotently");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, false, "", "0x2026122501"), "remove_remote_runtime_recovery_archives_short_operation_evidence");
    bool invalidOperationsKept = true;
    for (const char *operation : {"0x", "2026122501", "0x2026122G01", "0xABCDEF", "0x100000000000000000000000000000000"})
      invalidOperationsKept = runRemoteRecoveryCleanupFixture(false, false, false, "operation", operation) && invalidOperationsKept;
    suite.expect(invalidOperationsKept, "remove_remote_runtime_recovery_rejects_invalid_operation_names");
    suite.expect(runRemoteRecoveryCleanupFixture(true), "remove_remote_runtime_recovery_rejects_unowned_fence_before_wipe");
    suite.expect(runRemoteRecoveryCleanupFixture(false, true), "remove_remote_runtime_recovery_preserves_staging_only_evidence");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, true), "remove_remote_runtime_recovery_resumes_after_own_dropin_archive");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, false, "collision"), "remove_remote_runtime_recovery_collision_preserves_active_fence");
    suite.expect(runRemoteRecoveryCleanupFixture(false, false, false, "symlink"), "remove_remote_runtime_recovery_symlink_preserves_active_fence");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.clusterUUID = 0x1234;
    cluster.remoteProdigyPath = "/srv/prodigy/current"_ctv;
    cluster.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/srv/prodigy/run/control.sock"_ctv});

    String command = {};
    suite.expect(mothershipBuildRemoteProdigyUninstallCommand(cluster, command), "remove_remote_uninstall_accepts_custom_prodigy_root");
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_remote_uninstall_complete_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "systemctl show --property=LoadState --value prodigy") && stringContains(command, "failed to stop prodigy"), "remove_remote_uninstall_stops_and_verifies");
    suite.expect(stringContains(command, "/etc/systemd/system/prodigy.service"), "remove_remote_uninstall_removes_unit");
    suite.expect(stringContains(command, "/srv/prodigy/current"), "remove_remote_uninstall_removes_install_root");
    suite.expect(stringContains(command, "/srv/prodigy/current.new"), "remove_remote_uninstall_removes_install_root_temp");
    suite.expect(stringContains(command, "/srv/prodigy/current.prev"), "remove_remote_uninstall_removes_install_root_previous");
    suite.expect(stringContains(command, "/srv/prodigy/prodigy.service.tmp"), "remove_remote_uninstall_removes_unit_temp");
    suite.expect(stringContains(command, "/srv/prodigy/prodigy.bundle.tar.zst.tmp"), "remove_remote_uninstall_removes_bundle_temp");
    suite.expect(stringContains(command, "/srv/prodigy/run/control.sock"), "remove_remote_uninstall_removes_control_socket");
    suite.expect(stringContains(command, "/root/prodigy.bundle.new.tar.zst"), "remove_remote_uninstall_removes_staged_bundle");
    suite.expect(stringContains(command, "/run/prodigy /var/lib/prodigy /var/log/prodigy"), "remove_remote_uninstall_removes_runtime_state_and_logs");
    suite.expect(stringContains(command, "/var/lib/prodigy-retained/0x1234/runtime-recovery"), "remove_remote_uninstall_preserves_runtime_recovery_evidence");
    suite.expect(stringContains(command, "sync -f \"$prodigy_removed_parent\"") &&
                     stringContains(command, "'/var/lib'") && stringContains(command, "'/etc/systemd/system'"),
                 "remove_remote_uninstall_syncfs_barriers_surviving_state_and_unit_parents");
    suite.expect(stringContains(command, "systemctl daemon-reload || true; systemctl reset-failed prodigy || true"), "remove_remote_uninstall_reloads_systemd");
    suite.expect(stringContains(command, "'/srv/prodigy/run'"), "remove_uninstall_syncs_separate_socket_parent");
    cluster.controls[0].path = "/run/prodigy/control.sock"_ctv;
    mothershipBuildRemoteProdigyUninstallCommand(cluster, command);
    suite.expect(!stringContains(command, "'/run/prodigy'") && stringContains(command, "'/run'"),
                 "remove_uninstall_syncs_surviving_run_for_owned_socket");
    cluster.controls[0].path = "/srv/prodigy/current/run/control.sock"_ctv;
    mothershipBuildRemoteProdigyUninstallCommand(cluster, command);
    suite.expect(!stringContains(command, "'/srv/prodigy/current/run'") && stringContains(command, "'/srv/prodigy'"),
                 "remove_uninstall_syncs_surviving_install_parent_for_nested_socket");

    mothershipBuildProdigyRemovalPostconditionCommand(cluster, command);
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_remote_postcondition_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "mothership-prodigy-removal-postcondition-complete"),
                 "remove_remote_postcondition_emits_positive_completion_receipt");
    suite.expect(mothershipProdigyRemovalPostconditionProof("mothership-prodigy-removal-postcondition-complete\n"_ctv),
                 "remove_remote_postcondition_accepts_only_completed_independent_readback");
    suite.expect(mothershipProdigyRemovalPostconditionProof(""_ctv) == false &&
                 mothershipProdigyRemovalPostconditionProof("mothership-prodigy-removal-postcondition-complete"_ctv) == false &&
                 mothershipProdigyRemovalPostconditionProof("unexpected\n"_ctv) == false,
                 "remove_remote_postcondition_rejects_interrupted_empty_or_wrong_readback");
    suite.expect(stringContains(command, "test ! -e \"$removed_path\" && test ! -L \"$removed_path\""),
                 "remove_remote_postcondition_rejects_remaining_state_or_symlink");
    suite.expect(stringContains(command, "state.secrets") == false && stringContains(command, "/var/lib/prodigy") &&
                 stringContains(command, "LoadState") && stringContains(command, "not-found"),
                 "remove_remote_postcondition_covers_secrets_via_state_root_and_removed_unit");

    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    mothershipBuildProdigyRemovalPostconditionCommand(cluster, command);
    suite.expect(stringContains(command, "mothership-prodigy-removal-postcondition-complete") &&
                 stringContains(command, "LoadState") == false && stringContains(command, "/srv/prodigy/current") == false,
                 "remove_local_postcondition_does_not_claim_remote_unit_or_install_removal");
    std::string directoryPath = prodigyTestScratchTemplate("prodigy-empty-install-XXXXXX"); char *directory = directoryPath.data();
    suite.expect(::mkdtemp(directory) != nullptr, "empty_uninstall_fixture_created");
    const std::filesystem::path fixture(directory);
    const auto containers = fixture / "containers";
    const auto dropins = fixture / "prodigy.service.d";
    std::filesystem::create_directories(containers / "storage");
    std::filesystem::create_directories(containers / "store");
    std::filesystem::create_directory(dropins);
    std::ofstream(containers / "store" / "keep") << "retained";
    String cleanup = {};
    mothershipAppendEmptyRemoteRuntimeDirectoryCleanupCommand(cleanup);
    std::string script(cleanup.c_str());
    replaceAll(script, "/containers", containers.string());
    replaceAll(script, "/etc/systemd/system/prodigy.service.d", dropins.string());
    const auto run = [&]() { return ::system(removalSandboxCommand(fixture.string(), "/bin/sh -c " + shellQuote(script)).c_str()) == 0; };
    suite.expect(run() && !std::filesystem::exists(containers / "storage") &&
                 !std::filesystem::exists(dropins) && std::filesystem::exists(containers / "store" / "keep"),
                 "uninstall_preserves_nonempty_container_storage");
    std::filesystem::remove(containers / "store" / "keep");
    suite.expect(run() && !std::filesystem::exists(containers / "storage") && !std::filesystem::exists(containers / "store") &&
                     std::filesystem::is_directory(containers) && run() && std::filesystem::is_directory(containers),
                 "uninstall_clears_empty_storage_directories_idempotently");
    // /containers belongs to the host (tmpfiles, an operator, or /); removal
    // clears only the directories below it. Outside the three guards that
    // inspect it, every path the command names lies below /containers.
    std::string unsubstituted(cleanup.c_str());
    for (const char *guard : {"test -d /containers ", "test ! -L /containers ", "mountpoint -q /containers;"})
      replaceAll(unsubstituted, guard, "@GUARD@");
    bool onlyChildren = true;
    for (size_t at = unsubstituted.find("/containers"); at != std::string::npos; at = unsubstituted.find("/containers", at + 1))
      onlyChildren = onlyChildren && at + 11 < unsubstituted.size() && unsubstituted[at + 11] == '/';
    suite.expect(onlyChildren, "uninstall_never_removes_the_containers_root");
    std::filesystem::remove_all(fixture);
  }

  {
    constexpr uint128_t clusterUUID = 0x1234;
    String command = {};
    mothershipBuildProdigyStateWipeCommand("/var/lib/prodigy/state"_ctv, clusterUUID, command);
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_local_state_wipe_complete_default_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "/var/lib/prodigy-retained/0x1234") &&
                 stringContains(command, "rm -rf /run/prodigy /var/lib/prodigy"),
                 "remove_local_state_wipe_default_command_preserves_then_wipes_owned_state");
    suite.expect(stringContains(command, "sync -f \"$prodigy_removed_parent\"") &&
                     stringContains(command, "'/run'") && stringContains(command, "'/var/lib'"),
                 "remove_local_state_wipe_syncfs_barriers_surviving_default_parents");

    mothershipBuildProdigyStateWipeCommand("/srv/prodigy/state"_ctv, clusterUUID, command);
    suite.expect(::system(("/bin/sh -n -c " + shellQuote(std::string(command.c_str()))).c_str()) == 0,
                 "remove_local_state_wipe_complete_external_command_has_valid_shell_syntax");
    suite.expect(stringContains(command, "'/srv/prodigy'") &&
                     stringContains(command, "sync -f \"$prodigy_removed_parent\""),
                 "remove_local_state_wipe_syncfs_barriers_external_state_parent");
    suite.expect(stringContains(command, "'/srv/prodigy/state'") &&
                 stringContains(command, "rm -rf /run/prodigy /var/lib/prodigy"),
                 "remove_local_state_wipe_external_command_removes_bound_external_state");
  }

  {
    // Recursive-delete targets taken from PRODIGY_STATE_DB or the registry
    // must be canonical Prodigy-owned trees; anything else fails closed.
    String command = {};
    String failure = {};
    suite.expect(mothershipBuildProdigyStateWipeCommand("/var/lib/prodigy/state"_ctv, 0x1234, command, &failure) &&
                     failure.empty() && command.size() > 0,
                 "remove_local_state_wipe_accepts_default_state_root");
    suite.expect(mothershipBuildProdigyStateWipeCommand("/srv/prodigy/state"_ctv, 0x1234, command, &failure) &&
                     stringContains(command, "'/srv/prodigy/state'"),
                 "remove_local_state_wipe_accepts_prodigy_named_override");
    for (const char *hostile : {"/", "/home/alice", "/home/prodigy", "/root", "/tmp/state", "/var/lib/x",
                                "/var/lib/prodigy/../../etc", "/srv/prodigy/../../home/alice", "/srv/./prodigy/state",
                                "/srv//prodigy/state", "/srv/prodigy/state/", "relative/prodigy/state", "",
                                "/etc/prodigy", "/proc/prodigy", "/srv/prodigy\n/state"})
    {
      std::string label = std::string("remove_local_state_wipe_refuses_hostile_path:") + hostile;
      failure.clear();
      command.assign("stale"_ctv);
      const bool built = mothershipBuildProdigyStateWipeCommand(String(hostile), 0x1234, command, &failure);
      suite.expect(built == false && command.empty() && stringContains(failure, "refusing to remove local prodigy state"),
                   label.c_str());
    }
    String newline = {};
    newline.assign("/srv/prodigy"_ctv);
    newline.append('\n');
    newline.append("/state"_ctv);
    suite.expect(mothershipBuildProdigyStateWipeCommand(newline, 0x1234, command, &failure) == false,
                 "remove_local_state_wipe_refuses_control_bytes");

    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.clusterUUID = 0x1234;
    cluster.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/run/prodigy/control.sock"_ctv});
    suite.expect(mothershipBuildRemoteProdigyUninstallCommand(cluster, command, &failure) &&
                     stringContains(command, "'/root/prodigy'") && stringContains(command, "'/root/prodigy.prev'"),
                 "remove_remote_uninstall_accepts_default_install_root");
    suite.expect(stringContains(command, "if test -S '/run/prodigy/control.sock'; then rm -f -- '/run/prodigy/control.sock'; fi"),
                 "remove_remote_uninstall_removes_control_path_only_while_socket");
    for (const char *hostile : {"/", "/root", "/home/alice", "/home/prodigy", "/opt/app", "/usr",
                                "/root/prodigy/../outside", "/srv/prodigy/../../etc", "/etc/prodigy", "/sys/prodigy",
                                "/root/prodigy/", "relative/prodigy", "/root//prodigy"})
    {
      std::string label = std::string("remove_remote_uninstall_refuses_hostile_install_root:") + hostile;
      MothershipProdigyCluster hostileCluster = cluster;
      hostileCluster.remoteProdigyPath = String(hostile);
      failure.clear();
      command.assign("stale"_ctv);
      const bool built = mothershipBuildRemoteProdigyUninstallCommand(hostileCluster, command, &failure);
      suite.expect(built == false && command.empty() && stringContains(failure, "refusing to remove remote prodigy install root"),
                   label.c_str());
    }
    for (const char *hostile : {"relative.sock", "/run/prodigy/../../etc/passwd", "/run//control.sock"})
    {
      std::string label = std::string("remove_remote_uninstall_refuses_hostile_control_socket:") + hostile;
      MothershipProdigyCluster hostileCluster = cluster;
      hostileCluster.controls[0].path = String(hostile);
      failure.clear();
      const bool built = mothershipBuildRemoteProdigyUninstallCommand(hostileCluster, command, &failure);
      suite.expect(built == false && command.empty() && stringContains(failure, "refusing to remove remote control socket"),
                   label.c_str());
    }

    // The runtime refuses before DNS teardown or any machine wipe.
    MothershipProdigyCluster hostileRemote = cluster;
    hostileRemote.remoteProdigyPath = "/home/alice"_ctv;
    hostileRemote.machines.push_back(makeAdoptedMachine("10.0.9.10"_ctv, true));
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    failure.clear();
    suite.expect(mothershipRemoveClusterRuntime(hostileRemote, hooks, summary, &failure) == false &&
                     hooks.removeDNSCalls == 0 && hooks.stopAdoptedCalls == 0 && hooks.destroyCreatedCalls == 0 &&
                     summary.dnsTeardownCompleted == false &&
                     stringContains(failure, "refusing to remove remote prodigy install root"),
                 "remove_runtime_refuses_hostile_remote_root_before_any_side_effect");

    MothershipProdigyCluster hostileLocal = {};
    hostileLocal.deploymentMode = MothershipClusterDeploymentMode::local;
    hostileLocal.includeLocalMachine = true;
    const char *previousStateDB = std::getenv("PRODIGY_STATE_DB");
    const std::string savedStateDB = previousStateDB ? previousStateDB : "";
    ::setenv("PRODIGY_STATE_DB", "/home/alice", 1);
    FakeRemoveHooks localHooks = {};
    failure.clear();
    const bool localRemoved = mothershipRemoveClusterRuntime(hostileLocal, localHooks, summary, &failure);
    if (previousStateDB) ::setenv("PRODIGY_STATE_DB", savedStateDB.c_str(), 1); else ::unsetenv("PRODIGY_STATE_DB");
    suite.expect(localRemoved == false && localHooks.removeDNSCalls == 0 && localHooks.stopLocalCalls == 0 &&
                     stringContains(failure, "refusing to remove local prodigy state /home/alice"),
                 "remove_runtime_refuses_hostile_state_db_env_before_any_side_effect");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_test_cluster_ok");
    suite.expect(failure.size() == 0, "remove_test_cluster_no_failure");
    suite.expect(hooks.removeDNSCalls == 1, "remove_test_cluster_dns_cleanup_called_once");
    suite.expect(hooks.stopTestClusterCalls == 1, "remove_test_cluster_stops_runner");
    suite.expect(hooks.stopLocalCalls == 0, "remove_test_cluster_no_local_wipe");
    suite.expect(hooks.stopAdoptedCalls == 0, "remove_test_cluster_no_adopted_wipe");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_test_cluster_no_cloud_destroy");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "test"}), "remove_test_cluster_call_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    cluster.includeLocalMachine = true;
    cluster.machines.push_back(makeAdoptedMachine("10.0.0.20"_ctv, true));

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_local_cluster_ok");
    suite.expect(failure.size() == 0, "remove_local_cluster_no_failure");
    suite.expect(summary.removedDNSRecords == 0, "remove_local_cluster_no_dns_records");
    suite.expect(summary.stoppedLocalMachine, "remove_local_cluster_stopped_local");
    suite.expect(summary.wipedAdoptedMachines == 1, "remove_local_cluster_wiped_adopted_count");
    suite.expect(summary.destroyedCreatedCloudMachines == 0, "remove_local_cluster_no_cloud_destroy");
    suite.expect(hooks.stopLocalCalls == 1, "remove_local_cluster_local_called_once");
    suite.expect(hooks.stopAdoptedCalls == 1, "remove_local_cluster_adopted_called_once");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_local_cluster_destroy_not_called");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "local", "adopted"}), "remove_local_cluster_call_order");

    // B is away, and C has moved to the address on record for it.
    {
      MothershipProdigyCluster moved = {};
      moved.deploymentMode = MothershipClusterDeploymentMode::local;
      for (const auto& [address, key] : std::initializer_list<std::pair<const char *, const char *>> {{"10.0.0.10", "ssh-ed25519 AAAAa"}, {"10.0.0.11", "ssh-ed25519 AAAAb"}, {"10.0.0.11", "ssh-ed25519 AAAAc"}, {"10.0.0.11", "ssh-ed25519 AAAAc"}})
      {
        moved.machines.push_back(makeAdoptedMachine(String(address), true));
        moved.machines.back().ssh.hostPublicKeyOpenSSH.assign(key);
      }
      Vector<MothershipProdigyClusterMachine> wipes = {};
      mothershipCollectAdoptedClusterRemoveMachines(moved, wipes);
      suite.expect(wipes.size() == 3, "remove_local_cluster_wipes_both_machines_with_one_recorded_address");
    }

    // Every member counts, also one that no declared machine is for certain.
    {
      const auto declare = [&](const char *address, const char *key) {
        MothershipProdigyClusterMachine machine = makeAdoptedMachine(String(address), true);
        machine.ssh.hostPublicKeyOpenSSH.assign(key);
        return machine;
      };
      const auto member = [&](uint128_t uuid, const MothershipProdigyClusterMachine& machine) {
        ClusterMachine entry = {};
        mothershipFillAdoptedClusterMachine(machine, entry);
        entry.uuid = uuid;
        return entry;
      };
      const auto unwiped = [&] {
        Vector<uint128_t> uuids = {};
        for (const MothershipUnwipedMachine& entry : summary.unwipedAdoptedMachines) uuids.push_back(entry.machine.uuid);
        return uuids;
      };
      const auto a = declare("10.0.0.10", "ssh-ed25519 AAAAa"), c = declare("10.0.0.12", "ssh-ed25519 AAAAc");
      MothershipProdigyCluster site = {};
      site.name = "site"_ctv;
      site.deploymentMode = MothershipClusterDeploymentMode::local;
      site.includeLocalMachine = false;

      // A's clone moved to A's address, and one of the two is away.
      site.machines = {a, declare("10.0.0.11", "ssh-ed25519 AAAAa"), c};
      site.topology.machines = {member(0xA1, a), member(0xB1, a), member(0xC1, c)};
      hooks = {};
      hooks.unreachableAddress = "10.0.0.11"_ctv;
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(!ok && hooks.stopAdoptedCalls == 3 && summary.wipedAdoptedMachines == 2 && unwiped() == Vector<uint128_t> {0, 0xA1, 0xB1} && stringContains(failure, "cannot tell which of the two it wiped"),
                   "remove_local_cluster_names_both_clones_with_one_address");
      // The clone is back at a new address, which the declared one does not have.
      site.topology.machines[1] = member(0xB1, declare("10.0.0.13", "ssh-ed25519 AAAAa"));
      hooks = {};
      hooks.unreachableAddress = "10.0.0.11"_ctv;
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(ok && hooks.stopAdoptedCalls == 4 && summary.wipedAdoptedMachines == 3 && summary.unwipedAdoptedMachines.empty(), "remove_local_cluster_wipes_a_clone_at_its_new_address");
      site.machines.push_back(declare("10.0.0.14", "ssh-ed25519 AAAAa"));
      hooks = {};
      hooks.unreachableAddress = "10.0.0.11"_ctv;
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(!ok && unwiped() == Vector<uint128_t> {0}, "remove_local_cluster_names_a_declared_clone_that_is_no_member");

      // C is away and nothing declares it. The one at its address is another one.
      site.machines = {a, declare("10.0.0.12", "ssh-ed25519 AAAAnew")};
      site.topology.machines = {member(0xA1, a), member(0xC1, c), member(0xD1, declare("10.0.0.12", "ssh-ed25519 AAAAd"))};
      hooks = {};
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(ok && hooks.stopAdoptedCalls == 4 && summary.wipedAdoptedMachines == 4 && summary.unwipedAdoptedMachines.empty(), "remove_local_cluster_wipes_members_that_nothing_declares");
      site.machines = {a};
      site.topology.machines.resize(2);
      hooks = {};
      hooks.unreachableAddress = "10.0.0.12"_ctv;
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(!ok && unwiped() == Vector<uint128_t> {0xC1} && stringContains(failure, "10.0.0.12 machineUUID=0xc1"), "remove_local_cluster_names_a_member_that_nothing_declares");

      // The included local machine is one that nothing declares, and is wiped.
      site.includeLocalMachine = true;
      hooks = {};
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure, nullptr, false, 0xC1);
      suite.expect(ok && hooks.stopLocalCalls == 1 && hooks.stopAdoptedCalls == 1, "remove_local_cluster_wipes_its_local_member_once");
      hooks = {};
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(ok && hooks.stopLocalCalls == 1 && hooks.stopAdoptedCalls == 2, "remove_local_cluster_wipes_a_member_that_is_not_the_local_one");
      site.topology.machines.push_back(member(0xE1, declare("10.0.0.15", "ssh-ed25519 AAAAe")));
      hooks = {};
      hooks.unreachableAddress = "10.0.0.12"_ctv;
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure, nullptr, false, 0xC1);
      suite.expect(ok && hooks.stopLocalCalls == 1 && hooks.stopAdoptedCalls == 2 && summary.unwipedAdoptedMachines.empty(), "remove_local_cluster_wipes_the_others_that_nothing_declares");
      site.includeLocalMachine = false;

      // Both clones are declared by UUID at one address, where only one is.
      site.machines = {a, a, c};
      site.machines[0].uuid = 0xA1;
      site.machines[1].uuid = 0xB1;
      site.topology.machines = {member(0xA1, a), member(0xB1, a), member(0xC1, c)};
      hooks = {};
      ok = mothershipRemoveClusterRuntime(site, hooks, summary, &failure);
      suite.expect(!ok && unwiped() == Vector<uint128_t> {0xA1, 0xB1}, "remove_local_cluster_credits_no_clone_by_its_uuid");

      // C joined, and the command that added it stored nothing.
      site.machines = {a};
      site.topology.machines = {member(0xA1, a), member(0xB1, declare("10.0.0.11", "ssh-ed25519 AAAAb"))};
      site.topology.version = 4;
      ClusterTopology now = site.topology;
      now.machines = {member(0xA1, a), member(0xC1, c)};
      now.version = 5;
      MothershipProdigyCluster taken = site;
      suite.expect(mothershipTakeMembersBeforeRemoval(taken, now) && taken.topology.machines.size() == 3 && taken.topology.machines[2].uuid == 0xC1 && taken.topology.machines[1].uuid == 0xB1,
                   "removal_takes_members_that_the_record_lacks");
      suite.expect(mothershipTakeMembersBeforeRemoval(taken, now) == false, "removal_takes_missing_members_once");
      hooks = {};
      ok = mothershipRemoveClusterRuntime(taken, hooks, summary, &failure);
      suite.expect(ok && hooks.stopAdoptedCalls == 3, "removal_wipes_members_that_the_record_lacked");
      now.version = 3;
      taken = site;
      suite.expect(mothershipTakeMembersBeforeRemoval(taken, now) == false && taken.topology == site.topology, "removal_takes_nothing_from_an_older_topology");

      // The creation failed after its seed was recorded, before it had a UUID.
      taken.machines = {a};
      taken.topology.machines = {member(0, a)};
      now.machines = {member(0xA1, a)};
      now.version = 5;
      hooks = {};
      suite.expect(mothershipTakeMembersBeforeRemoval(taken, now) && taken.topology.machines.size() == 1 && taken.topology.machines[0].uuid == 0xA1 && mothershipTakeMembersBeforeRemoval(taken, now) == false &&
                       mothershipRemoveClusterRuntime(taken, hooks, summary, &failure) && hooks.stopAdoptedCalls == 1,
                   "removal_knows_the_seed_of_a_failed_creation_by_its_uuid");

      // B, a clone, joined unrecorded, and D never became a member.
      const auto cloneB = declare("10.0.0.11", "ssh-ed25519 AAAAa"), cloneD = declare("10.0.0.16", "ssh-ed25519 AAAAa");
      taken.machines = {a, cloneD};
      taken.topology.machines = {member(0xA1, a)};
      now.machines = {member(0xA1, a), member(0xB1, cloneB)};
      now.version = 6;
      suite.expect(mothershipTakeMembersBeforeRemoval(taken, now) && taken.machines.size() == 3 && taken.machines[1].ssh.address.equals("10.0.0.16"_ctv) && taken.machines[2].uuid == 0xB1 &&
                       mothershipTakeMembersBeforeRemoval(taken, now) == false,
                   "removal_declares_a_member_that_joined_unrecorded");
      hooks = {};
      suite.expect(mothershipRemoveClusterRuntime(taken, hooks, summary, &failure) && hooks.stopAdoptedCalls == 3, "removal_wipes_the_clone_that_is_no_member_too");
      hooks = {};
      hooks.unreachableAddress = "10.0.0.16"_ctv;
      suite.expect(!mothershipRemoveClusterRuntime(taken, hooks, summary, &failure) && unwiped() == Vector<uint128_t> {0}, "removal_names_the_clone_that_is_no_member");

      // B got the host key of C and later its address, while C is away.
      const auto rekeyedB = declare("10.0.0.11", "ssh-ed25519 AAAAc");
      taken.machines = {rekeyedB, c};
      taken.topology.machines = {member(0xB1, declare("10.0.0.12", "ssh-ed25519 AAAAb")), member(0xC1, c)};
      hooks = {};
      hooks.unreachableAddress = "10.0.0.11"_ctv;
      suite.expect(!mothershipRemoveClusterRuntime(taken, hooks, summary, &failure) && unwiped() == Vector<uint128_t> {0, 0xB1, 0xC1} &&
                       mothershipIsSameSSHEndpoint(summary.unwipedAdoptedMachines[1].machine.ssh, summary.unwipedAdoptedMachines[2].machine.ssh),
                   "removal_names_two_members_that_share_a_newer_host_key");

      // D never became a member and is dead. The operator can still name it.
      const auto d = declare("10.0.0.16", "ssh-ed25519 AAAAd");
      site.clusterUUID = 0x51;
      site.topology.machines = {member(0xA1, a)};
      Vector<MothershipUnwipedMachine> left(2);
      left[0].machine = d;
      left[1].machine = a;
      mothershipIdentifyUnwipedMachines(site, {}, left);
      const uint128_t named = left[0].machine.uuid;
      suite.expect(named != 0 && left[1].machine.uuid == 0xA1, "removal_names_a_machine_that_is_no_member");
      left[0].machine.uuid = 0;
      mothershipIdentifyUnwipedMachines(site, {}, left);
      suite.expect(left[0].machine.uuid == named, "removal_names_a_machine_that_is_no_member_the_same_each_time");
      Vector<MothershipProdigyClusterMachine> declared = {a, d};
      Vector<MothershipProdigyClusterMachine> confirmed = {left[0].machine};
      mothershipDropGoneMachines(declared, confirmed, site.topology.machines);
      suite.expect(declared.size() == 1 && declared[0].ssh.address.equals("10.0.0.10"_ctv), "confirmed_machine_that_is_no_member_is_dropped");
      // Also if the failed creation recorded it as its seed.
      taken.machines = {d};
      taken.topology.machines = {member(0, d)};
      mothershipDropSeedsWithoutUUID(taken);
      mothershipDropGoneMachines(taken.machines, confirmed, taken.topology.machines);
      suite.expect(taken.machines.empty() && taken.topology.machines.empty(), "confirmed_seed_that_is_no_member_is_dropped");
      left[0].machine = declare("10.0.0.17", "ssh-ed25519 AAAAa");
      mothershipIdentifyUnwipedMachines(site, {}, left);
      suite.expect(left[0].machine.uuid == 0 && left[1].machine.uuid == 0xA1, "removal_names_no_older_address_of_a_member");
    }

    // One dead machine does not keep the others from being wiped, and the
    // removal then fails with its name and the way to settle it.
    cluster.name = "site"_ctv;
    cluster.machines[0].uuid = 0x2a;
    cluster.machines.push_back(makeAdoptedMachine("10.0.0.21"_ctv, true));
    hooks = {};
    hooks.unreachableAddress = "10.0.0.20"_ctv;
    ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(!ok && hooks.stopAdoptedCalls == 2 && summary.wipedAdoptedMachines == 1, "remove_local_cluster_goes_on_past_an_unreachable_machine");
    suite.expect(summary.wipedMachines.size() == 1 && summary.wipedMachines[0].ssh.address.equals("10.0.0.21"_ctv), "remove_local_cluster_names_what_was_wiped");
    suite.expect(summary.unwipedAdoptedMachines.size() == 1 && summary.unwipedAdoptedMachines[0].machine.uuid == 0x2a &&
                     stringContains(failure, "10.0.0.20 machineUUID=") && stringContains(failure, "adopted wipe failed") &&
                     stringContains(failure, "confirmMachineGone site [machineUUID]") && !stringContains(failure, "10.0.0.21"),
                 "remove_local_cluster_names_what_was_not_wiped");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.10"_ctv, true, ClusterMachineBacking::cloud));

    ClusterMachine adoptedTopologyMachine = makeTopologyMachine("10.0.1.11"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::owned);
    cluster.topology.machines.push_back(adoptedTopologyMachine);

    ClusterMachine createdMachineA = makeTopologyMachine("i-created-1"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachineA.cloud.cloudID = "i-created-1"_ctv;
    cluster.topology.machines.push_back(createdMachineA);

    ClusterMachine createdMachineADuplicate = createdMachineA;
    cluster.topology.machines.push_back(createdMachineADuplicate);

    ClusterMachine createdMachineB = makeTopologyMachine("i-created-2"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachineB.cloud.cloudID = "i-created-2"_ctv;
    cluster.topology.machines.push_back(createdMachineB);

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_remote_mixed_cluster_ok");
    suite.expect(failure.size() == 0, "remove_remote_mixed_cluster_no_failure");
    suite.expect(summary.stoppedLocalMachine == false, "remove_remote_mixed_cluster_no_local_machine");
    suite.expect(summary.wipedAdoptedMachines == 2, "remove_remote_mixed_cluster_wiped_two_adopted");
    suite.expect(summary.destroyedCreatedCloudMachines == 2, "remove_remote_mixed_cluster_destroyed_two_created");
    suite.expect(hooks.stopAdoptedCalls == 2, "remove_remote_mixed_cluster_adopted_called_twice");
    suite.expect(hooks.destroyCreatedCalls == 1, "remove_remote_mixed_cluster_destroy_called_once");
    suite.expect(equalStrings(hooks.stoppedAdoptedSSHAddresses, {"10.0.1.10", "10.0.1.11"}), "remove_remote_mixed_cluster_adopted_targets");
    suite.expect(equalStrings(hooks.destroyedCreatedCloudIDs, {"i-created-1", "i-created-2"}), "remove_remote_mixed_cluster_created_targets");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "adopted", "adopted", "destroy"}), "remove_remote_mixed_cluster_call_order");
  }

  // Without a provider there is nothing to freeze, sweep or destroy, and one
  // dead machine keeps none of the others from being wiped.
  {
    MothershipProdigyCluster cluster = {};
    cluster.name = "homelab"_ctv;
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    for (const char *address : {"10.0.2.10", "10.0.2.11", "10.0.2.12"})
    {
      cluster.machines.push_back(makeAdoptedMachine(String(address), true));
      cluster.machines.back().uuid = cluster.machines.size();
      cluster.topology.machines.push_back(makeTopologyMachine(String(address), ClusterMachineSource::adopted, ClusterMachineBacking::owned));
      cluster.topology.machines.back().uuid = cluster.machines.size();
    }
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    hooks.unreachableAddress = "10.0.2.10"_ctv;
    suite.expect(!mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) && hooks.stopAdoptedCalls == 3 &&
                     summary.wipedAdoptedMachines == 2 && stringContains(failure, "confirmMachineGone homelab [machineUUID]") &&
                     stringContains(failure, "10.0.2.10 machineUUID=") && !stringContains(failure, "10.0.2.11"),
                 "remove_without_provider_goes_on_past_an_unreachable_machine");
    suite.expect(hooks.freezes == 0 && hooks.destroyCreatedCalls == 0 && hooks.clearAdoptedProviderTagsCalls == 0,
                 "remove_without_provider_asks_no_provider");
    hooks = {};
    failure.clear();
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) && failure.empty() && summary.wipedAdoptedMachines == 3 &&
                     hooks.freezes == 0 && hooks.destroyCreatedCalls == 0 && equalStrings(hooks.callOrder, {"dns", "adopted", "adopted", "adopted"}),
                 "remove_without_provider_wipes_every_machine");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x4321;
    cluster.lastRefreshFailure = "creation interrupted"_ctv;
    cluster.machines.push_back(makeAdoptedMachine("adopted"_ctv, false, ClusterMachineBacking::cloud));
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    FakeRemoveHooks late;
    late.failLiveTopologyRead = true;
    late.sweepFindsByCall.push_back(0);
    late.sweepFindsByCall.push_back(2);
    suite.expect(mothershipRemoveClusterRuntime(cluster, late, summary, &failure) &&
                     late.sweptUUID == cluster.clusterUUID && summary.destroyedCreatedCloudMachines == 2 &&
                     late.destroyCreatedCalls == 4 && !late.liveTopologyReads && !late.freezes && !late.checkpoint.removalCommitted &&
                     !late.removeDNSCalls && !late.subnetReads && !late.stopAdoptedCalls && late.stoppedSSHAddresses.empty(),
                 "open_purchase_finds_late_machines_without_other_teardown");
    for (size_t i = 0; i < late.sweepRequestedByCall.size(); ++i)
      suite.expect(late.sweepRequestedByCall[i] && !late.namedMachinesByCall[i] &&
                       equalStrings(late.sweepExclusionsByCall[i], {"adopted"}),
                   "open_purchase_excludes_adopted_machine_every_round");

    FakeRemoveHooks ending;
    ending.alreadyShuttingDown = true;
    suite.expect(mothershipRemoveClusterRuntime(cluster, ending, summary, &failure) &&
                     summary.convergedBySweep && !summary.destroyedCreatedCloudMachines && summary.openPurchaseWarning.empty(),
                 "open_purchase_confirms_disappearance_without_another_delete");
    FakeRemoveHooks partial;
    partial.alreadyShuttingDown = true;
    partial.failList = true;
    suite.expect(!mothershipRemoveClusterRuntime(cluster, partial, summary, &failure, nullptr, true) &&
                     stringContains(failure, "provider list failed") && summary.openPurchaseWarning.empty(),
                 "open_purchase_incomplete_inventory_after_sighting_keeps_record_even_with_override");

    for (bool overrideRemoval : {false, true})
    {
      FakeRemoveHooks empty;
      suite.expect(mothershipRemoveClusterRuntime(cluster, empty, summary, &failure, nullptr, overrideRemoval) == overrideRemoval &&
                       summary.convergedBySweep && empty.destroyCreatedCalls == 2 &&
                       (overrideRemoval ? stringContains(summary.openPurchaseWarning, "no machine found") &&
                                          stringContains(summary.openPurchaseWarning, "4321")
                                        : stringContains(failure, "--brains-unreachable")),
                   "open_purchase_empty_requires_operator_confirmation");
      FakeRemoveHooks unavailable;
      unavailable.failList = true;
      suite.expect(mothershipRemoveClusterRuntime(cluster, unavailable, summary, &failure, nullptr, overrideRemoval) == overrideRemoval &&
                       unavailable.destroyCreatedCalls == 1 && !summary.convergedBySweep &&
                       (overrideRemoval ? stringContains(summary.openPurchaseWarning, "could not list") &&
                                          stringContains(summary.openPurchaseWarning, "4321")
                                        : stringContains(failure, "provider list failed")),
                   "open_purchase_failed_list_requires_operator_confirmation");
      FakeRemoveHooks refused;
      refused.failDestroyCalls = 1;
      suite.expect(!mothershipRemoveClusterRuntime(cluster, refused, summary, &failure, nullptr, overrideRemoval) &&
                       stringContains(failure, "provider destroy failed") && !refused.checkpoint.removalCommitted,
                   "open_purchase_failed_delete_keeps_record_even_with_override");
    }
    cluster.machines[0].isBrain = true;
    FakeRemoveHooks adopted;
    adopted.failLiveTopologyRead = true;
    suite.expect(!mothershipRemoveClusterRuntime(cluster, adopted, summary, &failure) &&
                     adopted.liveTopologyReads == 1 && !adopted.destroyCreatedCalls,
                 "listed_brain_with_failed_refresh_is_not_an_open_purchase");
  }

  // Removal reads the topology Brain holds before any teardown and destroys
  // the machines it names, including ones bought after the registry's
  // snapshot.  It never changes Brain's machine schema budgets (the hooks
  // offer no way to), so a removal that fails leaves nothing to restore.
  // Every provider's cluster runs the tag sweep owner when it has no
  // adopted machine, and a Brain that cannot be reached does not block
  // removal.
  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::aws;
    cluster.clusterUUID = 0x4321;
    ClusterMachine recorded = makeTopologyMachine("i-recorded"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    recorded.cloud.cloudID = "i-recorded"_ctv;
    cluster.topology.machines.push_back(recorded);

    FakeRemoveHooks hooks = {};
    hooks.hasLiveTopology = true;
    hooks.liveTopology.machines.push_back(recorded);
    ClusterMachine bought = makeTopologyMachine("i-bought-after-snapshot"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    bought.cloud.cloudID = "i-bought-after-snapshot"_ctv;
    hooks.liveTopology.machines.push_back(bought);
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) &&
                     hooks.liveTopologyReads == 1 && hooks.readLiveTopologyBeforeAnyTeardown && summary.liveTopologyRead,
                 "remove_remote_cluster_reads_the_live_topology_before_teardown");
    suite.expect(equalStrings(hooks.destroyedCreatedCloudIDs, {"i-recorded", "i-bought-after-snapshot"}),
                 "remove_remote_cluster_destroys_machines_bought_after_the_registry_snapshot");
    // An empty first sweep proves nothing (on AWS a machine just destroyed
    // is no longer listed once shutting-down): converged only after a wait
    // and a second empty sweep.
    suite.expect(summary.convergedBySweep && summary.cleanupSweeps == 2 && hooks.destroyCreatedCalls == 2 &&
                     equalStrings(hooks.fullOrder, {"stop", "stop", "destroy", "wait", "destroy"}) &&
                     hooks.waitsBeforeSweep.size() == 1 && hooks.waitsBeforeSweep[0] == mothershipRemovalSweepQuietMs &&
                     mothershipRemovalSweepQuietMs >= 60'000,
                 "remove_remote_cluster_converges_only_after_two_empty_sweeps_a_wait_apart");
  }

  // Removal does not freeze provisioning.  Only a Brain buys: removal
  // stops every Brain first, then the first round destroys the named
  // machines and sweeps the tag, and removal repeats the sweep until two in
  // a row find nothing, so nothing bought is still landing.
  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::aws;
    cluster.clusterUUID = 0x4324;
    ClusterMachine brain = makeTopologyMachine("i-brain"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    brain.cloud.cloudID = "i-brain"_ctv;
    cluster.topology.machines.push_back(brain);

    // The first sweep finds two machines bought before the Brains stopped,
    // the second one more that was still landing, then two find nothing.
    FakeRemoveHooks hooks = {};
    hooks.sweepFindsByCall.push_back(2);
    hooks.sweepFindsByCall.push_back(1);
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    const bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    std::printf("remove sweeps ok=%d calls=%u sweeps=%u destroyed=%u converged=%d failure=%s\n", int(ok), hooks.destroyCreatedCalls,
                summary.cleanupSweeps, summary.destroyedCreatedCloudMachines, int(summary.convergedBySweep), failure.c_str());
    suite.expect(ok && hooks.destroyCreatedCalls == 4 && summary.cleanupSweeps == 4 && summary.convergedBySweep &&
                     summary.destroyedCreatedCloudMachines == 4 && hooks.waitsBeforeSweep.size() == 3 &&
                     hooks.namedMachinesByCall.size() == 4 && hooks.namedMachinesByCall[0] == 1 &&
                     hooks.namedMachinesByCall[1] == 0 && hooks.namedMachinesByCall[2] == 0 && hooks.namedMachinesByCall[3] == 0,
                 "remove_cluster_sweeps_until_no_brain_is_left_to_buy");

    // An empty sweep followed by one that finds a machine starts the count
    // again.
    FakeRemoveHooks late = {};
    late.sweepFindsByCall.push_back(0);
    late.sweepFindsByCall.push_back(1);
    summary = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, late, summary, &failure) && late.destroyCreatedCalls == 4 &&
                     summary.convergedBySweep,
                 "remove_cluster_restarts_the_empty_sweep_count_when_a_late_machine_lands");

    // A cluster still growing after the last sweep fails removal, so it
    // stays registered for another removal.
    FakeRemoveHooks growing = {};
    growing.sweepAlwaysFinds = 1;
    summary = {};
    failure.clear();
    const bool grew = mothershipRemoveClusterRuntime(cluster, growing, summary, &failure);
    std::printf("remove growing ok=%d calls=%u converged=%d failure=%s\n", int(grew), growing.destroyCreatedCalls,
                int(summary.convergedBySweep), failure.c_str());
    suite.expect(grew == false && growing.destroyCreatedCalls == 6 && summary.convergedBySweep == false &&
                     summary.lastSweepDestroyed == 1 && stringContains(failure, "still being bought"),
                 "remove_cluster_reports_a_cluster_that_keeps_buying");

    // An adopted machine can still carry the tag. Freeze before DNS
    // and destroy only what the Brain reported.
    MothershipProdigyCluster mixed = cluster;
    mixed.machines.push_back(makeAdoptedMachine("10.0.2.10"_ctv, true));
    FakeRemoveHooks adopted = {};
    adopted.sweepAlwaysFinds = 1;
    summary = {};
    const bool mixedOk = mothershipRemoveClusterRuntime(mixed, adopted, summary, &failure);
    suite.expect(mixedOk && adopted.freezes == 1 && !adopted.thaws && summary.liveTopologyRead && equalStrings(adopted.fullOrder, {"wipe", "destroy"}) &&
                     equalStrings(adopted.callOrder, {"dns", "adopted", "destroy"}) && summary.stoppedBrainMachines == 0 &&
                     equalStrings(adopted.destroyedCreatedCloudIDs, {"i-brain"}),
                 "remove_unsweepable_mixed_cluster_freezes_before_dns");
    suite.expect(adopted.destroyCreatedCalls == 1 && adopted.sweepRequestedByCall.size() == 1 && adopted.sweepRequestedByCall[0] == false &&
                     summary.sweepUnavailable && summary.convergedBySweep == false,
                 "remove_mixed_cluster_whose_adopted_machine_keeps_its_tag_is_never_swept");

    // Its adopted Brain being unreachable to a stop changes nothing: no stop
    // is made.
    FakeRemoveHooks unreachableAdopted = {};
    unreachableAdopted.unreachableSSHAddresses.push_back("10.0.2.10"_ctv);
    summary = {};
    suite.expect(mothershipRemoveClusterRuntime(mixed, unreachableAdopted, summary, &failure) &&
                     unreachableAdopted.stoppedSSHAddresses.empty(),
                 "remove_unsweepable_cluster_never_stops_a_brain");

    FakeRemoveHooks mixedFails = {};
    mixedFails.failDestroyCalls = 1;
    mixedFails.frozen.hasTopology = true;
    mixedFails.frozen.topology.machines.push_back(brain);
    mixedFails.frozen.topology.machines[0].cloud.cloudID = "i-live"_ctv;
    mixedFails.frozen.retirements.push_back({.machineUUID = 123, .cloudID = "i-retiring"_ctv});
    mixedFails.frozen.pendingMachines.push_back({.cloudID = "i-pending"_ctv});
    auto& confirmed = mixedFails.frozen.purchases.emplace_back();
    confirmed.count = 2;
    confirmed.launchTokens = {"first"_ctv, "second"_ctv};
    confirmed.cloudIDs = {"i-pending"_ctv, "i-confirmed"_ctv};
    FakeRemoveHooks mixedRetry = {};
    mixedRetry.failFreeze = mixedRetry.failDNSCleanup = true;
    suite.expect(!mothershipRemoveClusterRuntime(mixed, mixedFails, summary, &failure) &&
                     stringContains(failure, "provider destroy failed") && !mixedFails.thaws &&
                     mixedFails.checkpoint.removalCommitted &&
                     mothershipRemoveClusterRuntime(mixedFails.checkpoint, mixedRetry, summary, &failure) &&
                     !mixedRetry.freezes && !mixedRetry.removeDNSCalls &&
                     equalStrings(mixedRetry.destroyedCreatedCloudIDs, {"i-live", "i-retiring", "i-pending", "i-confirmed"}),
                 "remove_retry_offline_uses_committed_live_ids_only");

    FakeRemoveHooks lost = {};
    lost.lostCommit = true;
    suite.expect(!mothershipRemoveClusterRuntime(mixed, lost, summary, &failure) && !lost.thaws &&
                     !lost.stopAdoptedCalls && !lost.destroyCreatedCalls && stringContains(failure, "checkpoint uncertain"),
                 "remove_uncertain_checkpoint_cannot_thaw_or_wipe");

    // Without a provider nothing can be bought: no Brain is needed.
    MothershipProdigyCluster sshOnly = {};
    sshOnly.deploymentMode = MothershipClusterDeploymentMode::remote;
    sshOnly.clusterUUID = 0x4326;
    sshOnly.machines.push_back(makeAdoptedMachine("10.0.5.1"_ctv, true));
    FakeRemoveHooks noProvider = {};
    noProvider.failFreeze = true;
    suite.expect(mothershipRemoveClusterRuntime(sshOnly, noProvider, summary, &failure) && noProvider.freezes == 0 &&
                     equalStrings(noProvider.callOrder, {"dns", "adopted"}) && !summary.removedWithoutBrains,
                 "remove_ssh_only_cluster_needs_no_freeze");

    // Brains that cannot answer: only the operator's option gets past the
    // freeze. It stops Prodigy everywhere first, destroys the registry's own
    // machines by ID, never sweeps, and records what may remain.
    FakeRemoveHooks noAnswer = {};
    noAnswer.failFreeze = true;
    suite.expect(!mothershipRemoveClusterRuntime(mixed, noAnswer, summary, &failure) && stringContains(failure, "--brains-unreachable") &&
                     noAnswer.fullOrder.empty() && noAnswer.callOrder.empty() && !summary.removedWithoutBrains,
                 "remove_unanswered_freeze_names_the_operator_option");
    FakeRemoveHooks offline = {};
    offline.failFreeze = offline.failDNSCleanup = true;
    offline.unreachableSSHAddresses.push_back("i-brain"_ctv);
    offline.sweepAlwaysFinds = 1;
    suite.expect(mothershipRemoveClusterRuntime(mixed, offline, summary, &failure, nullptr, true) && summary.removedWithoutBrains &&
                     equalStrings(offline.fullOrder, {"stop", "stop", "wipe", "destroy"}) && summary.unconfirmedBrainStops == 1 &&
                     equalStrings(offline.destroyedCreatedCloudIDs, {"i-brain"}) && offline.sweepRequestedByCall.size() == 1 &&
                     !offline.sweepRequestedByCall[0] && !offline.checkpoint.removalCommitted &&
                     summary.freezeFailure.size() > 0 && summary.dnsTeardownFailure == "dns cleanup failed"_ctv &&
                     !summary.dnsTeardownCompleted,
                 "remove_brains_unreachable_destroys_registry_ids_exactly_and_reports_what_may_remain");
    FakeRemoveHooks stillRunning = {};
    stillRunning.failFreeze = true;
    stillRunning.unreachableSSHAddresses.push_back("10.0.2.10"_ctv);
    suite.expect(!mothershipRemoveClusterRuntime(mixed, stillRunning, summary, &failure, nullptr, true) &&
                     !stillRunning.stopAdoptedCalls && !stillRunning.destroyCreatedCalls &&
                     stringContains(failure, "cannot confirm Prodigy stopped"),
                 "remove_brains_unreachable_fails_before_teardown_while_an_adopted_brain_may_run");
    FakeRemoveHooks answered = {};
    answered.failDNSCleanup = true;
    suite.expect(!mothershipRemoveClusterRuntime(mixed, answered, summary, &failure, nullptr, true) && answered.freezes == 1 &&
                     answered.thaws == 1 && !answered.stopAdoptedCalls && !summary.removedWithoutBrains,
                 "remove_brains_unreachable_still_uses_a_brain_that_answers");

    // Resuming after the DNS teardown finds every Brain already wiped.
    const String mixedUUID = "0x4324"_ctv;
    FakeRemoveHooks resumed = {};
    resumed.failFreeze = resumed.failDNSCleanup = true;
    suite.expect(mothershipRemoveClusterRuntime(mixed, resumed, summary, &failure, &mixedUUID) && !resumed.removeDNSCalls &&
                     summary.removedWithoutBrains && summary.dnsTeardownCompleted &&
                     equalStrings(resumed.fullOrder, {"stop", "stop", "wipe", "destroy"}),
                 "remove_resume_after_dns_teardown_works_with_wiped_brains");
    FakeRemoveHooks refused = {};
    refused.refuseFreeze = true;
    suite.expect(!mothershipRemoveClusterRuntime(mixed, refused, summary, &failure, &mixedUUID) && refused.fullOrder.empty() &&
                     stringContains(failure, "freeze refused"),
                 "remove_resume_never_overrides_a_master_that_refuses_the_freeze");

    // A machine only the registry names is left alone and reported.
    FakeRemoveHooks moved = {};
    moved.frozen.hasTopology = true;
    moved.frozen.topology.machines.push_back(brain);
    moved.frozen.topology.machines[0].cloud.cloudID = "i-replacement"_ctv;
    suite.expect(mothershipRemoveClusterRuntime(mixed, moved, summary, &failure) &&
                     equalStrings(moved.destroyedCreatedCloudIDs, {"i-replacement"}) &&
                     equalStrings(summary.unreportedCreatedCloudIDs, {"i-brain"}),
                 "remove_reports_registry_machines_the_frozen_cluster_does_not_name");

    for (unsigned scenario = 0; scenario < 7; ++scenario)
    {
      FakeRemoveHooks bad = {};
      bad.failFreeze = scenario == 0;
      bad.failDNSCleanup = scenario == 1 || scenario == 2;
      bad.failThaw = scenario == 2;
      bad.failCommit = scenario == 3;
      bad.frozen.unprovenPurchases = scenario == 4;
      if (scenario == 5)
      {
        auto& unknown = bad.frozen.purchases.emplace_back();
        unknown.count = 1;
        unknown.launchTokens.push_back("unknown"_ctv);
      }
      if (scenario == 6)
      {
        mixed.machines[0].uuid = 99;
        bad.frozen.retirements.push_back({.machineUUID = 99, .cloudID = "i-adopted"_ctv});
      }
      suite.expect(!mothershipRemoveClusterRuntime(mixed, bad, summary, &failure) &&
                       bad.freezes == 1 && bad.thaws == 1 && !bad.stopAdoptedCalls && !bad.destroyCreatedCalls &&
                       (scenario != 2 || stringContains(failure, "thaw failed")),
                   "remove_failure_before_commit_thaws_and_preserves_adopted");
    }

    // A swept cluster stops every Brain, adopted or created, before wiping
    // or destroying anything; an adopted Brain that cannot be confirmed
    // stopped fails removal before anything is wiped or destroyed, and a
    // created one is destroyed.
    MothershipProdigyCluster vultrStop = cluster;
    vultrStop.provider = MothershipClusterProvider::vultr;
    vultrStop.machines.push_back(makeAdoptedMachine("10.0.3.11"_ctv, true, ClusterMachineBacking::cloud));
    vultrStop.machines.back().cloud.cloudID = "vm-released"_ctv;
    FakeRemoveHooks vultrStops = {};
    summary = {};
    suite.expect(mothershipRemoveClusterRuntime(vultrStop, vultrStops, summary, &failure) && vultrStops.fullOrder.size() >= 4 &&
                     vultrStops.fullOrder[0] == "stop"_ctv && vultrStops.fullOrder[1] == "stop"_ctv && vultrStops.fullOrder[2] == "wipe"_ctv &&
                     equalStrings(vultrStops.stoppedSSHAddresses, {"10.0.3.11", "i-brain"}) && summary.stoppedBrainMachines == 2,
                 "remove_swept_mixed_cluster_stops_every_brain_before_any_wipe_or_destroy");
    suite.expect(vultrStops.sweepExclusionsByCall.size() == 2 &&
                     equalStrings(vultrStops.sweepExclusionsByCall[0], {"vm-released"}) &&
                     equalStrings(vultrStops.sweepExclusionsByCall[1], {"vm-released"}) &&
                     equalStrings(vultrStops.destroyedCreatedCloudIDs, {"i-brain"}),
                 "remove_excludes_released_vm_by_cloud_id_from_every_tag_sweep");
    FakeRemoveHooks vultrUnreachable = {};
    vultrUnreachable.unreachableSSHAddresses.push_back("10.0.3.11"_ctv);
    summary = {};
    suite.expect(mothershipRemoveClusterRuntime(vultrStop, vultrUnreachable, summary, &failure) == false &&
                     equalStrings(vultrUnreachable.fullOrder, {"stop"}) && stringContains(failure, "cannot confirm Prodigy stopped"),
                 "remove_cluster_fails_before_teardown_when_an_adopted_brain_keeps_running");
    FakeRemoveHooks vultrRetry = {};
    summary = {};
    suite.expect(mothershipRemoveClusterRuntime(vultrStop, vultrRetry, summary, &failure) && summary.convergedBySweep,
                 "remove_swept_mixed_cluster_retry_after_a_failed_stop_completes");
    FakeRemoveHooks unreachableCreated = {};
    unreachableCreated.unreachableSSHAddresses.push_back("i-brain"_ctv);
    summary = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, unreachableCreated, summary, &failure) &&
                     summary.unconfirmedBrainStops == 1 && unreachableCreated.namedMachinesByCall.size() > 0 &&
                     unreachableCreated.namedMachinesByCall[0] == 1,
                 "remove_cluster_destroys_a_created_brain_it_cannot_reach");

    // An all-created cluster whose sweep fails part way is re-runnable: the
    // retry stops its Brains again, sweeps and converges.
    FakeRemoveHooks createdFails = {};
    createdFails.failDestroyCalls = 1;
    summary = {};
    const bool createdFirst = mothershipRemoveClusterRuntime(cluster, createdFails, summary, &failure);
    FakeRemoveHooks createdRetry = {};
    summary = {};
    suite.expect(createdFirst == false && mothershipRemoveClusterRuntime(cluster, createdRetry, summary, &failure) &&
                     summary.convergedBySweep && createdRetry.stoppedSSHAddresses.size() == 1,
                 "remove_all_created_cluster_retry_after_a_failed_destroy_completes");

    // A Vultr mixed cluster whose adopted VMs had the cluster tag cleared is
    // swept, and one that keeps buying fails removal.
    MothershipProdigyCluster vultrMixed = cluster;
    vultrMixed.provider = MothershipClusterProvider::vultr;
    vultrMixed.machines.push_back(makeAdoptedMachine("10.0.3.10"_ctv, true, ClusterMachineBacking::cloud));
    FakeRemoveHooks vultrGrowing = {};
    vultrGrowing.sweepAlwaysFinds = 1;
    summary = {};
    failure.clear();
    suite.expect(mothershipRemoveClusterRuntime(vultrMixed, vultrGrowing, summary, &failure) == false &&
                     vultrGrowing.clearAdoptedProviderTagsCalls == 1 && vultrGrowing.sweepRequestedByCall.size() > 1 &&
                     vultrGrowing.sweepRequestedByCall[0] && stringContains(failure, "still being bought"),
                 "remove_vultr_mixed_cluster_with_cleared_tags_is_swept_and_fails_while_growing");
  }

  // An adopted machine the registry misses may still carry the tag, and only
  // the live topology could name it. Without that read nothing is swept.
  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x4327;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.23"_ctv, true, ClusterMachineBacking::cloud));
    ClusterMachine created = makeTopologyMachine("i-created"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    created.cloud.cloudID = "i-created"_ctv;
    cluster.topology.machines.push_back(created);
    FakeRemoveHooks hooks = {};
    hooks.failLiveTopologyRead = true;
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, nullptr, true) && hooks.destroyCreatedCalls == 1 &&
                     hooks.sweepRequestedByCall.size() == 1 && !hooks.sweepRequestedByCall[0] &&
                     equalStrings(hooks.destroyedCreatedCloudIDs, {"i-created"}) &&
                     equalStrings(hooks.clearedAdoptedProviderCloudIDs, {"10.0.1.23"}) && hooks.freezes == 0 && hooks.thaws == 0 &&
                     summary.removedWithoutBrains && summary.sweepUnavailable && summary.freezeFailure == "brain unreachable"_ctv,
                 "remove_cluster_with_adopted_machines_is_never_swept_without_its_live_topology");

    // Without the operator's option nothing is touched, whether or not the
    // registry records an adopted machine.
    MothershipProdigyCluster allCreated = cluster;
    allCreated.machines.clear();
    for (const MothershipProdigyCluster *target : {&cluster, &allCreated})
    {
      FakeRemoveHooks refused = {};
      refused.failLiveTopologyRead = true;
      suite.expect(!mothershipRemoveClusterRuntime(*target, refused, summary, &failure) && refused.callOrder.empty() &&
                       refused.fullOrder.empty() && stringContains(failure, "brain unreachable") &&
                       stringContains(failure, "adopted machine that this registry does not record") &&
                       stringContains(failure, "--brains-unreachable") && stringContains(failure, "only the 1 created machines"),
                   "remove_without_live_topology_changes_nothing_and_names_what_is_unknown");
    }
    const String uuid = "0x4327"_ctv;
    for (bool resumed : {false, true})
    {
      FakeRemoveHooks exact = {};
      exact.failLiveTopologyRead = true;
      suite.expect(mothershipRemoveClusterRuntime(allCreated, exact, summary, &failure, resumed ? &uuid : nullptr, !resumed) &&
                       exact.sweepRequestedByCall.size() == 1 && !exact.sweepRequestedByCall[0] &&
                       equalStrings(exact.destroyedCreatedCloudIDs, {"i-created"}) && summary.removedWithoutBrains &&
                       !exact.checkpoint.removalCommitted,
                   "remove_all_created_cluster_without_live_topology_destroys_only_registry_ids");
    }

    // The proof is committed before the Brains stop, so a retry that finds
    // them stopped still sweeps, and still names what only they reported.
    FakeRemoveHooks first = {};
    first.failDestroyCalls = 1;
    first.hasLiveTopology = true;
    first.liveTopology = allCreated.topology;
    ClusterMachine bought = created;
    bought.uuid = 0x99;
    bought.ssh.address = "10.0.9.9"_ctv;
    bought.cloud.cloudID = "i-bought"_ctv;
    first.liveTopology.machines.push_back(bought);
    const bool firstRemoved = mothershipRemoveClusterRuntime(allCreated, first, summary, &failure);
    FakeRemoveHooks retry = {};
    retry.failLiveTopologyRead = retry.failDNSCleanup = true;
    suite.expect(!firstRemoved && first.checkpoint.removalCommitted && first.freezes == 0 &&
                     mothershipRemoveClusterRuntime(first.checkpoint, retry, summary, &failure) && retry.liveTopologyReads == 0 &&
                     retry.removeDNSCalls == 0 && summary.convergedBySweep && retry.sweepRequestedByCall[0] &&
                     equalStrings(retry.destroyedCreatedCloudIDs, {"i-created", "i-bought"}),
                 "remove_committed_sweep_retry_needs_no_brain");
    FakeRemoveHooks uncommitted = {};
    uncommitted.failCommit = true;
    suite.expect(!mothershipRemoveClusterRuntime(allCreated, uncommitted, summary, &failure) && uncommitted.fullOrder.empty() &&
                     uncommitted.thaws == 0,
                 "remove_sweep_stops_no_brain_before_its_checkpoint");
  }

  // Addresses the cluster registered outlive its machines. Those it allocated
  // are released last; the others are named. A retry still knows them after
  // the Brains are gone.
  for (bool swept : {true, false})
  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::gcp;
    cluster.clusterUUID = 0x4328;
    ClusterMachine created = makeTopologyMachine("i-created"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    cluster.topology.machines.push_back(created);
    if (!swept) cluster.machines.push_back(makeAdoptedMachine("10.0.2.10"_ctv, true));
    auto subnet = [](const String& name, RoutablePrefixKind kind, bool allocated) {
      DistributableExternalSubnet value = {};
      value.name = name;
      value.kind = kind;
      value.releaseOnRemove = allocated;
      if (kind == RoutablePrefixKind::elastic) value.providerAllocationID = name;
      return value;
    };
    FakeRemoveHooks first = {};
    first.subnets.push_back(subnet("bgp"_ctv, RoutablePrefixKind::BGP, false));
    first.subnets.push_back(subnet("allocated"_ctv, RoutablePrefixKind::elastic, true));
    first.subnets.push_back(subnet("reserved"_ctv, RoutablePrefixKind::elastic, false));
    first.failRelease = true;
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(!mothershipRemoveClusterRuntime(cluster, first, summary, &failure) && first.readSubnetsBeforeAnyTeardown &&
                     first.checkpoint.removalElasticPrefixes.size() == 2 && first.fullOrder.back() == "release"_ctv &&
                     summary.keptElasticPrefixes.size() == 1 && summary.keptElasticPrefixes[0].name == "reserved"_ctv &&
                     stringContains(failure, "allocated") && stringContains(failure, "address in use") && stringContains(failure, "retry removeCluster"),
                 "remove_fails_while_an_allocated_elastic_address_remains");
    FakeRemoveHooks retry = {};
    retry.failLiveTopologyRead = retry.failFreeze = retry.failSubnetRead = true;
    suite.expect(mothershipRemoveClusterRuntime(first.checkpoint, retry, summary, &failure) && retry.subnetReads == 0 &&
                     equalStrings(retry.releasedAllocations, {"allocated"}) && retry.fullOrder.back() == "release"_ctv &&
                     summary.releasedElasticPrefixes == 1 && summary.keptElasticPrefixes.size() == 1,
                 "remove_retry_releases_only_allocated_elastic_addresses_without_a_brain");

    FakeRemoveHooks unread = {};
    unread.failSubnetRead = true;
    suite.expect(!mothershipRemoveClusterRuntime(cluster, unread, summary, &failure) && unread.callOrder.empty() && unread.fullOrder.empty() &&
                     unread.thaws == unread.freezes && stringContains(failure, "subnets unreadable"),
                 "remove_changes_nothing_while_the_elastic_addresses_are_unknown");
    FakeRemoveHooks forced = {};
    forced.failSubnetRead = true;
    suite.expect(mothershipRemoveClusterRuntime(cluster, forced, summary, &failure, nullptr, true) && forced.releasedAllocations.empty() &&
                     summary.elasticPrefixFailure == "subnets unreadable"_ctv,
                 "remove_brains_unreachable_reports_unknown_elastic_addresses");
  }

  // The Brain's budgets replace a stale registry copy.
  {
    Vector<MothershipProdigyClusterMachineSchema> schemas = {};
    schemas.emplace_back().schema = "stale"_ctv;
    schemas.back().budget = 5;
    schemas.emplace_back().schema = "deleted"_ctv;
    schemas.back().budget = 4;
    FreezeProvisioning report = {};
    auto& live = report.budgets.emplace_back();
    live.schema = "stale"_ctv;
    live.budget = 2;
    mothershipApplyLiveMachineBudgets(schemas, report);
    suite.expect(schemas.size() == 2 && schemas[0].budget == 2 && schemas[1].budget == 0,
                 "live_machine_budgets_replace_the_registry_copy");
  }

  // Tagging requires the registry to name the adopted machine first.
  {
    MothershipProdigyCluster stored = {};
    stored.deploymentMode = MothershipClusterDeploymentMode::remote;
    stored.machines.push_back(makeAdoptedMachine("vm-known"_ctv, true, ClusterMachineBacking::cloud));
    ClusterMachine known = makeTopologyMachine("vm-known"_ctv, ClusterMachineSource::adopted, ClusterMachineBacking::cloud);
    known.cloud.cloudID = "vm-known"_ctv;
    ClusterMachine unknown = known;
    unknown.cloud.cloudID = "vm-unknown"_ctv;
    ClusterMachine created = unknown;
    created.source = ClusterMachineSource::created;
    String failure = {};
    suite.expect(mothershipAdoptedMachinesRecorded(stored, {known, created}, failure) && failure.empty(),
                 "tagging_accepts_recorded_adopted_and_created_machines");
    suite.expect(!mothershipAdoptedMachinesRecorded(stored, {known, unknown}, failure) && stringContains(failure, "vm-unknown"),
                 "tagging_refuses_an_adopted_machine_the_registry_does_not_record");
  }

  for (const MothershipClusterProvider provider : {MothershipClusterProvider::aws, MothershipClusterProvider::gcp, MothershipClusterProvider::azure})
  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = provider;
    cluster.clusterUUID = 0x4322;
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) && summary.liveTopologyRead &&
                     hooks.destroyCreatedCalls == 2 && hooks.destroyedCreatedCloudIDs.empty() && summary.convergedBySweep,
                 "remove_cluster_without_recorded_machines_runs_the_tag_sweep_for_every_provider");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) && hooks.liveTopologyReads == 0,
                 "remove_test_cluster_needs_no_live_topology");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::gcp;
    cluster.dnsProvider = MothershipClusterProvider::cloudflare;

    ClusterMachine createdMachine = makeTopologyMachine("i-created-dns"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachine.cloud.cloudID = "i-created-dns"_ctv;
    cluster.topology.machines.push_back(createdMachine);

    FakeRemoveHooks hooks = {};
    hooks.dnsRecordsToRemove = 1;

    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_cluster_reports_dns_cleanup_ok");
    suite.expect(summary.removedDNSRecords == 1, "remove_cluster_reports_aaaa_dns_cleanup_count");
    suite.expect(hooks.destroyCreatedCalls == 2, "remove_cluster_destroys_after_dns_cleanup");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "destroy", "destroy"}), "remove_cluster_dns_cleanup_before_destroy");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_vultr_cluster_without_recorded_machines_ok");
    suite.expect(failure.empty(), "remove_vultr_cluster_without_recorded_machines_no_failure");
    suite.expect(hooks.destroyCreatedCalls == 2,
                 "remove_vultr_cluster_without_recorded_machines_runs_provider_sweep");
    suite.expect(hooks.destroyedCreatedCloudIDs.empty(),
                 "remove_vultr_cluster_without_recorded_machines_passes_empty_durable_set");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "destroy", "destroy"}),
                 "remove_vultr_cluster_without_recorded_machines_cleanup_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x1234;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.20"_ctv, true, ClusterMachineBacking::cloud));

    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok, "remove_adopted_only_vultr_cluster_ok");
    suite.expect(hooks.stopAdoptedCalls == 1, "remove_adopted_only_vultr_cluster_wipes_adopted_machine");
    // Its Brain may have bought a machine no topology names yet. The tags are
    // cleared, so the sweep can only find such machines, and the released VM
    // stays excluded in case a stale listing still shows its tag.
    suite.expect(hooks.destroyCreatedCalls == 2 && hooks.destroyedCreatedCloudIDs.empty() && summary.convergedBySweep &&
                     equalStrings(hooks.sweepExclusionsByCall[0], {"10.0.1.20"}) &&
                     equalStrings(hooks.sweepExclusionsByCall[1], {"10.0.1.20"}),
                 "remove_adopted_only_vultr_cluster_sweeps_unrecorded_purchases_but_not_the_released_vm");
    suite.expect(summary.clearedAdoptedProviderTags == 1,
                 "remove_adopted_only_vultr_cluster_records_exact_provider_tag_cleanup");
    suite.expect(hooks.clearAdoptedProviderTagsCalls == 1 &&
                     equalStrings(hooks.clearedAdoptedProviderCloudIDs, {"10.0.1.20"}),
                 "remove_adopted_only_vultr_cluster_clears_only_registered_vm_tag");
    suite.expect(equalStrings(hooks.callOrder, {"dns", "adopted", "clear-provider-tags", "destroy", "destroy"}),
                 "remove_adopted_only_vultr_cluster_cleanup_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x1234;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.21"_ctv, true, ClusterMachineBacking::cloud));
    FakeRemoveHooks hooks = {};
    hooks.failAdoptedTagCleanup = true;
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) == false,
                 "remove_adopted_vultr_cluster_fails_closed_when_tag_cleanup_is_unproven");
    suite.expect(failure == "adopted provider tag cleanup failed"_ctv &&
                     summary.wipedAdoptedMachines == 0 && summary.clearedAdoptedProviderTags == 0,
                 "remove_adopted_vultr_cluster_does_not_complete_registry_removal_before_tag_cleanup");
    suite.expect(hooks.destroyCreatedCalls == 0 &&
                     equalStrings(hooks.callOrder, {"dns", "adopted", "clear-provider-tags"}),
                 "remove_adopted_vultr_cluster_never_destroys_vm_on_tag_cleanup_failure");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::vultr;
    cluster.clusterUUID = 0x1234;
    cluster.machines.push_back(makeAdoptedMachine("10.0.1.22"_ctv, true, ClusterMachineBacking::owned));
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure),
                 "remove_adopted_noncloud_machine_ok");
    suite.expect(hooks.clearAdoptedProviderTagsCalls == 0 && summary.clearedAdoptedProviderTags == 0 &&
                     equalStrings(hooks.callOrder, {"dns", "adopted"}),
                 "remove_adopted_noncloud_machine_never_patches_provider_tags");
  }

  // An adopted-only cluster on a provider that cannot clear tags, with three
  // Brains, freezes before any wipe. A failed wipe remains retryable.
  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::aws;
    cluster.clusterUUID = 0x4325;
    cluster.machines.push_back(makeAdoptedMachine("10.0.4.1"_ctv, true));
    cluster.machines.push_back(makeAdoptedMachine("10.0.4.2"_ctv, true));
    cluster.machines.push_back(makeAdoptedMachine("10.0.4.3"_ctv, true));
    FakeRemoveHooks hooks = {};
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) && hooks.freezes == 1 &&
                     equalStrings(hooks.callOrder, {"dns", "adopted", "adopted", "adopted"}) && hooks.stoppedSSHAddresses.empty() &&
                     hooks.destroyCreatedCalls == 0 && summary.wipedAdoptedMachines == 3 && summary.sweepUnavailable,
                 "remove_adopted_only_three_brain_aws_cluster_removes_as_before");
    FakeRemoveHooks failing = {};
    failing.failAdoptedWipe = true;
    summary = {};
    const bool first = mothershipRemoveClusterRuntime(cluster, failing, summary, &failure);
    FakeRemoveHooks retry = {};
    summary = {};
    suite.expect(first == false && equalStrings(failing.callOrder, {"dns", "adopted"}) &&
                     mothershipRemoveClusterRuntime(failing.checkpoint, retry, summary, &failure) && !retry.freezes && summary.wipedAdoptedMachines == 3,
                 "remove_adopted_only_cluster_retry_after_a_failed_wipe_completes");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.dnsProvider = MothershipClusterProvider::cloudflare;

    ClusterMachine createdMachine = makeTopologyMachine("i-created-skipped"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachine.cloud.cloudID = "i-created-skipped"_ctv;
    cluster.topology.machines.push_back(createdMachine);

    FakeRemoveHooks hooks = {};
    hooks.failDNSCleanup = true;

    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok == false, "remove_cluster_fails_when_dns_cleanup_fails");
    suite.expect(failure == "dns cleanup failed"_ctv, "remove_cluster_dns_cleanup_failure_reason");
    suite.expect(summary.destroyedCreatedCloudMachines == 0, "remove_cluster_no_destroy_after_dns_cleanup_failure");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_cluster_destroy_not_called_after_dns_cleanup_failure");
    suite.expect(equalStrings(hooks.callOrder, {"dns"}), "remove_cluster_dns_cleanup_failure_call_order");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.provider = MothershipClusterProvider::gcp;
    cluster.machines.push_back(makeAdoptedMachine("10.0.2.10"_ctv, true));

    ClusterMachine createdMachine = makeTopologyMachine("i-created-3"_ctv, ClusterMachineSource::created, ClusterMachineBacking::cloud);
    createdMachine.cloud.cloudID = "i-created-3"_ctv;
    cluster.topology.machines.push_back(createdMachine);

    FakeRemoveHooks hooks = {};
    hooks.failAdoptedWipe = true;

    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    bool ok = mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure);
    suite.expect(ok == false, "remove_remote_cluster_fails_when_adopted_wipe_fails");
    suite.expect(failure == "adopted wipe failed"_ctv, "remove_remote_cluster_failure_reason");
    suite.expect(hooks.stopAdoptedCalls == 1, "remove_remote_cluster_failed_after_first_adopted");
    suite.expect(hooks.destroyCreatedCalls == 0, "remove_remote_cluster_no_destroy_after_adopted_failure");
  }

  {
    MothershipProdigyCluster cluster = {};
    cluster.name = "reused-name"_ctv;
    cluster.clusterUUID = 91;
    cluster.includeLocalMachine = false;
    cluster.machines.push_back(makeAdoptedMachine("10.0.2.10"_ctv, true));
    FakeRemoveHooks hooks = {};
    hooks.failAdoptedWipe = true;
    MothershipClusterRemoveSummary summary = {};
    String failure = {};
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) == false && summary.dnsTeardownCompleted,
                 "remove_partial_failure_reports_completed_dns");
    hooks.failDNSCleanup = true;
    hooks.failAdoptedWipe = false;
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure) == false && summary.dnsTeardownCompleted == false,
                 "remove_normal_retry_requires_dns_confirmation");
    const uint32_t dnsCalls = hooks.removeDNSCalls;
    const uint32_t wipeCalls = hooks.stopAdoptedCalls;
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, &cluster.name) == false,
                 "remove_resume_rejects_reusable_cluster_name");
    String completedUUID = {};
    completedUUID.assignItoh(90);
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, &completedUUID) == false,
                 "remove_resume_rejects_different_cluster_uuid");
    suite.expect(hooks.stopAdoptedCalls == wipeCalls && hooks.removeDNSCalls == dnsCalls,
                 "remove_resume_invalid_identity_has_no_side_effects");
    completedUUID.assignItoh(cluster.clusterUUID);
    suite.expect(mothershipRemoveClusterRuntime(cluster, hooks, summary, &failure, &completedUUID),
                 "remove_resume_finishes_after_confirmed_dns_and_offline_control");
    suite.expect(summary.dnsTeardownCompleted && hooks.removeDNSCalls == dnsCalls && hooks.stopAdoptedCalls == wipeCalls + 1,
                 "remove_resume_uses_existing_wipe_without_repeating_dns");
  }

  {
    uint8_t parsedTag[BPF_TAG_SIZE] = {};
    suite.expect(mothershipAdditionalIngressRetirementHex("8e35cc6f412f0231", parsedTag, sizeof(parsedTag)),
                 "additional_ingress_retirement_accepts_exact_hex_tag");
    suite.expect(mothershipAdditionalIngressRetirementHex("8e35cc6f412f023+", parsedTag, sizeof(parsedTag)) == false,
                 "additional_ingress_retirement_rejects_non_hex_tag");
    suite.expect(mothershipAdditionalIngressRetirementHex("8e35cc6f412f0231x", parsedTag, sizeof(parsedTag)) == false,
                 "additional_ingress_retirement_rejects_wrong_tag_length");
    suite.expect(!mothershipAdditionalIngressRetirementHex("8e35cc6f412f02+1", parsedTag, sizeof(parsedTag)),
                 "additional_ingress_retirement_rejects_signed_hex_pair");
    suite.expect(!mothershipAdditionalIngressRetirementHex("8e35cc6f412f02 1", parsedTag, sizeof(parsedTag)),
                 "additional_ingress_retirement_rejects_space_hex_pair");
    MothershipAdditionalIngressRetirement request = {};
    request.programID = 12347; request.mapCount = 15;
    mothershipAdditionalIngressRetirementHex("8e35cc6f412f0231", request.tag, sizeof(request.tag));
    struct bpf_prog_info info = {};
    info.id = request.programID; info.type = BPF_PROG_TYPE_XDP; info.nr_map_ids = request.mapCount;
    std::strcpy(reinterpret_cast<char *>(info.name), "bal_ingress");
    std::memcpy(info.tag, request.tag, sizeof(request.tag));
    suite.expect(mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_accepts_exact_program_identity");
    info.id++;
    suite.expect(!mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_rejects_replaced_program");
    info.id--; info.tag[0] ^= 1;
    suite.expect(!mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_rejects_changed_program_tag");
    info.tag[0] ^= 1; info.nr_map_ids--;
    suite.expect(!mothershipAdditionalIngressRetirementProgramMatches(request, info),
                 "additional_ingress_retirement_rejects_changed_map_inventory");
  }

  {
    MothershipMachineResizePlan plan = {};
    plan.schema = "prodigy.mothership.kvm-resize.v1"_ctv; plan.clusterUUID = "0x1"_ctv; plan.targetMachineUUID = "0x2"_ctv;
    plan.controllerMachineID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv; plan.guestMachineID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv; plan.expectedGuestBootID = "01234567-0123-0123-0123-0123456789ab"_ctv;
    plan.hypervisorAddress = "fd72:6e61:6d65::2"_ctv; plan.hypervisorPort = 22; plan.hypervisorUser = "root"_ctv; plan.hypervisorPrivateKeyPath = "/root/.ssh/nuc.ed25519"_ctv; plan.hypervisorHostPublicKey = "ssh-ed25519 AAAA"_ctv; plan.hypervisorNativeID = "cccccccccccccccccccccccccccccccc"_ctv;
    plan.supervisorPath = "/opt/prodigy-test/kvm-supervisor"_ctv; plan.supervisorSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv;
    plan.configPath = "/opt/prodigy-test/guest.json"_ctv; plan.configSHA256 = plan.supervisorSHA256; plan.ingressPolicyPath = "/opt/prodigy-test/ingress.json"_ctv; plan.ingressPolicySHA256 = plan.supervisorSHA256; plan.unit = "guest-nuc2.service"_ctv; plan.expectedPID = 9; plan.expectedStarttime = 10; plan.targetCPUs = 16; plan.targetMemoryMiB = 22528; plan.operationID = "abcd0000-0000-4000-8000-000000000001"_ctv;
    String failure = {}, command = {};
    suite.expect(mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::preflight, command, &failure) && stringContains(command, " preflight") && stringContains(command, "--operation-id 'abcd0000-0000-4000-8000-000000000001'"),
                 "machine_resize_builds_pinned_preflight_command");
    suite.expect(mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::prepare, command, &failure) && stringContains(command, " prepare"),
                 "machine_resize_builds_pinned_prepare_command");
    suite.expect(mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::resize, command, &failure) && stringContains(command, " resize"),
                 "machine_resize_builds_pinned_resize_command");
    suite.expect(mothershipBuildMachineResizeGuestShutdownCommand(plan, command, &failure) && stringContains(command, "systemd-detect-virt") && stringContains(command, "prodigy-mothership-resize-abcd0000-0000-4000-8000-000000000001") && stringContains(command, "systemctl poweroff"),
                 "machine_resize_builds_guarded_guest_shutdown_command");
    String unfinished = {}, resized = {};
    mothershipMachineResizeUnfinishedGuidance(plan, false, unfinished); mothershipMachineResizeUnfinishedGuidance(plan, true, resized);
    suite.expect(stringContains(unfinished, "may be off") && stringContains(unfinished, plan.operationID.c_str()) && stringContains(unfinished, plan.unit.c_str()) &&
                     stringContains(unfinished, plan.hypervisorAddress.c_str()) && stringContains(unfinished, "new plan") &&
                     !stringContains(resized, "may be off") && stringContains(resized, "do not rerun") && stringContains(resized, "clusterReport 0x1"),
                 "machine_resize_failure_after_shutdown_names_the_state_and_the_way_out");
    // The plan's fields are literal views, which an in-place assign would
    // empty. Replace them, and check each rejected value really is in place.
    plan.supervisorSHA256 = "not-a-digest"_ctv;
    suite.expect(plan.supervisorSHA256 == "not-a-digest"_ctv &&
                     !mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::resize, command, &failure),
                 "machine_resize_rejects_unpinned_executable");
    plan.supervisorSHA256 = plan.configSHA256; plan.configPath = "relative.json"_ctv;
    suite.expect(plan.configPath == "relative.json"_ctv &&
                     !mothershipBuildMachineResizeCommand(plan, MothershipMachineResizePhase::resize, command, &failure),
                 "machine_resize_rejects_relative_config_path");
  }

  {
    MothershipMachineResizePlan plan = {}; plan.targetMachineUUID = "0x2"_ctv; plan.targetCPUs = 16; plan.targetMemoryMiB = 22528;
    ClusterStatusReport report = {}; report.nMachines = 1; report.nApplications = 1; MachineStatusReport machine = {}; machine.machineUUID = "0x2"_ctv; machine.controlPlaneReachable = true; machine.runtimeReady = true; machine.totalLogicalCores = 14; machine.totalMemoryMB = 16384; report.machineReports.push_back(machine);
    ApplicationStatusReport application = {}; application.applicationID = 6; DeploymentStatusReport deployment = {}; deployment.versionID = 9; deployment.state = DeploymentState::running; deployment.nTarget = 2; deployment.nHealthy = 2; application.deploymentReports.push_back(deployment); report.applicationReports.push_back(application);
    MothershipMachineResizeHealthWitness before = {}, after = {}; String failure = {};
    suite.expect(mothershipCaptureMachineResizeHealthWitness(report, plan, false, before, failure), "machine_resize_captures_healthy_preflight_witness");
    report.machineReports[0].totalLogicalCores = 16; report.machineReports[0].totalMemoryMB = 22150;
    suite.expect(mothershipCaptureMachineResizeHealthWitness(report, plan, true, after, failure) && mothershipMachineResizeHealthWitnessMatches(before, after, failure), "machine_resize_accepts_same_members_and_replicas_after_recovery");
    report.applicationReports[0].deploymentReports[0].nHealthy = 1;
    suite.expect(!mothershipCaptureMachineResizeHealthWitness(report, plan, true, after, failure), "machine_resize_rejects_replica_deficit");
    report.applicationReports[0].deploymentReports[0].nHealthy = 2; report.machineReports[0].machineUUID = "0x3"_ctv;
    suite.expect(!mothershipCaptureMachineResizeHealthWitness(report, plan, true, after, failure), "machine_resize_rejects_missing_member");
  }


  {
    const char *json = R"JSON({"schema":"prodigy.mothership.kvm-resize.v1","clusterUUID":"0x1","targetMachineUUID":"0x2","controllerMachineID":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","guestMachineID":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","expectedGuestBootID":"abcd0000-0000-4000-8000-000000000002","hypervisorAddress":"10.0.0.25","hypervisorPort":22,"hypervisorUser":"root","hypervisorPrivateKeyPath":"/root/key","hypervisorHostPublicKey":"ssh-ed25519 AAAA","hypervisorNativeID":"cccccccccccccccccccccccccccccccc","supervisorPath":"/opt/supervisor","supervisorSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","configPath":"/opt/config.json","configSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ingressPolicyPath":"/opt/ingress.json","ingressPolicySHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","unit":"test.service","expectedPID":42,"expectedStarttime":100,"targetCPUs":16,"targetMemoryMiB":22528,"operationID":"abcd0000-0000-4000-8000-000000000001"})JSON";
    MothershipMachineResizePlan parsed = {}; String failure = {}, command = {};
    suite.expect(parseMothershipMachineResizePlanJSON(json, parsed, failure), "machine_resize_parses_small_positive_json_numbers");
    suite.expect(mothershipBuildMachineResizeCommand(parsed, MothershipMachineResizePhase::resize, command, &failure) && stringContains(command, "--cpus '16'") && parsed.hypervisorAddress.equals("10.0.0.25"_ctv), "machine_resize_parsed_strings_survive_parser_destruction");
    std::string duplicate(json); duplicate.pop_back(); duplicate += ",\"targetCPUs\":2}";
    MothershipMachineResizePlan rejected = {};
    suite.expect(!parseMothershipMachineResizePlanJSON(duplicate.c_str(), rejected, failure), "machine_resize_rejects_duplicate_plan_fields");
    String receipt = {};
    receipt.assign(R"JSON({"schema":"prodigy.kvm-resize.v1","state":"COMPLETE","operationID":"abcd0000-0000-4000-8000-000000000001","nativeID":"cccccccccccccccccccccccccccccccc","unit":"test.service","configPath":"/opt/config.json","requested":{"cpus":16,"memoryMiB":22528},"before":{"pid":42,"starttime":"100","configSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"after":{"pid":43,"starttime":"200","configSHA256":"1111111111111111111111111111111111111111111111111111111111111111"}})JSON");
    suite.expect(mothershipValidateMachineResizeReceipt(receipt, parsed, MothershipMachineResizePhase::resize, failure), "machine_resize_accepts_bound_new_runtime_receipt");
    parsed.expectedPID = 99;
    suite.expect(!mothershipValidateMachineResizeReceipt(receipt, parsed, MothershipMachineResizePhase::resize, failure), "machine_resize_rejects_receipt_for_other_process");
  }

  {
    auto appendNIC = [](MachineHardwareProfile& hardware, const char *name, const char *busAddress,
                        const char *linkLocal, bool internetReachable) {
      MachineNicHardwareProfile& nic = hardware.network.nics.emplace_back();
      nic.name.assign(name); nic.busAddress.assign(busAddress); nic.up = true;
      MachineNicSubnetHardwareProfile& subnet = nic.subnets.emplace_back();
      subnet.address = IPAddress(linkLocal, true); subnet.internetReachable = internetReachable;
    };
    MachineHardwareProfile hardware = {};
    hardware.inventoryComplete = true;
    appendNIC(hardware, "enp1s0", "0000:01:00.0", "fe80::101", true);
    appendNIC(hardware, "netkit0", "", "fe80::102", false);
    appendNIC(hardware, "enp8s0", "0000:08:00.0", "fe80::108", false);
    IPAddress selectedLinkLocal = {};
    const MachineNicHardwareProfile *selected = prodigyFleetPrivateOverlayNIC(hardware, selectedLinkLocal);
    suite.expect(selected != nullptr && selected->name == "enp8s0"_ctv && selectedLinkLocal.equals(IPAddress("fe80::108", true)),
                 "private_overlay_selects_unique_attested_nonpublic_physical_nic");

    MachineHardwareProfile netkitOnly = {};
    netkitOnly.inventoryComplete = true;
    appendNIC(netkitOnly, "netkit0", "", "fe80::109", false);
    suite.expect(prodigyFleetPrivateOverlayNIC(netkitOnly, selectedLinkLocal) == nullptr,
                 "private_overlay_rejects_virtual_netkit_link_local");

    appendNIC(hardware, "lan0", "virtio1", "fe80::103", false);
    suite.expect(prodigyFleetPrivateOverlayNIC(hardware, selectedLinkLocal) == nullptr,
                 "private_overlay_rejects_ambiguous_private_physical_nics");

    std::string temporaryPath = prodigyTestScratchTemplate("prodigy-private-overlay-policy-XXXXXX"); char *temporary = temporaryPath.data();
    char *directory = ::mkdtemp(temporary);
    suite.expect(directory != nullptr, "private_overlay_policy_creates_isolated_temporary_directory");
    if (directory != nullptr)
    {
      String configured = {};
      std::string policy = std::string(directory) + "/private-overlay-interface";
      const bool installed = prodigyInstallFleetPrivateOverlayDevice(directory, "enp8s0"_ctv) &&
          prodigyResolveOptionalInterfaceDevice(policy.c_str(), configured) && configured == "enp8s0"_ctv;
      suite.expect(installed, "private_overlay_policy_atomically_installs_selected_physical_nic");
      suite.expect(prodigyInstallFleetPrivateOverlayDevice(directory, "enp8s0"_ctv),
                   "private_overlay_policy_replay_keeps_identical_selection");
      bool onlyFinalPolicy = true;
      for (const auto& entry : std::filesystem::directory_iterator(directory))
        if (entry.path().filename() != "private-overlay-interface") onlyFinalPolicy = false;
      suite.expect(onlyFinalPolicy, "private_overlay_policy_replay_leaves_no_temporary_selection_file");
      std::error_code error = {}; std::filesystem::remove_all(directory, error);
    }

    std::string conflictTemporaryPath = prodigyTestScratchTemplate("prodigy-private-overlay-conflict-XXXXXX"); char *conflictTemporary = conflictTemporaryPath.data();
    char *conflictDirectory = ::mkdtemp(conflictTemporary);
    suite.expect(conflictDirectory != nullptr, "private_overlay_policy_creates_explicit_conflict_directory");
    if (conflictDirectory != nullptr)
    {
      std::string policy = std::string(conflictDirectory) + "/private-overlay-interface";
      std::ofstream explicitPolicy(policy); explicitPolicy << "operator0\n"; explicitPolicy.close();
      ::chmod(policy.c_str(), 0644);
      String configured = {};
      suite.expect(!prodigyInstallFleetPrivateOverlayDevice(conflictDirectory, "enp8s0"_ctv) &&
                       prodigyResolveOptionalInterfaceDevice(policy.c_str(), configured) && configured == "operator0"_ctv,
                   "private_overlay_policy_preserves_explicit_conflicting_selection");
      std::error_code error = {}; std::filesystem::remove_all(conflictDirectory, error);
    }
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
