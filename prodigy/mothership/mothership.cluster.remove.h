#pragma once

#include <algorithm>
#include <prodigy/bundle.artifact.h>
#include <prodigy/container.store.root.h>
#include <prodigy/mothership/mothership.cluster.reconcile.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/persistent.state.h>

// A machine that is no longer in its cluster but could not be wiped, and why.
class MothershipUnwipedMachine {
public:
  MothershipProdigyClusterMachine machine = {};
  String failure = {};
};

// A connection that fails never proves that a machine is gone, so the operator
// either makes it reachable or states that it will not return.
static inline void mothershipDescribeUnwipedMachines(const Vector<MothershipUnwipedMachine>& unwiped, const String& clusterName, String& failure)
{
  failure.assign("not wiped, so these machines still hold the cluster's keys and state:"_ctv);
  for (const MothershipUnwipedMachine& entry : unwiped)
  {
    String uuid = {};
    if (entry.machine.uuid != 0) uuid.assignItoh(entry.machine.uuid);
    else uuid.assign("unknown"_ctv);
    failure.snprintf_add<" {} machineUUID={} ({});"_ctv>(entry.machine.ssh.address, uuid, entry.failure);
  }
  failure.snprintf_add<" repeat the command once they answer. For a machine that will never return, run confirmMachineGone {} [machineUUID] first"_ctv>(clusterName);
}

// A declared machine that never became a member has no UUID. This one names it
// to the operator, the same each time.
static inline uint128_t mothershipUnadoptedMachineUUID(uint128_t clusterUUID, const MothershipProdigyClusterMachine& machine)
{
  String text = {}, digest = {};
  text.assignItoh(clusterUUID);
  text.snprintf_add<" {} {itoa} "_ctv>(machine.ssh.address, uint64_t(machine.ssh.port));
  text.append(String(mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH).c_str()));
  if (prodigyComputeSHA256Hex(text, digest) == false) return 0;
  return String::numberFromHexString<uint128_t>(digest.substr(0, 32, Copy::yes));
}

// Which member each of these machines is that a removal just could not wipe.
// One that is no member gets a UUID of its own, unless it can be an older
// address of one that is named too.
static inline void mothershipIdentifyUnwipedMachines(const MothershipProdigyCluster& cluster, const Vector<MothershipProdigyClusterMachine>& wiped, Vector<MothershipUnwipedMachine>& unwiped)
{
  Vector<MothershipProdigyClusterMachine> tried = {};
  for (const MothershipUnwipedMachine& entry : unwiped) tried.push_back(entry.machine);
  tried.insert(tried.end(), wiped.begin(), wiped.end());
  const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(tried, cluster.topology.machines);
  for (uint32_t index = 0; index < unwiped.size(); ++index)
  {
    MothershipProdigyClusterMachine& machine = unwiped[index].machine;
    if (machine.ssh.user.empty()) machine.ssh.user = cluster.bootstrapSshUser;
    if (machine.uuid == 0 && found[index] != nullptr) machine.uuid = found[index]->uuid;
  }
  const Vector<MothershipUnwipedMachine> known = unwiped;
  for (MothershipUnwipedMachine& entry : unwiped)
  {
    const std::string key = mothershipSSHHostKeyIdentity(entry.machine.ssh.hostPublicKeyOpenSSH);
    if (entry.machine.uuid == 0 && std::none_of(known.begin(), known.end(), [&](const MothershipUnwipedMachine& other) {
          return other.machine.uuid != 0 && key.empty() == false && mothershipSSHHostKeyIdentity(other.machine.ssh.hostPublicKeyOpenSSH) == key;
        })) entry.machine.uuid = mothershipUnadoptedMachineUUID(cluster.clusterUUID, entry.machine);
  }
}

class MothershipClusterRemoveSummary {
public:

  bool dnsTeardownCompleted = false;
  bool stoppedLocalMachine = false;
  uint32_t removedDNSRecords = 0;
  uint32_t wipedAdoptedMachines = 0;
  Vector<MothershipProdigyClusterMachine> wipedMachines = {}; // those, at the addresses where they were wiped
  // Adopted machines of a local cluster that could not be wiped.
  Vector<MothershipUnwipedMachine> unwipedAdoptedMachines = {};
  uint32_t clearedAdoptedProviderTags = 0;
  uint32_t destroyedCreatedCloudMachines = 0;
  // A freeze never changes machine schema budgets.
  bool liveTopologyRead = false;
  String liveTopologyFailure = {};
  // Destroy rounds that swept the cluster tag, and whether the last one
  // found nothing beyond its named machines.  lastSweepDestroyed counts
  // what the last sweep found.
  uint32_t cleanupSweeps = 0;
  bool convergedBySweep = false;
  uint32_t lastSweepDestroyed = 0;
  // Machines that may run a Brain on which Prodigy was confirmed stopped
  // before anything was wiped or destroyed, and created ones it could not
  // be confirmed on (they are destroyed by ID).
  uint32_t stoppedBrainMachines = 0;
  uint32_t unconfirmedBrainStops = 0;
  // Set when an adopted machine's tag cannot be cleared, so only exact
  // deletion of the frozen roster was authorized.
  bool sweepUnavailable = false;
  String openPurchaseWarning = {};
  // Set when no Brain froze purchases or reported its machines, and the
  // registry's own machines were destroyed instead: machines a Brain bought
  // after the registry's last snapshot may remain. freezeFailure says why.
  bool removedWithoutBrains = false;
  String freezeFailure = {};
  // Why DNS records may remain (only with brainsUnreachable).
  String dnsTeardownFailure = {};
  // Registry-created machines the frozen report does not name. They may be
  // long gone or reassigned, so removal leaves them alone and names them.
  Vector<String> unreportedCreatedCloudIDs = {};
  // Elastic addresses the cluster registered but did not allocate. They stay
  // reserved at the provider.
  Vector<DistributableExternalSubnet> keptElasticPrefixes = {};
  uint32_t releasedElasticPrefixes = 0;
  // Why the registered elastic addresses are unknown (only with
  // brainsUnreachable).
  String elasticPrefixFailure = {};
};

class MothershipClusterRemoveHooks {
public:

  virtual ~MothershipClusterRemoveHooks() = default;

  virtual bool provisioning(const MothershipProdigyCluster& cluster, uint8_t action, FreezeProvisioning& report, String& failure) = 0;
  virtual bool commitFrozenRemoval(const MothershipProdigyCluster& cluster, const Vector<String>& ids, bool& uncertain, String *failure) = 0;
  virtual bool removeDNSBindings(const MothershipProdigyCluster& cluster, uint32_t& removed, String *failure = nullptr) = 0;
  virtual bool stopTestCluster(const MothershipProdigyCluster& cluster, String *failure = nullptr) = 0;
  virtual bool stopAndWipeLocalMachine(const MothershipProdigyCluster& cluster, String *failure = nullptr) = 0;
  virtual bool stopAndWipeAdoptedMachine(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) = 0;
  virtual bool clearReleasedAdoptedMachineProviderTags(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) = 0;
  // Exact deletion precedes any authorized tag sweep. Exclusions apply only to the sweep.
  virtual bool destroyCreatedCloudMachines(const MothershipProdigyCluster& cluster, const Vector<ClusterMachine>& machines,
                                           bool sweepClusterTag, const Vector<String>& skipCloudIDs, uint32_t& destroyed, String *failure = nullptr, bool *foundMachine = nullptr) = 0;
  // Waits between two tag sweeps, so a purchase accepted before the Brains
  // stopped is listed by the provider before the next sweep.
  virtual void waitBeforeNextSweep(uint32_t milliseconds) = 0;
  // Stops Prodigy on one machine and confirms it stopped (no main process,
  // unit inactive), without wiping anything.
  virtual bool stopProdigyOnMachine(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) = 0;
  // Answers the topology the cluster's Brain holds now, which can include
  // machines bought after the registry's snapshot.  Changes nothing.
  virtual bool readLiveClusterTopology(const MothershipProdigyCluster& cluster, ClusterTopology& liveTopology, String *failure = nullptr) = 0;
  // Answers every routable prefix the cluster registered. Changes nothing.
  virtual bool readRoutableSubnets(const MothershipProdigyCluster& cluster, Vector<DistributableExternalSubnet>& subnets, String *failure = nullptr) = 0;
  // Deletes one address the cluster allocated. Succeeds if it is gone.
  virtual bool releaseElasticPrefix(const MothershipProdigyCluster& cluster, const DistributableExternalSubnet& prefix, String *failure = nullptr) = 0;
};

// `sync -f` is the portable syncfs front end. Every supplied path is a
// surviving parent of a removed Prodigy object, validated before the barrier.
static inline void mothershipAppendProdigyRemovalDurabilityBarrier(
    String& command, const Vector<String>& survivingParents)
{
  command.append("\nfor prodigy_removed_parent in"_ctv);
  for (const String& parent : survivingParents)
  {
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, parent);
  }
  command.append(R"SH(; do
  test -d "$prodigy_removed_parent" && test ! -L "$prodigy_removed_parent" || { echo 'unsafe Prodigy removal durability parent' >&2; exit 1; };
  sync -f "$prodigy_removed_parent" || { echo 'failed to syncfs Prodigy removal parent' >&2; exit 1; };
done
)SH"_ctv);
}

static inline bool mothershipProdigyRemovalPostconditionProof(const String& proof)
{
  return proof.equal("mothership-prodigy-removal-postcondition-complete\n"_ctv);
}

// This is deliberately the only thing the emergency reader is allowed to
// return.  In particular it is not a BrainConfig or a persistent snapshot:
// those also contain the credential and SSH-key sidecars needed to run a
// cluster.  The shared topology and lease payload is compared before
// Mothership touches the DNS provider. Source identity is kept separately:
// each queried machine necessarily reports a different local UUID.
class MothershipOfflineDNSCleanupInventory {
public:
  uint128_t clusterUUID = 0;
  uint128_t sourceSnapshotClusterUUID = 0;
  uint128_t sourceLocalMachineUUID = 0;
  uint128_t sourceOwnerClusterUUID = 0;
  class Machine {
  public:
    uint128_t uuid = 0;
    String sshAddress;
  };
  Vector<Machine> machines;
  Vector<RoutableResourceLease> dnsRecordLeases;
};

template <typename S>
static void serialize(S&& serializer, MothershipOfflineDNSCleanupInventory::Machine& machine)
{
  serializer.value16b(machine.uuid);
  serializer.text1b(machine.sshAddress, UINT32_MAX);
}

template <typename S>
static void serialize(S&& serializer, MothershipOfflineDNSCleanupInventory& inventory)
{
  serializer.value16b(inventory.clusterUUID);
  serializer.value16b(inventory.sourceSnapshotClusterUUID);
  serializer.value16b(inventory.sourceLocalMachineUUID);
  serializer.value16b(inventory.sourceOwnerClusterUUID);
  serializer.object(inventory.machines);
  serializer.object(inventory.dnsRecordLeases);
}

static inline bool mothershipOfflineDNSCleanupInventoryMatches(const MothershipOfflineDNSCleanupInventory& expected,
                                                                const MothershipOfflineDNSCleanupInventory& actual)
{
  if (expected.clusterUUID != actual.clusterUUID || expected.machines.size() != actual.machines.size() || expected.dnsRecordLeases.size() != actual.dnsRecordLeases.size()) return false;
  for (uint32_t i = 0; i < expected.machines.size(); ++i)
  {
    if (expected.machines[i].uuid != actual.machines[i].uuid || expected.machines[i].sshAddress != actual.machines[i].sshAddress) return false;
  }
  for (uint32_t i = 0; i < expected.dnsRecordLeases.size(); ++i)
  {
    if ((expected.dnsRecordLeases[i] == actual.dnsRecordLeases[i]) == false) return false;
  }
  return true;
}

enum class MothershipOfflineDNSRecoveryMode : uint8_t {
  strict = 0,
  allowUnconfiguredSnapshot = 1,
};

// The emergency reader intentionally opens only the public TideDB records.
// It never constructs ProdigyPersistentStateStore, which would consult the
// private sidecar to reconstruct runnable TLS and bootstrap state.
static inline bool mothershipBuildOfflineDNSCleanupInventory(const String& statePath, uint128_t expectedClusterUUID, bool allowUnconfiguredSnapshot, MothershipOfflineDNSCleanupInventory& inventory, String& failure)
{
  inventory = {};
  if (expectedClusterUUID == 0)
  {
    failure.assign("offline DNS recovery requires a nonzero cluster UUID"_ctv);
    return false;
  }
  TidesDB db(statePath);
  String serialized = {};
  if (db.read("brain", "snapshot", serialized, &failure) == false) return false;
  ProdigyPersistentStoredBrainSnapshot stored = {};
  if (prodigyLoadPersistentStoredRecord(serialized, stored) == false)
  {
    failure.assign("offline DNS recovery snapshot decode failed"_ctv);
    return false;
  }
  const uint128_t snapshotClusterUUID = stored.state.brainConfig.clusterUUID;
  if (snapshotClusterUUID != expectedClusterUUID && (allowUnconfiguredSnapshot == false || snapshotClusterUUID != 0))
  {
    failure.assign("offline DNS recovery snapshot cluster UUID does not match requested cluster"_ctv);
    return false;
  }
  inventory.clusterUUID = expectedClusterUUID;
  inventory.sourceSnapshotClusterUUID = snapshotClusterUUID;
  if (allowUnconfiguredSnapshot)
  {
    // This repair mode is only for the observed empty-cluster configuration
    // defect. A live deployment plan or DNS lease needs the ordinary,
    // fully configured snapshot recovery path.
    if (stored.state.masterAuthority.deploymentPlans.empty() == false)
    {
      failure.assign("offline unconfigured DNS recovery requires no deployment plans"_ctv);
      return false;
    }
    for (const RoutableResourceLease& lease : stored.state.masterAuthority.runtimeState.routableResourceLeases)
    {
      if (lease.kind == RoutableResourceLeaseKind::dnsRecord)
      {
        failure.assign("offline unconfigured DNS recovery requires no DNS leases"_ctv);
        return false;
      }
    }
    String localSerialized = {};
    if (db.read("brain", "local_brain_state", localSerialized, &failure) == false) return false;
    ProdigyPersistentStoredLocalBrainState local = {};
    if (prodigyLoadPersistentStoredRecord(localSerialized, local) == false)
    {
      failure.assign("offline DNS recovery local public state decode failed"_ctv);
      return false;
    }
    if (local.state.ownerClusterUUID != expectedClusterUUID || local.state.uuid == 0)
    {
      failure.assign("offline DNS recovery local public ownership does not match requested cluster"_ctv);
      return false;
    }
    inventory.sourceOwnerClusterUUID = local.state.ownerClusterUUID;
    inventory.sourceLocalMachineUUID = local.state.uuid;
  }
  for (const ClusterMachine& machine : stored.state.topology.machines)
  {
    if (machine.ssh.address.size() == 0)
    {
      failure.assign("offline DNS recovery snapshot topology has a machine without SSH address"_ctv);
      return false;
    }
    if (machine.uuid == 0)
    {
      failure.assign("offline DNS recovery snapshot topology has a machine without UUID"_ctv);
      return false;
    }
    inventory.machines.push_back({.uuid = machine.uuid, .sshAddress = machine.ssh.address});
  }
  for (const RoutableResourceLease& lease : stored.state.masterAuthority.runtimeState.routableResourceLeases)
  {
    if (lease.kind == RoutableResourceLeaseKind::dnsRecord) inventory.dnsRecordLeases.push_back(lease);
  }
  // A deterministic ordering makes inventories from different elected peers
  // byte-comparable without retaining a second recovery journal.
  std::sort(inventory.machines.begin(), inventory.machines.end(), [](const MothershipOfflineDNSCleanupInventory::Machine& a, const MothershipOfflineDNSCleanupInventory::Machine& b) { return a.uuid < b.uuid || (a.uuid == b.uuid && prodigyPersistentStringComesBefore(a.sshAddress, b.sshAddress)); });
  std::sort(inventory.dnsRecordLeases.begin(), inventory.dnsRecordLeases.end(), [](const RoutableResourceLease& a, const RoutableResourceLease& b) {
    RoutableResourceLease ac = a, bc = b; String as = {}, bs = {}; BitseryEngine::serialize(as, ac); BitseryEngine::serialize(bs, bc);
    const size_t common = std::min(as.size(), bs.size()); const int compared = common ? std::memcmp(as.data(), bs.data(), common) : 0;
    return compared != 0 ? compared < 0 : as.size() < bs.size();
  });
  failure.clear();
  return true;
}

// `reported` is a machine's answer to `uname -m`. The binary that this command
// sends there is built for the cluster's architecture.
static inline bool mothershipMachineReportsArchitecture(const String& reported, MachineCpuArchitecture architecture, String *failure = nullptr)
{
  uint64_t size = reported.size();
  while (size > 0 && (reported[size - 1] == '\n' || reported[size - 1] == '\r')) --size;
  const String machine = reported.substr(0, size, Copy::yes);
  const String expected(machineCpuArchitectureName(architecture));
  if (machine.equals(expected)) return true;
  if (failure) failure->snprintf<"offline DNS recovery needs a machine of architecture {}, and this one reports {}"_ctv>(expected, machine);
  return false;
}

// A deliberately narrow seam for the offline recovery ordering.  It keeps the
// unit proof independent of SSH and DNS transports: every root is quiesced,
// then every public inventory agrees, then DNS is removed, then (and only then)
// the normal wipe owner may run.
class MothershipOfflineDNSRecoveryHooks {
public:
  virtual ~MothershipOfflineDNSRecoveryHooks() = default;
  // Whether the later steps can run on this machine. Changes nothing there.
  virtual bool prepare(const MothershipProdigyClusterMachine& machine, String *failure) = 0;
  virtual bool quiesce(const MothershipProdigyClusterMachine& machine, String *failure) = 0;
  virtual bool exportInventory(const MothershipProdigyClusterMachine& machine, MothershipOfflineDNSCleanupInventory& inventory, String *failure) = 0;
  virtual bool removeDNS(const MothershipOfflineDNSCleanupInventory& inventory, uint32_t& removed, String *failure) = 0;
  virtual bool wipe(const MothershipProdigyClusterMachine& machine, String *failure) = 0;
};


static inline void mothershipAppendProdigyStopAndDrainCommand(String& command)
{
  command.append(R"SH(load=$(systemctl show --property=LoadState --value prodigy) || { echo 'failed to query prodigy service' >&2; exit 1; };
if [ "$load" != not-found ]; then
  systemctl stop prodigy || { echo 'failed to stop prodigy' >&2; exit 1; };
  active=$(systemctl show --property=ActiveState --value prodigy) || exit 1;
  pid=$(systemctl show --property=MainPID --value prodigy) || exit 1;
  [ "$pid" = 0 ] || { echo 'prodigy remained active' >&2; exit 1; };
  case "$active" in inactive|failed) ;; *) echo 'prodigy service is still transitioning' >&2; exit 1;; esac;
  systemctl disable prodigy || true;
fi;
# Prodigy containers are placed in independent cgroup-v2 leaves, outside the
# prodigy.service control group. Stop every exact owned leaf before detaching
# its storage or erasing the controller state; otherwise an exited service can
# leave live application processes behind.
container_cgroup_root=/sys/fs/cgroup/containers.slice;
if [ -d "$container_cgroup_root" ]; then
  for container_leaf in "$container_cgroup_root"/*.slice/leaf; do
    [ -e "$container_leaf/cgroup.procs" ] || continue;
    [ -w "$container_leaf/cgroup.kill" ] || { echo 'owned container cgroup kill is unavailable' >&2; exit 1; };
    printf 1 >"$container_leaf/cgroup.kill" || { echo 'failed to kill owned container cgroup' >&2; exit 1; };
    container_procs=$(cat "$container_leaf/cgroup.procs") || { echo 'failed to read owned container cgroup' >&2; exit 1; };
    cgroup_kill_attempt=0;
    while [ -n "$container_procs" ] && [ "$cgroup_kill_attempt" -lt 20 ]; do
      sleep 0.05;
      container_procs=$(cat "$container_leaf/cgroup.procs") || { echo 'failed to read owned container cgroup' >&2; exit 1; };
      cgroup_kill_attempt=$((cgroup_kill_attempt + 1));
    done;
    [ -z "$container_procs" ] || { echo 'owned container cgroup remained populated' >&2; exit 1; };
  done;
fi;
)SH"_ctv);
}

static inline void mothershipBuildProdigyStopAndDrainCommand(String& command)
{
  command.assign("set -eu; "_ctv);
  mothershipAppendProdigyStopAndDrainCommand(command);
}

static inline void mothershipAppendProdigyOwnedStorageCleanupCommand(String& command)
{
  mothershipAppendProdigyStopAndDrainCommand(command);
  command.append(R"SH(
img=/var/lib/prodigy/containers.btrfs.loop;
visible_containers_mount() {
  exec 9</containers || return 1;
  mount_id=$(awk '$1 == "mnt_id:" { print $2; found=1; exit } END { if (!found) exit 1 }' /proc/self/fdinfo/9) || { exec 9<&-; return 1; };
  awk -v mount_id="$mount_id" '$1 == mount_id { print; found=1; exit } END { if (!found) exit 1 }' /proc/self/mountinfo;
  mount_status=$?; exec 9<&-; return "$mount_status";
};
parse_owned_containers_mount() {
  mount_line=$1;
  mount_id=${mount_line%% *};
  mount_tail=${mount_line#* - };
  set -- $mount_tail;
  mount_fstype=$1; mount_source=$2;
  [ -n "$mount_id" ] && [ -n "$mount_fstype" ] && [ -n "$mount_source" ];
};
owned_loop_visible_in_current_mount_namespace() {
  awk -v device="$loop" '
    { for (i = 1; i <= NF; ++i) if ($i == "-") {
        if ($(i + 2) == device || index($(i + 2), device "[") == 1) found = 1;
        break;
      } }
    END { exit found ? 0 : 1; }
  ' /proc/self/mountinfo;
};
query_owned_loop() {
  loop=$(losetup -j "$img" --noheadings --output NAME) || { echo 'failed to query loop association' >&2; exit 1; };
  case "$loop" in
    '') ;;
    /dev/loop*) loop_number=${loop#/dev/loop}; case "$loop_number" in ''|*[!0-9]*) echo 'refusing ambiguous loop association' >&2; exit 1;; esac ;;
    *) echo 'refusing ambiguous loop association' >&2; exit 1;;
  esac;
};
query_owned_loop;
if mountpoint -q /containers; then
  visible_mount=$(visible_containers_mount) || { echo 'failed to identify visible /containers mount' >&2; exit 1; };
  parse_owned_containers_mount "$visible_mount" || { echo 'failed to parse visible /containers mount' >&2; exit 1; };
  owned_mount_id=$mount_id; owned_mount_source=$mount_source; owned_mount_fstype=$mount_fstype;
  if [ -e "$img" ]; then
    [ -n "$loop" ] && [ "$owned_mount_source" = "$loop" ] && [ "$owned_mount_fstype" = btrfs ] || { echo 'refusing ambiguous /containers loop mount' >&2; exit 1; };
    owned_loop=$loop;
    unmount_attempt=0;
    while :; do
      if [ "$unmount_attempt" -gt 0 ]; then
        sleep 1;
        if ! mountpoint -q /containers; then
          # Another cleanup actor may have completed the exact unmount between
          # our syscall and observation.  It is safe to continue only once the
          # verified loop is absent from this namespace as well.
          owned_loop_visible_in_current_mount_namespace && { echo 'owned /containers loop mount changed during cleanup' >&2; exit 1; };
          query_owned_loop;
          [ -z "$loop" ] || [ "$loop" = "$owned_loop" ] || { echo 'owned /containers loop association changed during cleanup' >&2; exit 1; };
          break;
        fi;
        retry_mount=$(visible_containers_mount) || { echo 'failed to re-identify owned /containers loop mount' >&2; exit 1; };
        parse_owned_containers_mount "$retry_mount" || { echo 'failed to parse retried /containers mount' >&2; exit 1; };
        [ "$mount_id" = "$owned_mount_id" ] && [ "$mount_source" = "$owned_mount_source" ] && [ "$mount_fstype" = "$owned_mount_fstype" ] || { echo 'owned /containers mount changed during cleanup' >&2; exit 1; };
        query_owned_loop;
        [ "$loop" = "$owned_loop" ] || { echo 'owned /containers loop association changed during cleanup' >&2; exit 1; };
      fi;
      umount /containers && break;
      unmount_attempt=$((unmount_attempt + 1));
      if ! mountpoint -q /containers; then
        # Another cleanup actor may have completed the exact unmount between
        # our syscall and observation.  It is safe to continue only once the
        # verified loop is absent from this namespace as well.
        owned_loop_visible_in_current_mount_namespace && { echo 'owned /containers loop mount changed during cleanup' >&2; exit 1; };
        query_owned_loop;
        [ -z "$loop" ] || [ "$loop" = "$owned_loop" ] || { echo 'owned /containers loop association changed during cleanup' >&2; exit 1; };
        break;
      fi;
      [ "$unmount_attempt" -lt 3 ] || { echo 'owned /containers loop mount remained busy' >&2; exit 1; };
    done;
    if mountpoint -q /containers; then echo 'owned /containers loop mount remained mounted' >&2; exit 1; fi;
    query_owned_loop;
  else
    case "$owned_mount_source" in /dev/loop*) echo 'refusing unexpected /containers loop mount' >&2; exit 1;; esac;
  fi;
fi;
if [ -n "$loop" ]; then
  sources=$(findmnt -rn -o SOURCE) || { echo 'failed to query mount sources' >&2; exit 1; };
  set -f;
  for source in $sources; do
    case "$source" in "$loop"|"$loop"\[*) echo 'refusing loop still mounted outside /containers' >&2; exit 1;; esac;
  done;
  # Later steps of this same shell find backups and drop-ins by pattern.
  set +f;
  losetup -d "$loop" || { echo 'failed to detach owned /containers loop' >&2; exit 1; };
  query_owned_loop;
  [ -z "$loop" ] || { echo 'owned /containers loop remained attached' >&2; exit 1; };
fi;
# A native install has no loop image: its managed container roots are direct
# Btrfs children below /containers.  Never erase /containers itself (it may be
# part of /); after the drain, accept only the same Btrfs root as / and remove
# verified child subvolumes deepest first.
if [ -z "$loop" ] && [ ! -e "$img" ] && [ -e /containers ]; then
  test -d /containers && test ! -L /containers && test -O /containers || { echo 'unsafe native /containers root' >&2; exit 1; };
  mountpoint -q /containers && { echo 'refusing mounted native /containers root' >&2; exit 1; };
  root_source=$(findmnt -rn -o SOURCE --target /) || { echo 'failed to identify root source' >&2; exit 1; };
  root_fstype=$(findmnt -rn -o FSTYPE --target /) || { echo 'failed to identify root filesystem' >&2; exit 1; };
  native_source=$(findmnt -rn -o SOURCE --target /containers) || { echo 'failed to identify native /containers source' >&2; exit 1; };
  native_fstype=$(findmnt -rn -o FSTYPE --target /containers) || { echo 'failed to identify native /containers filesystem' >&2; exit 1; };
  [ "$root_fstype" = btrfs ] && [ "$native_fstype" = btrfs ] && [ "$root_source" = "$native_source" ] || { echo 'refusing foreign native /containers filesystem' >&2; exit 1; };
  [ "$(/usr/bin/stat -c %d /)" = "$(/usr/bin/stat -c %d /containers)" ] || { echo 'refusing native /containers device mismatch' >&2; exit 1; };
  native_has_mount() { /usr/bin/awk -v native_root="$1" '$5 == native_root || index($5, native_root "/") == 1 { found=1; exit } END { exit found ? 0 : 1 }' /proc/self/mountinfo; };
  native_runtime_root=/run/prodigy;
  test ! -L "$native_runtime_root" || { echo 'unsafe native cleanup runtime root' >&2; exit 1; };
  mkdir -p "$native_runtime_root" || { echo 'failed to initialize native cleanup runtime root' >&2; exit 1; };
  test -d "$native_runtime_root" && test ! -L "$native_runtime_root" && test -O "$native_runtime_root" || { echo 'unsafe native cleanup runtime root' >&2; exit 1; };
  native_list=$native_runtime_root/.owned-native-subvolumes.$$;
  native_validated=${native_list}.validated;
  native_weighted=${native_list}.weighted;
  native_sorted=${native_list}.sorted;
  native_paths=${native_list}.paths;
  trap 'rm -f -- "$native_list" "$native_validated" "$native_weighted" "$native_sorted" "$native_paths"' EXIT HUP INT TERM;
  for native_temporary in "$native_list" "$native_validated" "$native_weighted" "$native_sorted" "$native_paths"; do
    (set -C; : >"$native_temporary") 2>/dev/null || { echo 'failed to create native cleanup temporary' >&2; exit 1; };
  done;
  btrfs subvolume list -o /containers >"$native_list" || { echo 'failed to list native Prodigy subvolumes' >&2; exit 1; };
  while IFS= read -r native_row; do
    native_relative=$(printf '%s\n' "$native_row" | /usr/bin/sed -n 's/^.* path //p');
    [ -n "$native_relative" ] || { echo 'invalid native Prodigy subvolume row' >&2; exit 1; };
    case "$native_relative" in containers/*) native_suffix=${native_relative#containers/};; *) continue;; esac;
    case "/$native_suffix/" in *'//'*|*'/./'*|*'/../'*) echo 'refusing unsafe native subvolume component' >&2; exit 1;; esac;
    native_subvolume=/containers/$native_suffix;
    test -d "$native_subvolume" && test ! -L "$native_subvolume" && test -O "$native_subvolume" || { echo 'unsafe native Prodigy subvolume' >&2; exit 1; };
    native_has_mount "$native_subvolume" && { echo 'refusing mounted native Prodigy subvolume' >&2; exit 1; };
    printf '%s\n' "$native_subvolume" >>"$native_validated" || { echo 'failed to stage native Prodigy subvolume' >&2; exit 1; };
  done <"$native_list";
  /usr/bin/awk '{ print length, $0 }' "$native_validated" >"$native_weighted" || { echo 'failed to weight native Prodigy subvolumes' >&2; exit 1; };
  /usr/bin/sort -rn "$native_weighted" >"$native_sorted" || { echo 'failed to sort native Prodigy subvolumes' >&2; exit 1; };
  /usr/bin/cut -d' ' -f2- "$native_sorted" >"$native_paths" || { echo 'failed to finalize native Prodigy subvolumes' >&2; exit 1; };
  for native_garbage in )SH"_ctv);
  command.append(ContainerStoreRoot::productionApp);
  command.append(" /containers/storage "_ctv);
  command.append(ContainerStoreRoot::productionSystem);
  command.append(R"SH(; do
    test -e "$native_garbage" || test ! -L "$native_garbage" || { echo 'refusing native Prodigy garbage symlink' >&2; exit 1; };
    test -e "$native_garbage" || continue;
    test -d "$native_garbage" && test ! -L "$native_garbage" && test -O "$native_garbage" || { echo 'unsafe native Prodigy garbage root' >&2; exit 1; };
    native_has_mount "$native_garbage" && { echo 'refusing mounted native Prodigy garbage root' >&2; exit 1; };
  done;
  while IFS= read -r native_subvolume; do
    test -n "$native_subvolume" || { echo 'empty native Prodigy subvolume' >&2; exit 1; };
    btrfs subvolume delete -- "$native_subvolume" || { echo 'failed to remove native Prodigy subvolume' >&2; exit 1; };
  done <"$native_paths";
  for native_garbage in )SH"_ctv);
  command.append(ContainerStoreRoot::productionApp);
  command.append(" /containers/storage "_ctv);
  command.append(ContainerStoreRoot::productionSystem);
  command.append(R"SH(; do
    test -e "$native_garbage" || continue;
    rm -rf -- "$native_garbage" || { echo 'failed to remove native Prodigy garbage' >&2; exit 1; };
  done;
fi)SH"_ctv);
}

// Preserve only the migration-owned database backups before the ordinary reset
// erases /var/lib/prodigy.  The destination name is the exact source basename
// below a UUID-specific directory, so a retry can recognize an already moved
// backup without widening cleanup to arbitrary state directories.
static inline void mothershipAppendProdigyMigrationResetCleanupCommand(uint128_t clusterUUID, String& command)
{
  if (clusterUUID == 0) { command.append("echo 'cluster reset cleanup requires a cluster UUID' >&2; exit 1; "_ctv); return; }

  String retainedRoot = {};
  retainedRoot.snprintf<"/var/lib/prodigy-retained/{itoh}"_ctv>(clusterUUID);
  command.append("umask 077; retained_root=/var/lib/prodigy-retained; cluster_retained_root="_ctv);
  prodigyAppendShellSingleQuoted(command, retainedRoot);
  command.append(R"SH(;
for retained_directory in "$retained_root" "$cluster_retained_root"; do
  test ! -L "$retained_directory" || { echo 'refusing retained directory symlink' >&2; exit 1; };
  mkdir -p "$retained_directory";
  test -d "$retained_directory" && test ! -L "$retained_directory" && test -O "$retained_directory" || { echo 'unsafe retained backup directory' >&2; exit 1; };
  chmod 700 "$retained_directory";
done;
if test -d /var/lib/prodigy; then test "$(stat -c %d /var/lib/prodigy)" = "$(stat -c %d "$retained_root")" || { echo 'retained backup destination is not on the state filesystem' >&2; exit 1; }; fi;
for source in /var/lib/prodigy/state.tidesdb9-* /var/lib/prodigy/state.secrets.tidesdb9-* /var/lib/prodigy/state.retained10-* /var/lib/prodigy/state.secrets.retained10-*; do
  test -e "$source" || test ! -L "$source" || { echo 'refusing retained backup symlink' >&2; exit 1; };
  test -e "$source" || continue;
  name=${source##*/}; suffix=${name##*-};
  case "${name%-*}" in state.tidesdb9|state.secrets.tidesdb9|state.retained10|state.secrets.retained10) ;; *) echo 'unsupported retained backup name' >&2; exit 1;; esac;
  test "${#suffix}" = 16 || { echo 'unsupported retained backup suffix' >&2; exit 1; };
  case "$suffix" in *[!0123456789abcdef]*) echo 'unsupported retained backup suffix' >&2; exit 1;; esac;
  test -d "$source" && test ! -L "$source" && test -O "$source" || { echo 'unsafe retained backup source' >&2; exit 1; };
  destination="$cluster_retained_root/$name";
  if test -e "$destination" || test -L "$destination"; then
    echo 'retained backup collision' >&2; exit 1;
  fi;
  mv -T "$source" "$destination" || { echo 'failed to preserve retained backup' >&2; exit 1; };
done;
sync -f "$cluster_retained_root"; if test -d /var/lib/prodigy; then sync -f /var/lib/prodigy; fi)SH"_ctv);
}

static inline void mothershipAppendProdigyMigrationFenceCleanupCommand(String& command)
{
  command.append(R"SH(dropin_directory=/etc/systemd/system/prodigy.service.d;
removed_migration_dropin=0;
for dropin in "$dropin_directory"/99-tidesdb-migration-????????????????.conf; do
  test -e "$dropin" || test ! -L "$dropin" || { echo 'refusing migration drop-in symlink' >&2; exit 1; };
  test -e "$dropin" || continue;
  name=${dropin##*/}; suffix=${name#99-tidesdb-migration-}; suffix=${suffix%.conf};
  case "$suffix" in *[!0123456789abcdef]*) echo 'refusing non-migration drop-in name' >&2; exit 1;; esac;
  test -f "$dropin" && test ! -L "$dropin" && test -O "$dropin" || { echo 'unsafe migration drop-in' >&2; exit 1; };
  fence=$(sed -n '2{s/^ConditionPathExists=!\(\/.*\/writers-fenced\)$/\1/p;}' "$dropin");
  case "$fence" in
    */migration/guest/writers-fenced) ;;
    /var/lib/prodigy/mothership-local-authority-runtime/*/writers-fenced)
      operation=${fence#/var/lib/prodigy/mothership-local-authority-runtime/}; operation=${operation%/writers-fenced};
      case "$operation" in 0x?*) operation=${operation#0x};; *) echo 'refusing non-migration drop-in' >&2; exit 1;; esac;
      test "${#operation}" -le 32 || { echo 'refusing non-migration drop-in' >&2; exit 1; };
      case "$operation" in *[!0123456789abcdef]*) echo 'refusing non-migration drop-in' >&2; exit 1;; esac;;
    *) echo 'refusing non-migration drop-in' >&2; exit 1;;
  esac;
  test -n "$fence" && printf '[Unit]\nConditionPathExists=!%s\n' "$fence" | cmp -s - "$dropin" || { echo 'refusing non-migration drop-in' >&2; exit 1; };
  rm -- "$dropin" || { echo 'failed to remove migration drop-in' >&2; exit 1; };
  removed_migration_dropin=1;
done;
if test "$removed_migration_dropin" = 1; then sync -f "$dropin_directory"; systemctl daemon-reload; fi
)SH"_ctv);
}

// A remote runtime-recovery fence lives outside /var/lib/prodigy in a
// systemd drop-in.  Preserve the operation directory before the ordinary
// uninstall removes its state, and remove only a drop-in whose contents bind
// to that directory's immutable request.  Operation names are written without
// leading zeros, so they can be shorter than 32 digits.  This is intentionally narrower
// than the migration cleanup above: an unrelated prodigy.service.d policy is
// never a cluster-removal artifact.
static inline void mothershipAppendRemoteRuntimeRecoveryCleanupCommand(uint128_t clusterUUID, String& command)
{
  if (clusterUUID == 0) { command.append("echo 'runtime recovery cleanup requires a cluster UUID' >&2; exit 1; "_ctv); return; }
  String retainedRoot = {};
  retainedRoot.snprintf<"/var/lib/prodigy-retained/{itoh}/runtime-recovery"_ctv>(clusterUUID);
  command.append("umask 077; recovery_root=/var/lib/prodigy/runtime-recovery; retained_recovery_root="_ctv);
  prodigyAppendShellSingleQuoted(command, retainedRoot);
  command.append(R"SH(;
test ! -L "$recovery_root" || { echo 'refusing runtime recovery root symlink' >&2; exit 1; };
if test -e "$recovery_root"; then
  test -d "$recovery_root" && test -O "$recovery_root" && test "$(stat -c '%a' "$recovery_root")" = 700 || { echo 'unsafe runtime recovery root' >&2; exit 1; };
  test ! -L "$retained_recovery_root" || { echo 'refusing retained runtime recovery symlink' >&2; exit 1; };
  mkdir -p "$retained_recovery_root";
  test -d "$retained_recovery_root" && test ! -L "$retained_recovery_root" && test -O "$retained_recovery_root" || { echo 'unsafe retained runtime recovery root' >&2; exit 1; };
  chmod 700 "$retained_recovery_root";
  test "$(stat -c %d "$recovery_root")" = "$(stat -c %d "$retained_recovery_root")" || { echo 'retained runtime recovery destination is not on the state filesystem' >&2; exit 1; };
  for operation_root in "$recovery_root"/*; do
    test -e "$operation_root" || test ! -L "$operation_root" || { echo 'refusing runtime recovery operation symlink' >&2; exit 1; };
    test -e "$operation_root" || continue;
    operation=${operation_root##*/}; operation_hex=${operation#0x};
    case "$operation" in 0x?*) ;; *) echo 'invalid runtime recovery operation name' >&2; exit 1;; esac;
    test "${#operation_hex}" -le 32 || { echo 'invalid runtime recovery operation name' >&2; exit 1; };
    case "$operation_hex" in *[!0123456789abcdef]*) echo 'invalid runtime recovery operation name' >&2; exit 1;; esac;
    test -d "$operation_root" && test ! -L "$operation_root" && test -O "$operation_root" && test "$(stat -c '%a' "$operation_root")" = 700 || { echo 'unsafe runtime recovery operation root' >&2; exit 1; };
    destination="$retained_recovery_root/$operation";
    test ! -e "$destination" && test ! -L "$destination" || { echo 'runtime recovery archival collision' >&2; exit 1; };
    request="$operation_root/request.bin";
    if test -e "$request" || test -L "$request"; then
      test -f "$request" && test ! -L "$request" && test -O "$request" && test "$(stat -c '%a:%h' "$request")" = 600:1 || { echo 'unsafe runtime recovery request' >&2; exit 1; };
      binding=$(sha256sum "$request" | awk '{print $1}');
      case "$binding" in ????????????????????????????????????????????????????????????????) ;; *) echo 'invalid runtime recovery request digest' >&2; exit 1;; esac;
      dropin=/etc/systemd/system/prodigy.service.d/99-tidesdb-migration-${binding%${binding#????????????????}}.conf;
      removed="$operation_root/startup-fence-${binding%${binding#????????????????}}.conf.removed";
      active_content="[Unit]\nConditionPathExists=!$operation_root/writers-fenced\n[Service]\nRestart=no\n";
      legacy_content="[Unit]\nConditionPathExists=!$operation_root/writers-fenced\n";
      test ! -L "$dropin" || { echo 'refusing runtime recovery drop-in symlink' >&2; exit 1; };
      test ! -L "$removed" || { echo 'refusing archived runtime recovery drop-in symlink' >&2; exit 1; };
      if test -e "$dropin"; then
        test -f "$dropin" && test ! -L "$dropin" && test -O "$dropin" && test "$(stat -c '%a:%h' "$dropin")" = 600:1 || { echo 'unsafe runtime recovery drop-in' >&2; exit 1; };
        { printf %b "$active_content" | cmp -s - "$dropin" || printf %b "$legacy_content" | cmp -s - "$dropin"; } || { echo 'runtime recovery drop-in binding differs' >&2; exit 1; };
        test ! -e "$removed" || { echo 'runtime recovery archived drop-in collision' >&2; exit 1; };
        mv -T "$dropin" "$removed" || { echo 'failed to archive runtime recovery drop-in' >&2; exit 1; };
        sync -f "$operation_root";
        removed_runtime_recovery_dropin=1;
      elif test -e "$removed"; then
        test -f "$removed" && test ! -L "$removed" && test -O "$removed" && test "$(stat -c '%a:%h' "$removed")" = 600:1 || { echo 'unsafe archived runtime recovery drop-in' >&2; exit 1; };
        { printf %b "$active_content" | cmp -s - "$removed" || printf %b "$legacy_content" | cmp -s - "$removed"; } || { echo 'archived runtime recovery drop-in binding differs' >&2; exit 1; };
      fi;
    fi;
    mv -T "$operation_root" "$destination" || { echo 'failed to preserve runtime recovery evidence' >&2; exit 1; };
  done;
  rmdir "$recovery_root" || { echo 'runtime recovery root has unarchived evidence' >&2; exit 1; };
  sync -f "$retained_recovery_root";
fi;
if test "${removed_runtime_recovery_dropin:-0}" = 1; then systemctl daemon-reload; fi
)SH"_ctv);
}

static inline bool mothershipProdigyStateDBPathInsideDefaultRoot(const String& stateDBPath)
{
  constexpr static const char *defaultStatePrefix = "/var/lib/prodigy/";
  return stateDBPath.size() > 17 && std::memcmp(stateDBPath.data(), defaultStatePrefix, 17) == 0;
}

// PRODIGY_STATE_DB is an environment override, so it is never ownership proof
// by itself.  A state path inside /var/lib/prodigy is covered by that fixed
// root; any other path must be a canonical Prodigy-named removal root.
static inline bool mothershipValidateLocalProdigyStateDBRemovalPath(const String& stateDBPath, String *failure = nullptr)
{
  if (mothershipCanonicalAbsolutePathValid(stateDBPath) &&
      (mothershipProdigyStateDBPathInsideDefaultRoot(stateDBPath) || mothershipProdigyRemovalRootValid(stateDBPath)))
  {
    return true;
  }
  if (failure)
  {
    failure->snprintf<"refusing to remove local prodigy state {}: PRODIGY_STATE_DB must be a canonical absolute path inside /var/lib/prodigy or another Prodigy-named directory (not /, a home directory, or a system tree)"_ctv>(stateDBPath);
  }
  return false;
}

static inline bool mothershipBuildProdigyStateWipeCommand(const String& stateDBPath, uint128_t clusterUUID, String& command, String *failure = nullptr)
{
  command.clear();
  if (mothershipValidateLocalProdigyStateDBRemovalPath(stateDBPath, failure) == false)
  {
    return false;
  }
  command.assign("set -eu; "_ctv);
  mothershipAppendProdigyOwnedStorageCleanupCommand(command);
  command.append("; "_ctv);
  if (clusterUUID != 0) {
    mothershipAppendProdigyMigrationResetCleanupCommand(clusterUUID, command);
    command.append("; "_ctv);
  }
  command.append("rm -rf /run/prodigy /var/lib/prodigy"_ctv);
  Vector<String> durableParents = {"/run"_ctv, "/var/lib"_ctv};
  if (mothershipProdigyStateDBPathInsideDefaultRoot(stateDBPath) == false) {
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, stateDBPath);
    String stateParent = {};
    prodigyDirname(stateDBPath, stateParent);
    if (stateParent.size() > 0) durableParents.push_back(std::move(stateParent));
  }
  if (clusterUUID != 0) {
    command.append("; "_ctv);
    mothershipAppendProdigyMigrationFenceCleanupCommand(command);
  }
  command.append(" "_ctv);
  mothershipAppendProdigyRemovalDurabilityBarrier(command, durableParents);
  if (failure) failure->clear();
  return true;
}

static inline bool mothershipBuildProdigyStateWipeCommand(const String& stateDBPath, String& command, String *failure = nullptr)
{
  return mothershipBuildProdigyStateWipeCommand(stateDBPath, 0, command, failure);
}

static inline void mothershipAppendEmptyRemoteRuntimeDirectoryCleanupCommand(String& command)
{
  // After detaching Prodigy's loop volume the backing filesystem can expose
  // the empty storage and app-store directories Prodigy created below
  // /containers. Keep external mounts and data, and never remove /containers
  // itself: the host may own it (tmpfiles, an operator, part of /), and
  // nothing records that an install created it.
  command.append(R"SH(
if test -d /containers && test ! -L /containers && ! mountpoint -q /containers; then
  rmdir /containers/storage )SH"_ctv);
  command.append(ContainerStoreRoot::productionApp);
  command.append(R"SH( 2>/dev/null || :;
fi;
rmdir /etc/systemd/system/prodigy.service.d 2>/dev/null || :;
)SH"_ctv);
}

static inline void mothershipResolveRemoteProdigyRemovalRoot(const MothershipProdigyCluster& cluster, String& remoteProdigyPath)
{
  if (cluster.remoteProdigyPath.size() > 0)
  {
    remoteProdigyPath = cluster.remoteProdigyPath;
  }
  else
  {
    remoteProdigyPath.assign(defaultMothershipRemoteProdigyPath());
  }
}

static inline const MothershipProdigyClusterControl *mothershipFindRemovalControlSocket(const MothershipProdigyCluster& cluster)
{
  for (const MothershipProdigyClusterControl& control : cluster.controls)
  {
    if (control.kind == MothershipClusterControlKind::unixSocket && control.path.size() > 0)
    {
      return &control;
    }
  }
  return nullptr;
}

// The registry's install root and control record drive deletions on remote
// machines.  Reject a corrupted or hostile record before any removal step.
static inline bool mothershipValidateRemoteProdigyRemovalPaths(const MothershipProdigyCluster& cluster, String *failure = nullptr)
{
  String remoteProdigyPath = {};
  mothershipResolveRemoteProdigyRemovalRoot(cluster, remoteProdigyPath);
  if (mothershipProdigyRemovalRootValid(remoteProdigyPath) == false)
  {
    if (failure)
    {
      failure->snprintf<"refusing to remove remote prodigy install root {}: remoteProdigyPath must be a canonical absolute Prodigy-named directory (not /, a home directory, or a system tree)"_ctv>(remoteProdigyPath);
    }
    return false;
  }
  if (const MothershipProdigyClusterControl *control = mothershipFindRemovalControlSocket(cluster);
      control != nullptr && mothershipCanonicalAbsolutePathValid(control->path) == false)
  {
    if (failure)
    {
      failure->snprintf<"refusing to remove remote control socket {}: unixSocket control path must be canonical and absolute"_ctv>(control->path);
    }
    return false;
  }
  if (failure) failure->clear();
  return true;
}

// Validate every removal target derived from Mothership's registry record or
// environment before the first side effect (DNS teardown, wipes, deletes).
static inline bool mothershipValidateClusterRemovalPaths(const MothershipProdigyCluster& cluster, String *failure = nullptr)
{
  if (cluster.deploymentMode == MothershipClusterDeploymentMode::local && mothershipClusterIncludesLocalMachine(cluster))
  {
    String stateDBPath = {};
    resolveProdigyPersistentStateDBPath(stateDBPath);
    if (mothershipValidateLocalProdigyStateDBRemovalPath(stateDBPath, failure) == false)
    {
      return false;
    }
  }
  if (cluster.deploymentMode == MothershipClusterDeploymentMode::remote)
  {
    return mothershipValidateRemoteProdigyRemovalPaths(cluster, failure);
  }
  if (failure) failure->clear();
  return true;
}

// Appends a find that selects what Brains and workers staged beside this
// install root for an update: real directories with exactly the name an
// installer gives them, owned by the caller and not a mount. The caller adds
// the action: with -exec in it, find prints nothing by itself.
static inline void mothershipAppendInstallStageSearch(const String& installRoot, String& command)
{
  String parent = {}, pattern = {};
  prodigyDirname(installRoot, parent);
  uint64_t leaf = installRoot.size();
  while (leaf > 0 && installRoot[leaf - 1] != '/') --leaf;
  for (; leaf < installRoot.size(); ++leaf)
  {
    const char c = installRoot[leaf];
    if (c == '*' || c == '?' || c == '[' || c == '\\') pattern.append('\\');
    pattern.append(c);
  }
  pattern.append(".incoming."_ctv);
  for (uint32_t index = 0; index < 6; ++index) pattern.append("[A-Za-z0-9]"_ctv);
  command.append("LC_ALL=C find "_ctv);
  prodigyAppendShellSingleQuoted(command, parent);
  command.append(" -mindepth 1 -maxdepth 1 -type d -uid \"$(id -u)\" -name "_ctv);
  prodigyAppendShellSingleQuoted(command, pattern);
  command.append(" ! -exec mountpoint -q {} \\;"_ctv);
}

static inline bool mothershipBuildRemoteProdigyUninstallCommand(const MothershipProdigyCluster& cluster, String& command, String *failure = nullptr)
{
  command.clear();
  if (mothershipValidateRemoteProdigyRemovalPaths(cluster, failure) == false)
  {
    return false;
  }

  String remoteProdigyPath = {};
  mothershipResolveRemoteProdigyRemovalRoot(cluster, remoteProdigyPath);

  ProdigyInstallRootPaths installPaths = {};
  prodigyBuildInstallRootPaths(remoteProdigyPath, installPaths);

  String remoteRootParent = {};
  prodigyDirname(remoteProdigyPath, remoteRootParent);

  String remoteUnitTempPath = {};
  remoteUnitTempPath.assign(remoteRootParent);
  if (remoteUnitTempPath.size() > 0 && remoteUnitTempPath[remoteUnitTempPath.size() - 1] != '/')
  {
    remoteUnitTempPath.append('/');
  }
  remoteUnitTempPath.append("prodigy.service.tmp"_ctv);

  String remoteBundleTempPath = {};
  remoteBundleTempPath.assign(remoteRootParent);
  if (remoteBundleTempPath.size() > 0 && remoteBundleTempPath[remoteBundleTempPath.size() - 1] != '/')
  {
    remoteBundleTempPath.append('/');
  }
  remoteBundleTempPath.append("prodigy.bundle.tar.zst.tmp"_ctv);

  String controlSocketPath = {};
  if (const MothershipProdigyClusterControl *control = mothershipFindRemovalControlSocket(cluster))
  {
    controlSocketPath = control->path;
  }

  command.assign("set -eu; "_ctv);
  mothershipAppendProdigyOwnedStorageCleanupCommand(command);
  command.append("; "_ctv);
  mothershipAppendProdigyMigrationResetCleanupCommand(cluster.clusterUUID, command);
  command.append("; "_ctv);
  mothershipAppendRemoteRuntimeRecoveryCleanupCommand(cluster.clusterUUID, command);
  mothershipAppendProdigyMigrationFenceCleanupCommand(command);
  command.append("rm -f /etc/systemd/system/prodigy.service /etc/systemd/system/prodigy.service.tmp /etc/systemd/system/multi-user.target.wants/prodigy.service"_ctv);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, remoteUnitTempPath);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, remoteBundleTempPath);
  command.append(" /root/prodigy.bundle.new.tar.zst "_ctv);
  String installLockPath = {};
  prodigyInstallRootLockPath(remoteProdigyPath, installLockPath);
  prodigyAppendShellSingleQuoted(command, installLockPath);
  if (controlSocketPath.size() > 0)
  {
    // A control record is connection metadata, not ownership of an arbitrary
    // remote file: remove it only while it is still a socket.
    command.append("; if test -S "_ctv);
    prodigyAppendShellSingleQuoted(command, controlSocketPath);
    command.append("; then rm -f -- "_ctv);
    prodigyAppendShellSingleQuoted(command, controlSocketPath);
    command.append("; fi"_ctv);
  }
  command.append("; rm -rf /run/prodigy /var/lib/prodigy /var/log/prodigy "_ctv);
  prodigyAppendShellSingleQuoted(command, installPaths.installRoot);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, installPaths.installRootTemp);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, installPaths.installRootPrevious);
  command.append("; "_ctv);
  mothershipAppendInstallStageSearch(remoteProdigyPath, command);
  command.append(" -exec rm -rf -- {} +"_ctv);
  Vector<String> durableParents = {"/run"_ctv, "/var/lib"_ctv, "/var/log"_ctv, "/etc/systemd/system"_ctv, "/root"_ctv};
  if (remoteRootParent.size() > 0) durableParents.push_back(remoteRootParent);
  if (controlSocketPath.size() > 0)
  {
    String controlParent = {};
    prodigyDirname(controlSocketPath, controlParent);
    // The barrier already covers the surviving parent of each removed tree.
    // Only an independently located socket needs its own directory synced.
    const auto insideRemovedTree = [&](const String& tree) {
      return !tree.empty() && controlParent.size() >= tree.size() &&
          std::memcmp(controlParent.data(), tree.data(), tree.size()) == 0 &&
          (controlParent.size() == tree.size() || controlParent[tree.size()] == '/');
    };
    if (!controlParent.empty() && !insideRemovedTree("/run/prodigy"_ctv) &&
        !insideRemovedTree("/var/lib/prodigy"_ctv) && !insideRemovedTree("/var/log/prodigy"_ctv) &&
        !insideRemovedTree(installPaths.installRoot) && !insideRemovedTree(installPaths.installRootTemp) &&
        !insideRemovedTree(installPaths.installRootPrevious))
      durableParents.push_back(std::move(controlParent));
  }
  command.append("; "_ctv);
  mothershipAppendEmptyRemoteRuntimeDirectoryCleanupCommand(command);
  mothershipAppendProdigyRemovalDurabilityBarrier(command, durableParents);
  command.append("systemctl daemon-reload || true; systemctl reset-failed prodigy || true"_ctv);
  if (failure) failure->clear();
  return true;
}

// A transport close is not evidence that an uninstall reached its final rm.
// In particular, a guest reboot can close an SSH channel after accepting the
// command while leaving its old Prodigy state on disk.  Run this only from a
// newly connected SSH session after the uninstall command has returned
// successfully.  The remote mode owns the unit and install tree; the local
// mode owns just its runtime/state tree and must not claim the remote unit was
// removed.
static inline void mothershipBuildProdigyRemovalPostconditionCommand(const MothershipProdigyCluster& cluster, String& command)
{
  command.assign("set -eu; "_ctv);
  command.append(R"SH(for removed_path in /run/prodigy /var/lib/prodigy; do
  test ! -e "$removed_path" && test ! -L "$removed_path" || { echo "prodigy removal left $removed_path" >&2; exit 1; };
done;
)SH"_ctv);

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::remote)
  {
    String remoteProdigyPath = {};
    mothershipResolveRemoteProdigyRemovalRoot(cluster, remoteProdigyPath);
    ProdigyInstallRootPaths installPaths = {};
    prodigyBuildInstallRootPaths(remoteProdigyPath, installPaths);
    String remoteRootParent = {};
    prodigyDirname(remoteProdigyPath, remoteRootParent);
    String remoteUnitTempPath = remoteRootParent;
    if (remoteUnitTempPath.size() > 0 && remoteUnitTempPath[remoteUnitTempPath.size() - 1] != '/') remoteUnitTempPath.append('/');
    remoteUnitTempPath.append("prodigy.service.tmp"_ctv);
    String remoteBundleTempPath = remoteRootParent;
    if (remoteBundleTempPath.size() > 0 && remoteBundleTempPath[remoteBundleTempPath.size() - 1] != '/') remoteBundleTempPath.append('/');
    remoteBundleTempPath.append("prodigy.bundle.tar.zst.tmp"_ctv);

    command.append("for removed_path in /var/log/prodigy /etc/systemd/system/prodigy.service /etc/systemd/system/prodigy.service.tmp /etc/systemd/system/multi-user.target.wants/prodigy.service "_ctv);
    prodigyAppendShellSingleQuoted(command, remoteUnitTempPath);
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, remoteBundleTempPath);
    command.append(" /root/prodigy.bundle.new.tar.zst "_ctv);
    String installLockPath = {};
    prodigyInstallRootLockPath(remoteProdigyPath, installLockPath);
    prodigyAppendShellSingleQuoted(command, installLockPath);
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, installPaths.installRoot);
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, installPaths.installRootTemp);
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, installPaths.installRootPrevious);
    command.append(R"SH(; do
  test ! -e "$removed_path" && test ! -L "$removed_path" || { echo "prodigy removal left $removed_path" >&2; exit 1; };
done;
removed_path=$()SH"_ctv);
    mothershipAppendInstallStageSearch(remoteProdigyPath, command);
    command.append(R"SH( -print);
test -z "$removed_path" || { echo "prodigy removal left $removed_path" >&2; exit 1; };
systemctl daemon-reload;
load=$(systemctl show --property=LoadState --value prodigy) || { echo 'failed to query removed prodigy service' >&2; exit 1; };
[ "$load" = not-found ] || { echo 'prodigy service unit remains installed' >&2; exit 1; };
active=$(systemctl show --property=ActiveState --value prodigy) || { echo 'failed to query removed prodigy service activity' >&2; exit 1; };
pid=$(systemctl show --property=MainPID --value prodigy) || { echo 'failed to query removed prodigy service pid' >&2; exit 1; };
[ "$pid" = 0 ] && [ "$active" = inactive ] || { echo 'prodigy service remains active after removal' >&2; exit 1; };
)SH"_ctv);
  }

  command.append("printf '%s\\n' mothership-prodigy-removal-postcondition-complete"_ctv);
}

static inline void mothershipRenderClusterRemoveMachineKey(const MothershipProdigyClusterMachine& machine, String& key)
{
  key.clear();

  if (machine.cloudPresent() && machine.cloud.cloudID.size() > 0)
  {
    key.assign(machine.cloud.cloudID);
    return;
  }

  if (machine.addresses.privateAddresses.empty() == false)
  {
    key.assign(machine.addresses.privateAddresses[0].address);
    return;
  }

  if (machine.ssh.address.size() > 0)
  {
    key.assign(machine.ssh.address);
    key.snprintf_add<":{itoa}"_ctv>(uint64_t(machine.ssh.port));
    return;
  }

  if (machine.addresses.publicAddresses.empty() == false)
  {
    key.assign(machine.addresses.publicAddresses[0].address);
    return;
  }

  key.assign(machine.cloud.schema);
  key.snprintf_add<":{itoa}:{itoa}"_ctv>(uint64_t(machine.source), uint64_t(machine.isBrain));
}

static inline bool mothershipAppendUniqueClusterRemoveMachine(Vector<MothershipProdigyClusterMachine>& machines, const MothershipProdigyClusterMachine& candidate, bool sameHostKey = false)
{
  String candidateKey = {};
  mothershipRenderClusterRemoveMachineKey(candidate, candidateKey);

  for (const MothershipProdigyClusterMachine& existing : machines)
  {
    String existingKey = {};
    mothershipRenderClusterRemoveMachineKey(existing, existingKey);
    if (existingKey.equals(candidateKey) &&
        (sameHostKey == false || mothershipSSHHostKeyIdentity(existing.ssh.hostPublicKeyOpenSSH) == mothershipSSHHostKeyIdentity(candidate.ssh.hostPublicKeyOpenSSH)))
    {
      return false;
    }
  }

  machines.push_back(candidate);
  return true;
}

static inline void mothershipPopulateRemoveMachineFromTopology(const ClusterMachine& source, MothershipProdigyClusterMachine& target)
{
  target = {};
  target.source = (source.source == ClusterMachineSource::created)
                      ? MothershipClusterMachineSource::created
                      : MothershipClusterMachineSource::adopted;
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
}

// The same for a member that is wiped over SSH.
static inline void mothershipPopulateCleanupMachine(const MothershipProdigyCluster& cluster, const ClusterMachine& member, MothershipProdigyClusterMachine& machine)
{
  mothershipPopulateRemoveMachineFromTopology(member, machine);
  machine.rackUUID = member.rackUUID;
  IPAddress resolved = {};
  if (machine.ssh.address.empty()) (void)member.resolvePeerAddress(resolved, &machine.ssh.address);
  if (machine.ssh.user.empty()) machine.ssh.user = cluster.bootstrapSshUser;
  if (machine.ssh.user.empty()) machine.ssh.user.assign("root"_ctv);
}

static inline void mothershipCollectAdoptedClusterRemoveMachines(const MothershipProdigyCluster& cluster, Vector<MothershipProdigyClusterMachine>& machines)
{
  machines.clear();
  Vector<MothershipProdigyClusterMachine> declared = cluster.machines;
  (void)mothershipFollowMovedAdoptedMachines(declared, cluster.topology);

  for (const MothershipProdigyClusterMachine& machine : declared)
  {
    if (machine.source != MothershipClusterMachineSource::adopted)
    {
      continue;
    }

    // One can have moved to the address that is on record for another one.
    (void)mothershipAppendUniqueClusterRemoveMachine(machines, machine, true);
  }

  if (cluster.deploymentMode != MothershipClusterDeploymentMode::remote)
  {
    return;
  }

  for (const ClusterMachine& topologyMachine : cluster.topology.machines)
  {
    if (topologyMachine.source != ClusterMachineSource::adopted)
    {
      continue;
    }

    MothershipProdigyClusterMachine machine = {};
    mothershipPopulateRemoveMachineFromTopology(topologyMachine, machine);
    (void)mothershipAppendUniqueClusterRemoveMachine(machines, machine);
  }
}

// The Brain owns machine budgets. The registry's copy is stale whenever its
// write failed after the Brain accepted a change. A schema the Brain does not
// have buys nothing.
static inline void mothershipApplyLiveMachineBudgets(Vector<MothershipProdigyClusterMachineSchema>& schemas, const FreezeProvisioning& report)
{
  for (MothershipProdigyClusterMachineSchema& schema : schemas)
  {
    schema.budget = 0;
    for (const FreezeProvisioning::SchemaBudget& live : report.budgets)
      if (live.schema.equals(schema.schema)) schema.budget = live.budget;
  }
}

// The registry must name an adopted machine before anything tags it: removal
// and rollback clear and exclude only the machines the registry names.
static inline bool mothershipAdoptedMachinesRecorded(const MothershipProdigyCluster& stored, const Vector<ClusterMachine>& machines, String& failure)
{
  Vector<MothershipProdigyClusterMachine> recorded = {};
  mothershipCollectAdoptedClusterRemoveMachines(stored, recorded);
  for (const ClusterMachine& machine : machines)
  {
    if (machine.source != ClusterMachineSource::adopted || machine.backing != ClusterMachineBacking::cloud) continue;
    if (machine.cloud.cloudID.empty() ||
        std::none_of(recorded.begin(), recorded.end(), [&](const auto& known) { return known.cloud.cloudID.equals(machine.cloud.cloudID); }))
    {
      failure.snprintf<"refusing to tag adopted machine {} that the cluster registry does not record"_ctv>(machine.cloud.cloudID);
      return false;
    }
  }
  return true;
}

static inline bool mothershipRunOfflineDNSRecovery(const MothershipProdigyCluster& cluster, MothershipOfflineDNSRecoveryHooks& hooks, MothershipClusterRemoveSummary& summary, String *failure = nullptr, MothershipOfflineDNSRecoveryMode mode = MothershipOfflineDNSRecoveryMode::strict)
{
  summary = {};
  if (failure) failure->clear();
  if (cluster.clusterUUID == 0 || cluster.deploymentMode == MothershipClusterDeploymentMode::test || cluster.includeLocalMachine)
  {
    if (failure) failure->assign("offline DNS recovery requires an identified SSH-only cluster"_ctv);
    return false;
  }
  if (mothershipValidateClusterRemovalPaths(cluster, failure) == false)
  {
    return false;
  }
  for (const MothershipProdigyClusterMachine& machine : cluster.machines)
  {
    if (machine.source != MothershipClusterMachineSource::adopted || machine.ssh.address.size() == 0 || machine.ssh.user.size() == 0)
    {
      if (failure) failure->assign("offline DNS recovery requires complete adopted SSH registration"_ctv);
      return false;
    }
  }
  Vector<MothershipProdigyClusterMachine> machines = {};
  mothershipCollectAdoptedClusterRemoveMachines(cluster, machines);
  if (machines.empty() || cluster.topology.machines.empty()) { if (failure) failure->assign("offline DNS recovery requires complete adopted topology"_ctv); return false; }
  MothershipOfflineDNSCleanupInventory expected = {}; expected.clusterUUID = cluster.clusterUUID;
  for (const ClusterMachine& machine : cluster.topology.machines)
  {
    if (machine.source != ClusterMachineSource::adopted || machine.uuid == 0 || machine.ssh.address.size() == 0) { if (failure) failure->assign("offline DNS recovery topology mapping is incomplete"_ctv); return false; }
    expected.machines.push_back({.uuid = machine.uuid, .sshAddress = machine.ssh.address});
  }
  std::sort(expected.machines.begin(), expected.machines.end(), [](const auto& a, const auto& b) { return a.uuid < b.uuid || (a.uuid == b.uuid && prodigyPersistentStringComesBefore(a.sshAddress, b.sshAddress)); });
  if (expected.machines.size() != machines.size()) { if (failure) failure->assign("offline DNS recovery adopted machine membership mismatch"_ctv); return false; }
  for (uint32_t i = 0; i < expected.machines.size(); ++i)
  {
    for (uint32_t previous = 0; previous < i; ++previous)
    {
      if (expected.machines[previous].uuid == expected.machines[i].uuid || expected.machines[previous].sshAddress == expected.machines[i].sshAddress)
      {
        if (failure) failure->assign("offline DNS recovery topology mapping is duplicate"_ctv);
        return false;
      }
    }
    bool found = false; for (const MothershipProdigyClusterMachine& registered : machines) if (registered.ssh.address == expected.machines[i].sshAddress) found = true;
    if (found == false) { if (failure) failure->assign("offline DNS recovery adopted machine membership mismatch"_ctv); return false; }
  }
  for (const MothershipProdigyClusterMachine& machine : machines)
    if (hooks.prepare(machine, failure) == false) return false;
  for (const MothershipProdigyClusterMachine& machine : machines)
    if (hooks.quiesce(machine, failure) == false) return false;
  MothershipOfflineDNSCleanupInventory inventory = {};
  bool sawAuthoritativeSnapshot = false;
  for (const MothershipProdigyClusterMachine& machine : machines)
  {
    MothershipOfflineDNSCleanupInventory observed = {};
    if (hooks.exportInventory(machine, observed, failure) == false) return false;
    if (observed.clusterUUID != cluster.clusterUUID ||
        (mode == MothershipOfflineDNSRecoveryMode::strict && observed.sourceSnapshotClusterUUID != cluster.clusterUUID) ||
        (mode == MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot &&
         observed.sourceSnapshotClusterUUID != 0 && observed.sourceSnapshotClusterUUID != cluster.clusterUUID) ||
        (inventory.clusterUUID != 0 && mothershipOfflineDNSCleanupInventoryMatches(inventory, observed) == false))
    { if (failure) failure->assign("offline DNS recovery inventories do not match"_ctv); return false; }

    if (mode == MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot)
    {
      uint128_t expectedLocalUUID = 0;
      for (const MothershipOfflineDNSCleanupInventory::Machine& expectedMachine : expected.machines)
        if (expectedMachine.sshAddress == machine.ssh.address) { expectedLocalUUID = expectedMachine.uuid; break; }
      if (observed.sourceOwnerClusterUUID != cluster.clusterUUID || observed.sourceLocalMachineUUID == 0 ||
          observed.sourceLocalMachineUUID != expectedLocalUUID)
      {
        if (failure) failure->assign("offline DNS recovery local public ownership does not match registered machine"_ctv);
        return false;
      }
    }
    sawAuthoritativeSnapshot = sawAuthoritativeSnapshot || observed.sourceSnapshotClusterUUID == cluster.clusterUUID;
    inventory = std::move(observed);
  }
  if (mode == MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot && sawAuthoritativeSnapshot == false)
  {
    if (failure) failure->assign("offline DNS recovery requires an authoritative snapshot witness"_ctv);
    return false;
  }
  if (mode == MothershipOfflineDNSRecoveryMode::allowUnconfiguredSnapshot && inventory.dnsRecordLeases.empty() == false)
  {
    if (failure) failure->assign("offline unconfigured DNS recovery requires no DNS leases"_ctv);
    return false;
  }
  MothershipOfflineDNSCleanupInventory observed = {}; observed.clusterUUID = inventory.clusterUUID; observed.machines = inventory.machines;
  if (mothershipOfflineDNSCleanupInventoryMatches(expected, observed) == false) { if (failure) failure->assign("offline DNS recovery inventory source membership mismatch"_ctv); return false; }
  if (hooks.removeDNS(inventory, summary.removedDNSRecords, failure) == false) return false;
  summary.dnsTeardownCompleted = true;
  for (const MothershipProdigyClusterMachine& machine : machines)
  {
    if (hooks.wipe(machine, failure) == false) return false;
    summary.wipedMachines.push_back(machine);
    summary.wipedAdoptedMachines += 1;
  }
  return true;
}

static inline void mothershipCollectCreatedCloudClusterRemoveMachines(const MothershipProdigyCluster& cluster, Vector<ClusterMachine>& machines)
{
  machines.clear();

  for (const ClusterMachine& topologyMachine : cluster.topology.machines)
  {
    if (topologyMachine.source != ClusterMachineSource::created || topologyMachine.backing != ClusterMachineBacking::cloud || topologyMachine.cloud.cloudID.size() == 0)
    {
      continue;
    }

    bool duplicate = false;
    for (const ClusterMachine& existing : machines)
    {
      if (existing.cloud.cloudID.equals(topologyMachine.cloud.cloudID))
      {
        duplicate = true;
        break;
      }
    }

    if (duplicate)
    {
      continue;
    }

    machines.push_back(topologyMachine);
  }
}

// Adds the live machines the stored topology does not hold, matched by
// machine UUID or cloud ID.
static inline void mothershipMergeLiveClusterRemoveTopology(ClusterTopology& stored, const ClusterTopology& live)
{
  for (const ClusterMachine& machine : live.machines)
  {
    bool known = false;
    for (const ClusterMachine& existing : stored.machines)
    {
      if ((machine.uuid != 0 && existing.uuid == machine.uuid) ||
          (machine.cloud.cloudID.size() > 0 && existing.cloud.cloudID.equals(machine.cloud.cloudID)))
      {
        known = true;
        break;
      }
    }
    if (known == false) stored.machines.push_back(machine);
  }
}

// A creation that failed early recorded its seed before it had a UUID. That
// entry is no member: the seed is declared, and a Brain names it by its UUID.
static inline void mothershipDropSeedsWithoutUUID(MothershipProdigyCluster& cluster)
{
  std::erase_if(cluster.topology.machines, [](const ClusterMachine& member) { return member.uuid == 0 && member.source == ClusterMachineSource::adopted; });
}

// Brings the record up to date with the members that the cluster has now. An
// earlier command can have added some without storing them. Answers whether
// anything changed.
static inline bool mothershipTakeMembersBeforeRemoval(MothershipProdigyCluster& cluster, const ClusterTopology& live)
{
  if (live.version < cluster.topology.version) return false;
  const ClusterTopology record = cluster.topology;
  const size_t declared = cluster.machines.size();
  // The removal of the other clusters asks for the live members itself.
  if (mothershipClusterListsItsMachines(cluster))
  {
    mothershipDropSeedsWithoutUUID(cluster);
    const size_t known = cluster.topology.machines.size();
    mothershipMergeLiveClusterRemoveTopology(cluster.topology, live);
    const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(cluster.machines, cluster.topology.machines);
    for (size_t index = known; index < cluster.topology.machines.size(); ++index)
    {
      const ClusterMachine& member = cluster.topology.machines[index];
      if (member.source != ClusterMachineSource::adopted || member.ssh.hostPublicKeyOpenSSH.empty() || std::find(found.begin(), found.end(), &member) != found.end()) continue;
      mothershipPopulateCleanupMachine(cluster, member, cluster.machines.emplace_back());
    }
  }
  return mothershipTakeMemberAddresses(cluster, live) || !(cluster.topology == record) || cluster.machines.size() != declared;
}

// The wait between removal's tag sweeps.  Brains are stopped before the
// sweeps, so only a purchase the provider accepted before then can still
// appear, and providers list an accepted machine within seconds; 90 s
// leaves a wide margin.
static constexpr uint32_t mothershipRemovalSweepQuietMs = 90'000;

// The machines removal stops Prodigy on before it wipes or destroys
// anything: every machine that may run a Brain, adopted or created.  With
// no live topology the stored Brain flags may be stale, so every machine.
static inline void mothershipCollectClusterRemoveBrainMachines(const MothershipProdigyCluster& cluster,
                                                               const Vector<MothershipProdigyClusterMachine>& adoptedMachines,
                                                               bool everyMachine,
                                                               Vector<MothershipProdigyClusterMachine>& machines)
{
  machines.clear();
  for (const MothershipProdigyClusterMachine& machine : adoptedMachines)
  {
    if (everyMachine || machine.isBrain) machines.push_back(machine);
  }
  for (const ClusterMachine& topologyMachine : cluster.topology.machines)
  {
    if (topologyMachine.source != ClusterMachineSource::created) continue;
    if (everyMachine == false && topologyMachine.isBrain == false) continue;
    MothershipProdigyClusterMachine machine = {};
    mothershipPopulateRemoveMachineFromTopology(topologyMachine, machine);
    (void)mothershipAppendUniqueClusterRemoveMachine(machines, machine);
  }
}

// Adopted Vultr VMs are the only machines whose cluster membership tag
// removal can clear.
static inline bool mothershipAdoptedMachineProviderTagsClearable(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine)
{
  return cluster.deploymentMode == MothershipClusterDeploymentMode::remote &&
         cluster.provider == MothershipClusterProvider::vultr &&
         machine.backing == ClusterMachineBacking::cloud &&
         machine.kind == MachineConfig::MachineKind::vm &&
         machine.cloudPresent() && machine.cloud.cloudID.empty() == false;
}

// On providers where a sweep could delete adopted machines, the frozen
// report is the sole source of deletion authority. A stale registry entry
// can name an already retired (and possibly reassigned) machine.
static inline bool mothershipFrozenRemovalIDs(const FreezeProvisioning& report,
    const Vector<MothershipProdigyClusterMachine>& adopted, Vector<String>& ids, String& failure)
{
  ids.clear();
  auto append = [&](uint128_t uuid, const String& id) {
    if (id.empty()) return false;
    for (const auto& machine : adopted)
      if ((uuid && machine.uuid == uuid) || machine.cloud.cloudID.equals(id)) return false;
    for (const auto& machine : report.topology.machines)
      if (machine.source == ClusterMachineSource::adopted &&
          ((uuid && machine.uuid == uuid) || machine.cloud.cloudID.equals(id))) return false;
    for (const auto& existing : ids) if (existing.equals(id)) return true;
    ids.push_back(id);
    return true;
  };
  failure.assign("frozen removal has an unknown purchase outcome; resolve machine purchases before removal"_ctv);
  if (report.unprovenPurchases) return false;
  for (const auto& purchase : report.purchases)
    if (purchase.reason == ListMachinePurchases::missingIntent || purchase.reason == ListMachinePurchases::legacyReservation ||
        (!purchase.launchTokens.empty() && purchase.cloudIDs.size() != purchase.count)) return false;

  failure.assign("frozen removal has a missing or adopted provider identity"_ctv);
  for (const auto& machine : report.topology.machines)
    if (machine.source == ClusterMachineSource::created && machine.backing == ClusterMachineBacking::cloud &&
        !append(machine.uuid, machine.cloud.cloudID)) return false;
  for (const auto& machine : report.retirements) if (!append(machine.machineUUID, machine.cloudID)) return false;
  for (const auto& machine : report.pendingMachines) if (!append(machine.machineUUID, machine.cloudID)) return false;
  for (const auto& purchase : report.purchases)
    for (const auto& id : purchase.cloudIDs) if (!append(0, id)) return false;
  failure.clear();
  return true;
}

static inline bool mothershipSweepClusterMachines(const MothershipProdigyCluster& cluster, MothershipClusterRemoveHooks& hooks,
                                                  const Vector<ClusterMachine>& createdCloudMachines, const Vector<String>& releasedCloudIDs,
                                                  MothershipClusterRemoveSummary& summary, String *failure, bool *foundMachine = nullptr)
{
  constexpr uint32_t maximumCleanupSweeps = 6;
  constexpr uint32_t emptySweepsToConverge = 2;
  uint32_t emptySweeps = 0;
  for (uint32_t round = 0; round < maximumCleanupSweeps; ++round)
  {
    if (round > 0)
    {
      hooks.waitBeforeNextSweep(mothershipRemovalSweepQuietMs);
    }
    uint32_t destroyed = 0;
    if (hooks.destroyCreatedCloudMachines(cluster, round == 0 ? createdCloudMachines : Vector<ClusterMachine>(),
                                          true, releasedCloudIDs, destroyed, failure, foundMachine) == false)
    {
      return false;
    }
    const uint32_t named = round == 0 ? uint32_t(createdCloudMachines.size()) : 0u;
    summary.destroyedCreatedCloudMachines += destroyed;
    summary.cleanupSweeps += 1;
    summary.lastSweepDestroyed = destroyed > named ? destroyed - named : 0u;
    emptySweeps = destroyed <= named ? emptySweeps + 1 : 0u;
    if (emptySweeps == emptySweepsToConverge)
    {
      summary.convergedBySweep = true;
      return true;
    }
  }

  if (failure)
  {
    failure->snprintf<"cluster machines were still being bought after {itoa} cleanup sweeps; the last found {itoa}"_ctv>(
        uint64_t(summary.cleanupSweeps), uint64_t(summary.lastSweepDestroyed));
  }
  return false;
}

static inline bool mothershipSeedPurchaseOpen(const MothershipProdigyCluster& cluster)
{
  return cluster.deploymentMode == MothershipClusterDeploymentMode::remote && !mothershipClusterHasNoProvider(cluster) &&
         cluster.clusterUUID && !cluster.environmentConfigured && !cluster.removalCommitted &&
         cluster.topology.machines.empty() && !cluster.lastRefreshFailure.empty() &&
         std::none_of(cluster.machines.begin(), cluster.machines.end(), [](const auto& machine) { return machine.isBrain; });
}

static inline bool mothershipRemoveOpenSeedPurchase(const MothershipProdigyCluster& cluster, MothershipClusterRemoveHooks& hooks,
                                                    MothershipClusterRemoveSummary& summary, bool brainsUnreachable, String *failure)
{
  Vector<String> excluded;
  for (const auto& machine : cluster.machines)
    if (machine.source == MothershipClusterMachineSource::adopted && !machine.cloud.cloudID.empty())
      excluded.push_back(machine.cloud.cloudID);

  String tag = {}, error = {};
  tag.assignItoh(cluster.clusterUUID);
  bool foundMachine = false;
  const bool swept = mothershipSweepClusterMachines(cluster, hooks, {}, excluded, summary, &error, &foundMachine);
  // AWS can confirm an instance already shutting down disappeared without
  // issuing another termination request or counting a deletion.
  if (foundMachine || summary.destroyedCreatedCloudMachines)
  {
    if (swept) return true;
    if (failure) failure->snprintf<"seed cleanup failed for tag {}, keeping the cluster record ({})"_ctv>(tag, error);
    return false;
  }

  // Even two empty inventories cannot rule out a purchase still in flight.
  String reason = {};
  if (swept) reason.snprintf<"no machine found with cluster tag {}"_ctv>(tag);
  else reason.snprintf<"could not list machines with cluster tag {} ({})"_ctv>(tag, error);
  if (!brainsUnreachable)
  {
    if (failure) failure->snprintf<"{}, keeping the cluster record. Check the tag at the provider before running removeCluster {} --brains-unreachable"_ctv>(reason, tag);
    return false;
  }
  summary.openPurchaseWarning.snprintf<"{}. A purchased machine may remain and incur charges"_ctv>(reason);
  return true;
}

// brainsUnreachable is the operator's explicit statement that the cluster's
// Brains cannot answer. Without it a refused or unanswered freeze, or an
// unread live topology, fails removal, except when resuming after a completed
// DNS teardown: that removal may already have wiped every Brain.
static inline bool mothershipRemoveClusterRuntime(const MothershipProdigyCluster& storedCluster, MothershipClusterRemoveHooks& hooks, MothershipClusterRemoveSummary& summary, String *failure = nullptr, const String *completedDNSClusterUUID = nullptr, bool brainsUnreachable = false, uint128_t localMember = 0)
{
  summary = {};
  if (failure)
  {
    failure->clear();
  }

  if (mothershipValidateClusterRemovalPaths(storedCluster, failure) == false)
  {
    return false;
  }

  // Never sweep a tag that might still identify an adopted machine.
  Vector<MothershipProdigyClusterMachine> storedAdoptedMachines = {};
  mothershipCollectAdoptedClusterRemoveMachines(storedCluster, storedAdoptedMachines);
  bool sweepableCluster = mothershipClusterHasNoProvider(storedCluster) == false &&
                          (storedAdoptedMachines.empty() || storedCluster.provider == MothershipClusterProvider::vultr);
  for (const MothershipProdigyClusterMachine& machine : storedAdoptedMachines)
  {
    if (mothershipAdoptedMachineProviderTagsClearable(storedCluster, machine) == false) sweepableCluster = false;
  }
  MothershipProdigyCluster cluster = storedCluster;
  if (completedDNSClusterUUID != nullptr)
  {
    // Explicit operator recovery for an interrupted removal whose DNS teardown
    // already succeeded. A reusable name cannot authorize skipping this step
    // for a replacement cluster; require the exact previously removed UUID.
    String expectedUUID = {};
    expectedUUID.assignItoh(cluster.clusterUUID);
    if (cluster.clusterUUID == 0 || completedDNSClusterUUID->equals(expectedUUID) == false)
    {
      if (failure) failure->assign("removal resume requires the exact cluster UUID whose DNS teardown completed"_ctv);
      return false;
    }
  }

  const bool remote = cluster.deploymentMode == MothershipClusterDeploymentMode::remote;
  // Without a provider nothing can be bought, so there is nothing to freeze.
  const bool freeze = remote && !sweepableCluster && cluster.provider != MothershipClusterProvider::unknown;
  if (cluster.removalCommitted && !freeze && !(remote && sweepableCluster))
  {
    if (failure) failure->assign("committed removal has inconsistent provider or adoption state"_ctv);
    return false;
  }
  if (mothershipSeedPurchaseOpen(cluster))
    return mothershipRemoveOpenSeedPurchase(cluster, hooks, summary, brainsUnreachable, failure);

  // A committed removal proved this before its checkpoint, and nothing can
  // adopt a machine into a cluster whose removal is committed.
  if (remote && sweepableCluster && !cluster.removalCommitted)
  {
    ClusterTopology liveTopology = {};
    if (hooks.readLiveClusterTopology(storedCluster, liveTopology, &summary.liveTopologyFailure))
    {
      for (const auto& machine : liveTopology.machines)
      {
        if (machine.source != ClusterMachineSource::adopted) continue;
        bool known = false;
        for (const auto& adopted : storedAdoptedMachines)
          if (!machine.cloud.cloudID.empty() && adopted.cloud.cloudID.equals(machine.cloud.cloudID)) known = true;
        if (!known)
        {
          if (failure) failure->assign("refusing tag sweep with unregistered adopted machine"_ctv);
          return false;
        }
      }
      summary.liveTopologyRead = true;
      mothershipMergeLiveClusterRemoveTopology(cluster.topology, liveTopology);
    }
    else
    {
      // Without the live topology nothing proves the registry names every
      // adopted machine, and one it misses would still carry the tag.
      if (!brainsUnreachable && completedDNSClusterUUID == nullptr)
      {
        if (failure)
        {
          Vector<ClusterMachine> recorded = {};
          mothershipCollectCreatedCloudClusterRemoveMachines(storedCluster, recorded);
          failure->snprintf<"no Brain reported the cluster's machines ({}), so it is unknown whether an adopted machine that this registry does not record still carries the cluster tag, and which machines a Brain bought since the registry's last update; refusing to sweep the tag. Nothing was changed. Retry once a Brain answers, or, if none can, run removeCluster with the cluster UUID and --brains-unreachable to destroy only the {itoa} created machines this registry records"_ctv>(
              summary.liveTopologyFailure, uint64_t(recorded.size()));
        }
        return false;
      }
      summary.removedWithoutBrains = true;
      summary.freezeFailure = summary.liveTopologyFailure;
    }
  }

  if (remote)
  {
    for (const auto& machine : cluster.topology.machines)
    {
      if (machine.source != ClusterMachineSource::created) continue;
      for (const auto& adopted : storedAdoptedMachines)
      {
        if ((machine.uuid && machine.uuid == adopted.uuid) ||
            (!machine.cloud.cloudID.empty() && machine.cloud.cloudID.equals(adopted.cloud.cloudID)))
        {
          if (failure) failure->assign("created machine conflicts with adopted machine"_ctv);
          return false;
        }
      }
    }
  }
  if (!cluster.removalCommitted)
  {
    String error = {};
    auto abortRemoval = [&]() {
      // A lost reply can also mean the master committed the freeze.
      FreezeProvisioning reply = {};
      String thawFailure = {};
      if (freeze && !hooks.provisioning(cluster, FreezeProvisioning::unfreeze, reply, thawFailure))
      {
        error.append("; unfreeze unconfirmed, retry removeCluster: "_ctv);
        error.append(thawFailure);
      }
      if (failure) *failure = error;
      return false;
    };
    if (freeze)
    {
      FreezeProvisioning report = {};
      if (hooks.provisioning(cluster, FreezeProvisioning::freeze, report, error))
      {
        if (!mothershipFrozenRemovalIDs(report, storedAdoptedMachines, cluster.removalCloudIDs, error)) return abortRemoval();
        summary.liveTopologyRead = true;
      }
      else if (brainsUnreachable || (completedDNSClusterUUID && !report.clusterUUID && report.failure.empty()))
      {
        // Any answer, a refusal included, names its cluster; silence does not.
        summary.removedWithoutBrains = true;
        summary.freezeFailure = error;
        error.reset();
      }
      else
      {
        String reason = {};
        reason.assign(error);
        reason.append("; if its Brains cannot answer, run removeCluster with the cluster UUID and --brains-unreachable"_ctv);
        error = std::move(reason);
        return abortRemoval();
      }
    }
    // Only the Brains know which addresses the cluster registered.
    if (remote && cluster.provider != MothershipClusterProvider::unknown && !summary.removedWithoutBrains)
    {
      Vector<DistributableExternalSubnet> subnets = {};
      String readFailure = {};
      if (hooks.readRoutableSubnets(cluster, subnets, &readFailure))
      {
        cluster.removalElasticPrefixes.clear();
        for (const DistributableExternalSubnet& subnet : subnets)
          if (subnet.kind == RoutablePrefixKind::elastic) cluster.removalElasticPrefixes.push_back(subnet);
      }
      else if (brainsUnreachable) summary.elasticPrefixFailure = readFailure;
      else
      {
        error.snprintf<"cannot read which elastic addresses the cluster registered, and they would stay allocated: {}"_ctv>(readFailure);
        return abortRemoval();
      }
    }
    summary.dnsTeardownCompleted = completedDNSClusterUUID != nullptr ||
                                   hooks.removeDNSBindings(cluster, summary.removedDNSRecords, &error);
    if (!summary.dnsTeardownCompleted)
    {
      // Only a Brain can remove the DNS records, and none has answered.
      if (!brainsUnreachable || summary.liveTopologyRead) return abortRemoval();
      summary.dnsTeardownFailure = error;
      error.reset();
    }
    // Beyond this durable point, wiping even one Brain can lose quorum.
    // Never reopen purchases against a committed set of deletion targets.
    // A cluster that will be swept commits too: a retry finds its Brains
    // stopped, and only this record still proves that the sweep is safe.
    if (!freeze)
    {
      Vector<ClusterMachine> created = {};
      mothershipCollectCreatedCloudClusterRemoveMachines(cluster, created);
      cluster.removalCloudIDs.clear();
      for (const ClusterMachine& machine : created) cluster.removalCloudIDs.push_back(machine.cloud.cloudID);
    }
    bool uncertain = false;
    if ((freeze || (remote && sweepableCluster)) && !summary.removedWithoutBrains && !hooks.commitFrozenRemoval(cluster, cluster.removalCloudIDs, uncertain, &error))
    {
      if (!uncertain) return abortRemoval();
      if (failure)
      {
        *failure = error;
        if (freeze) failure->append("; removal checkpoint uncertain, provisioning remains frozen; retry removeCluster"_ctv);
        else failure->append("; removal checkpoint uncertain; retry removeCluster"_ctv);
      }
      return false;
    }
  }
  else summary.dnsTeardownCompleted = true;

  for (const DistributableExternalSubnet& prefix : cluster.removalElasticPrefixes)
    if (!prefix.releaseOnRemove) summary.keptElasticPrefixes.push_back(prefix);
  // Last, once no machine uses them. Releasing one twice is harmless, so a
  // retry repeats them all.
  auto releaseElasticPrefixes = [&]() -> bool {
    for (const DistributableExternalSubnet& prefix : cluster.removalElasticPrefixes)
    {
      if (!prefix.releaseOnRemove) continue;
      String releaseFailure = {};
      if (!hooks.releaseElasticPrefix(cluster, prefix, &releaseFailure))
      {
        if (failure)
        {
          failure->snprintf<"elastic address {} ({}) is still allocated at the provider, retry removeCluster: {}"_ctv>(
              prefix.name, prefix.providerAllocationID, releaseFailure);
        }
        return false;
      }
      summary.releasedElasticPrefixes += 1;
    }
    return true;
  };

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::test)
  {
    return hooks.stopTestCluster(cluster, failure);
  }

  if (cluster.deploymentMode == MothershipClusterDeploymentMode::local && mothershipClusterIncludesLocalMachine(cluster))
  {
    if (hooks.stopAndWipeLocalMachine(cluster, failure) == false)
    {
      return false;
    }

    summary.stoppedLocalMachine = true;
  }

  Vector<MothershipProdigyClusterMachine> adoptedMachines = {};
  mothershipCollectAdoptedClusterRemoveMachines(cluster, adoptedMachines);

  // Only a Brain buys machines.  Stop Prodigy on every machine that may run
  // one, adopted or created, and confirm it stopped, before anything is
  // wiped or destroyed: a Brain left running while its peers go would buy
  // replacements.  An adopted machine that cannot be confirmed stopped
  // fails removal, since nothing else would stop it.  A created one is
  // destroyed by ID below, which stops it.  A cluster that cannot be swept
  // stops none: a stop that left it without a Brain majority would make a
  // failed removal unrecoverable.  Without a freeze there is no majority to
  // keep, and stopping is all that prevents another purchase.
  if (remote && (sweepableCluster || summary.removedWithoutBrains))
  {
    Vector<MothershipProdigyClusterMachine> brainMachines = {};
    mothershipCollectClusterRemoveBrainMachines(cluster, adoptedMachines, summary.liveTopologyRead == false, brainMachines);
    for (const MothershipProdigyClusterMachine& machine : brainMachines)
    {
      String stopFailure = {};
      if (hooks.stopProdigyOnMachine(cluster, machine, &stopFailure))
      {
        summary.stoppedBrainMachines += 1;
        continue;
      }
      if (machine.source == MothershipClusterMachineSource::adopted)
      {
        if (failure) failure->snprintf<"cannot confirm Prodigy stopped on adopted machine {}: {}"_ctv>(machine.ssh.address, stopFailure);
        return false;
      }
      summary.unconfirmedBrainStops += 1;
    }
  }

  Vector<String> releasedCloudIDs;
  for (const MothershipProdigyClusterMachine& machine : adoptedMachines)
  {
    String wipeFailure = {};
    if (hooks.stopAndWipeAdoptedMachine(cluster, machine, &wipeFailure) == false)
    {
      // The cluster may have lost its Brain by now. One dead machine must not
      // keep the others from being wiped.
      if (mothershipClusterListsItsMachines(cluster))
      {
        MothershipUnwipedMachine& unwiped = summary.unwipedAdoptedMachines.emplace_back();
        unwiped.machine = machine;
        unwiped.failure = wipeFailure;
        continue;
      }
      if (failure) *failure = wipeFailure;
      return false;
    }

    // Adopted Vultr VMs survive retirement.  Clear only their exact retiring
    // membership tag after their local runtime was wiped; the provider owner
    // re-reads the exact machine, removes only the retiring tag, and treats an
    // already-absent tag as idempotent so a reassigned membership is preserved.
    if (mothershipAdoptedMachineProviderTagsClearable(cluster, machine))
    {
      if (hooks.clearReleasedAdoptedMachineProviderTags(cluster, machine, failure) == false)
      {
        return false;
      }
      // A stale listing can still show the old tag in any cleanup round.
      releasedCloudIDs.push_back(machine.cloud.cloudID);
      summary.clearedAdoptedProviderTags += 1;
    }

    summary.wipedMachines.push_back(machine);
    summary.wipedAdoptedMachines += 1;
  }

  // A member that is none of these machines for certain still has the cluster's
  // keys and state. So has one of two that have one address and one host key.
  if (mothershipClusterListsItsMachines(cluster))
  {
    Vector<MothershipProdigyClusterMachine> unreached = {}, tried = summary.wipedMachines;
    for (const MothershipUnwipedMachine& entry : summary.unwipedAdoptedMachines) unreached.push_back(entry.machine);
    tried.insert(tried.end(), unreached.begin(), unreached.end());
    const Vector<const ClusterMachine *> found = mothershipMatchDeclaredMachines(tried, cluster.topology.machines);
    Vector<const ClusterMachine *> missed = {};
    const Vector<ClusterMachine> everyKey = mothershipMembersUnderEveryKey(cluster.machines, cluster.topology.machines);
    // The entry of this member that has a twin at its address, or nullptr.
    const auto withTwinAtItsAddress = [&](const ClusterMachine& member) -> const ClusterMachine * {
      for (const ClusterMachine& entry : everyKey)
        if (entry.uuid == member.uuid && std::any_of(everyKey.begin(), everyKey.end(), [&](const ClusterMachine& other) {
              return other.uuid != member.uuid && mothershipIsSameSSHEndpoint(other.ssh, entry.ssh);
            })) return &entry;
      return nullptr;
    };
    for (const ClusterMachine& member : cluster.topology.machines)
      if (member.source == ClusterMachineSource::adopted && (std::find(found.begin(), found.end(), &member) == found.end() || withTwinAtItsAddress(member) != nullptr)) missed.push_back(&member);
    // Nothing declares the local machine, which was wiped first.
    if (summary.stoppedLocalMachine && localMember != 0)
      std::erase_if(missed, [&](const ClusterMachine *member) { return member->uuid == localMember; });
    const Vector<uint128_t> wiped = mothershipMembersOf(summary.wipedMachines, cluster.topology.machines, unreached);
    for (const ClusterMachine *member : missed)
    {
      MothershipProdigyClusterMachine machine = {};
      const ClusterMachine *shared = withTwinAtItsAddress(*member);
      mothershipPopulateCleanupMachine(cluster, shared != nullptr ? *shared : *member, machine);
      String wipeFailure = {};
      const ClusterMachine *twin = mothershipMemberWithHostKeyOf(machine, everyKey, wiped);
      if (twin != nullptr)
        wipeFailure.snprintf<"the member at {} has the same SSH host key, so Mothership cannot tell which of the two it wiped; make sure that this one is wiped or gone, then run confirmMachineGone"_ctv>(twin->ssh.address);
      else if (hooks.stopAndWipeAdoptedMachine(cluster, machine, &wipeFailure))
      {
        summary.wipedMachines.push_back(machine);
        summary.wipedAdoptedMachines += 1;
        continue;
      }
      MothershipUnwipedMachine& unwiped = summary.unwipedAdoptedMachines.emplace_back();
      unwiped.machine = machine;
      unwiped.failure = wipeFailure;
    }
    // Once every member with its host key is wiped, a declared machine that
    // answered nowhere was only an older address of one of them.
    const auto keyOf = [](const auto& machine) { return mothershipSSHHostKeyIdentity(machine.ssh.hostPublicKeyOpenSSH); };
    const Vector<uint128_t> done = mothershipMembersOf(summary.wipedMachines, cluster.topology.machines);
    std::erase_if(summary.unwipedAdoptedMachines, [&](const MothershipUnwipedMachine& entry) {
      const std::string key = keyOf(entry.machine);
      const auto hasKey = [&](const auto& machine) { return keyOf(machine) == key; };
      const auto& members = cluster.topology.machines;
      return entry.machine.uuid == 0 && key.empty() == false && std::any_of(members.begin(), members.end(), hasKey) &&
             std::count_if(cluster.machines.begin(), cluster.machines.end(), hasKey) <= std::count_if(members.begin(), members.end(), hasKey) &&
             std::all_of(members.begin(), members.end(), [&](const ClusterMachine& member) { return hasKey(member) == false || std::find(done.begin(), done.end(), member.uuid) != done.end(); });
    });
  }

  if (!summary.unwipedAdoptedMachines.empty() || cluster.deploymentMode != MothershipClusterDeploymentMode::remote)
  {
    if (summary.unwipedAdoptedMachines.empty()) return true;
    if (failure) mothershipDescribeUnwipedMachines(summary.unwipedAdoptedMachines, cluster.name, *failure);
    return false;
  }

  Vector<ClusterMachine> createdCloudMachines = {};
  mothershipCollectCreatedCloudClusterRemoveMachines(cluster, createdCloudMachines);
  if (freeze && !summary.removedWithoutBrains)
  {
    for (const ClusterMachine& machine : createdCloudMachines)
    {
      const auto& ids = cluster.removalCloudIDs;
      if (std::none_of(ids.begin(), ids.end(), [&](const String& id) { return id.equals(machine.cloud.cloudID); }))
        summary.unreportedCreatedCloudIDs.push_back(machine.cloud.cloudID);
    }
    createdCloudMachines.clear();
  }
  if (!summary.removedWithoutBrains)
  {
    for (const String& id : cluster.removalCloudIDs)
    {
      if (std::any_of(createdCloudMachines.begin(), createdCloudMachines.end(),
                      [&](const ClusterMachine& known) { return known.cloud.cloudID.equals(id); })) continue;
      ClusterMachine& machine = createdCloudMachines.emplace_back();
      machine.source = ClusterMachineSource::created;
      machine.backing = ClusterMachineBacking::cloud;
      machine.hasCloud = true;
      machine.cloud.cloudID = id;
    }
  }

  if (sweepableCluster == false || summary.removedWithoutBrains)
  {
    // Exact IDs only. An adopted machine may still carry the cluster tag.
    summary.sweepUnavailable = true;
    if (!createdCloudMachines.empty() &&
        !hooks.destroyCreatedCloudMachines(cluster, createdCloudMachines, false, {}, summary.destroyedCreatedCloudMachines, failure)) return false;
    return releaseElasticPrefixes();
  }

  // A cluster whose adopted machines, if any, had their tags cleared above
  // can still own provider machines and scoped
  // resources that outlive every recorded machine (a machine Brain bought
  // after the last snapshot, or a Vultr VPC created before a partial
  // provisioning failure).  Invoke its cluster cleanup owner, which sweeps
  // the cluster UUID tag for every provider, even for an empty durable
  // machine set.
  // Every Brain was stopped above, or is a created machine destroyed in the
  // first round.  That round destroys the named machines and sweeps the
  // tag; a purchase Brain made before it stopped can land later.  Converged
  // only after two sweeps in a row find nothing, with a wait before each
  // later sweep long enough for an accepted purchase to be listed.  A
  // destroy or an empty sweep returning proves nothing on its own: on AWS a
  // destroyed machine is not listed once it is shutting-down.  A cluster
  // still growing after the last round fails removal and stays registered.
  return mothershipSweepClusterMachines(cluster, hooks, createdCloudMachines, releasedCloudIDs, summary, failure) &&
         releaseElasticPrefixes();
}
