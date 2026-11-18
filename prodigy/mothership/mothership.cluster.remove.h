#pragma once

#include <algorithm>
#include <prodigy/bundle.artifact.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/persistent.state.h>

class MothershipClusterRemoveSummary {
public:

  bool dnsTeardownCompleted = false;
  bool stoppedLocalMachine = false;
  uint32_t removedDNSRecords = 0;
  uint32_t wipedAdoptedMachines = 0;
  uint32_t clearedAdoptedProviderTags = 0;
  uint32_t destroyedCreatedCloudMachines = 0;
};

class MothershipClusterRemoveHooks {
public:

  virtual ~MothershipClusterRemoveHooks() = default;

  virtual bool removeDNSBindings(const MothershipProdigyCluster& cluster, uint32_t& removed, String *failure = nullptr) = 0;
  virtual bool stopTestCluster(const MothershipProdigyCluster& cluster, String *failure = nullptr) = 0;
  virtual bool stopAndWipeLocalMachine(const MothershipProdigyCluster& cluster, String *failure = nullptr) = 0;
  virtual bool stopAndWipeAdoptedMachine(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) = 0;
  virtual bool clearReleasedAdoptedMachineProviderTags(const MothershipProdigyCluster& cluster, const MothershipProdigyClusterMachine& machine, String *failure = nullptr) = 0;
  virtual bool destroyCreatedCloudMachines(const MothershipProdigyCluster& cluster, const Vector<ClusterMachine>& machines, uint32_t& destroyed, String *failure = nullptr) = 0;
};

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

// A deliberately narrow seam for the offline recovery ordering.  It keeps the
// unit proof independent of SSH and DNS transports: every root is quiesced,
// then every public inventory agrees, then DNS is removed, then (and only then)
// the normal wipe owner may run.
class MothershipOfflineDNSRecoveryHooks {
public:
  virtual ~MothershipOfflineDNSRecoveryHooks() = default;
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
  losetup -d "$loop" || { echo 'failed to detach owned /containers loop' >&2; exit 1; };
  query_owned_loop;
  [ -z "$loop" ] || { echo 'owned /containers loop remained attached' >&2; exit 1; };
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
      case "$operation" in 0x*) operation=${operation#0x};; *) echo 'refusing non-migration drop-in' >&2; exit 1;; esac;
      test "${#operation}" = 32 || { echo 'refusing non-migration drop-in' >&2; exit 1; };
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
// to that directory's immutable request.  This is intentionally narrower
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
    case "$operation" in 0x????????????????????????????????) ;; *) echo 'invalid runtime recovery operation name' >&2; exit 1;; esac;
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

static inline void mothershipBuildProdigyStateWipeCommand(const String& stateDBPath, uint128_t clusterUUID, String& command)
{
  command.assign("set -eu; "_ctv);
  mothershipAppendProdigyOwnedStorageCleanupCommand(command);
  command.append("; "_ctv);
  if (clusterUUID != 0) {
    mothershipAppendProdigyMigrationResetCleanupCommand(clusterUUID, command);
    command.append("; "_ctv);
  }
  command.append("rm -rf /run/prodigy /var/lib/prodigy"_ctv);
  constexpr static const char *defaultStatePrefix = "/var/lib/prodigy/";
  if (stateDBPath.size() < 17 || std::memcmp(stateDBPath.data(), defaultStatePrefix, 17) != 0) {
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, stateDBPath);
  }
  if (clusterUUID != 0) {
    command.append("; "_ctv);
    mothershipAppendProdigyMigrationFenceCleanupCommand(command);
  }
}

static inline void mothershipBuildProdigyStateWipeCommand(const String& stateDBPath, String& command)
{
  mothershipBuildProdigyStateWipeCommand(stateDBPath, 0, command);
}

static inline void mothershipAppendEmptyRemoteRuntimeDirectoryCleanupCommand(String& command)
{
  // After detaching Prodigy's loop volume the backing filesystem can expose
  // empty directories from earlier installs. Keep external mounts and data.
  command.append(R"SH(
if test -d /containers && test ! -L /containers && ! mountpoint -q /containers; then
  rmdir /containers/storage /containers/store /containers 2>/dev/null || :;
fi;
rmdir /etc/systemd/system/prodigy.service.d 2>/dev/null || :;
)SH"_ctv);
}

static inline void mothershipBuildRemoteProdigyUninstallCommand(const MothershipProdigyCluster& cluster, String& command)
{
  String remoteProdigyPath = {};
  if (cluster.remoteProdigyPath.size() > 0)
  {
    remoteProdigyPath = cluster.remoteProdigyPath;
  }
  else
  {
    remoteProdigyPath.assign(defaultMothershipRemoteProdigyPath());
  }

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
  for (const MothershipProdigyClusterControl& control : cluster.controls)
  {
    if (control.kind == MothershipClusterControlKind::unixSocket && control.path.size() > 0)
    {
      controlSocketPath = control.path;
      break;
    }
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
  command.append(" /root/prodigy.bundle.new.tar.zst"_ctv);
  if (controlSocketPath.size() > 0)
  {
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, controlSocketPath);
  }
  command.append("; rm -rf /run/prodigy /var/lib/prodigy /var/log/prodigy "_ctv);
  prodigyAppendShellSingleQuoted(command, installPaths.installRoot);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, installPaths.installRootTemp);
  command.append(" "_ctv);
  prodigyAppendShellSingleQuoted(command, installPaths.installRootPrevious);
  command.append("; "_ctv);
  mothershipAppendEmptyRemoteRuntimeDirectoryCleanupCommand(command);
  command.append("systemctl daemon-reload || true; systemctl reset-failed prodigy || true"_ctv);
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
    String remoteProdigyPath = cluster.remoteProdigyPath.size() > 0 ? cluster.remoteProdigyPath : String(defaultMothershipRemoteProdigyPath());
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
    prodigyAppendShellSingleQuoted(command, installPaths.installRoot);
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, installPaths.installRootTemp);
    command.append(" "_ctv);
    prodigyAppendShellSingleQuoted(command, installPaths.installRootPrevious);
    command.append(R"SH(; do
  test ! -e "$removed_path" && test ! -L "$removed_path" || { echo "prodigy removal left $removed_path" >&2; exit 1; };
done;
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

static inline bool mothershipAppendUniqueClusterRemoveMachine(Vector<MothershipProdigyClusterMachine>& machines, const MothershipProdigyClusterMachine& candidate)
{
  String candidateKey = {};
  mothershipRenderClusterRemoveMachineKey(candidate, candidateKey);

  for (const MothershipProdigyClusterMachine& existing : machines)
  {
    String existingKey = {};
    mothershipRenderClusterRemoveMachineKey(existing, existingKey);
    if (existingKey.equals(candidateKey))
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
}

static inline void mothershipCollectAdoptedClusterRemoveMachines(const MothershipProdigyCluster& cluster, Vector<MothershipProdigyClusterMachine>& machines)
{
  machines.clear();

  for (const MothershipProdigyClusterMachine& machine : cluster.machines)
  {
    if (machine.source != MothershipClusterMachineSource::adopted)
    {
      continue;
    }

    (void)mothershipAppendUniqueClusterRemoveMachine(machines, machine);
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

static inline bool mothershipRunOfflineDNSRecovery(const MothershipProdigyCluster& cluster, MothershipOfflineDNSRecoveryHooks& hooks, MothershipClusterRemoveSummary& summary, String *failure = nullptr, MothershipOfflineDNSRecoveryMode mode = MothershipOfflineDNSRecoveryMode::strict)
{
  summary = {};
  if (failure) failure->clear();
  if (cluster.clusterUUID == 0 || cluster.deploymentMode == MothershipClusterDeploymentMode::test || cluster.includeLocalMachine)
  {
    if (failure) failure->assign("offline DNS recovery requires an identified SSH-only cluster"_ctv);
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

static inline bool mothershipRemoveClusterRuntime(const MothershipProdigyCluster& cluster, MothershipClusterRemoveHooks& hooks, MothershipClusterRemoveSummary& summary, String *failure = nullptr, const String *completedDNSClusterUUID = nullptr)
{
  summary = {};
  if (failure)
  {
    failure->clear();
  }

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
  else if (hooks.removeDNSBindings(cluster, summary.removedDNSRecords, failure) == false)
  {
    return false;
  }
  summary.dnsTeardownCompleted = true;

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
  for (const MothershipProdigyClusterMachine& machine : adoptedMachines)
  {
    if (hooks.stopAndWipeAdoptedMachine(cluster, machine, failure) == false)
    {
      return false;
    }

    // Adopted Vultr VMs survive retirement.  Clear only their exact retiring
    // membership tag after their local runtime was wiped; the provider owner
    // re-reads the exact machine, removes only the retiring tag, and treats an
    // already-absent tag as idempotent so a reassigned membership is preserved.
    if (cluster.deploymentMode == MothershipClusterDeploymentMode::remote &&
        cluster.provider == MothershipClusterProvider::vultr &&
        machine.backing == ClusterMachineBacking::cloud &&
        machine.kind == MachineConfig::MachineKind::vm &&
        machine.cloudPresent() && machine.cloud.cloudID.empty() == false)
    {
      if (hooks.clearReleasedAdoptedMachineProviderTags(cluster, machine, failure) == false)
      {
        return false;
      }
      summary.clearedAdoptedProviderTags += 1;
    }

    summary.wipedAdoptedMachines += 1;
  }

  if (cluster.deploymentMode != MothershipClusterDeploymentMode::remote)
  {
    return true;
  }

  Vector<ClusterMachine> createdCloudMachines = {};
  mothershipCollectCreatedCloudClusterRemoveMachines(cluster, createdCloudMachines);
  const bool canSweepVultrCluster =
      cluster.provider == MothershipClusterProvider::vultr && adoptedMachines.empty();
  if (createdCloudMachines.empty() && canSweepVultrCluster == false)
  {
    return true;
  }

  // A fully Mothership-created Vultr cluster can own scoped resources that
  // outlive every recorded machine (for example, a VPC created before a
  // partial provisioning failure).  Invoke its cluster cleanup owner even for
  // an empty durable machine set.  An adopted machine keeps removal on the
  // exact-machine path so a shared cluster tag can never authorize deletion.
  return hooks.destroyCreatedCloudMachines(cluster, createdCloudMachines, summary.destroyedCreatedCloudMachines, failure);
}
