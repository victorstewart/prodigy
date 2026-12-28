#!/usr/bin/env bash
set -Eeuo pipefail
readonly public_ingress_mtu=1500

# Mothership hands a fresh provider a test cluster's typed OS update
# configuration as "osID versionID cadenceMs commandRebootDeadlineMs".  The
# provider records it once in the workspace; adoption and every machine start
# read that record, never an inherited environment.
valid_os_update_config()
{
   [[ "$1" =~ ^([a-z0-9][a-z0-9._-]{0,63})\ ([A-Za-z0-9][A-Za-z0-9._-]{0,63})\ (0|[1-9][0-9]{0,6})\ (0|[1-9][0-9]{0,6})$ ]] &&
      [[ "${BASH_REMATCH[3]}" -le 3600000 && "${BASH_REMATCH[4]}" -le 3600000 ]]
}

enter_machine()
{
   [[ "$#" -eq 14 || "$#" -eq 15 ]]
   local machine_cgroup="$1"
   shift
   if [[ "$#" -eq 14 ]]
   then
      local retained_cgroup_fd="$1"
      shift
      [[ "${retained_cgroup_fd}" =~ ^[0-9]+$ && -r "/proc/self/fd/${retained_cgroup_fd}" && -w "${machine_cgroup}/prodigy-runtime/cgroup.procs" ]] || exit 2
      printf "%s\n" "$$" > "${machine_cgroup}/prodigy-runtime/cgroup.procs"
      exec nsenter --cgroup="/proc/self/fd/${retained_cgroup_fd}" -- unshare --mount --propagation private -- bash "$0" --run-machine "$@"
   fi
   printf "%s\n" "$$" > "${machine_cgroup}/cgroup.procs"
   exec unshare --cgroup --mount --propagation private -- bash "$0" --run-machine "$@"
}
mount_machine_roots()
{
   mkdir -p /mnt/prodigy-vdc-workspace /containers /root /sys/fs/cgroup /sys/fs/bpf /var/log/prodigy \
      "${machine_root}/var/log/prodigy" "${machine_root}/var/lib"
   mount --bind "${workspace}" /mnt/prodigy-vdc-workspace
   mount --bind "${machine_root}/var/log/prodigy" /var/log/prodigy
   # Runtime journals, credentials, and lifecycle receipts are machine-owned
   # even when the fixture has no SSH bootstrap directory. The workspace lives
   # under /var/lib/prodigy-test-clusters, so binding the machine's /var/lib
   # hides it: restore the workspace path from its /mnt binding before
   # anything else resolves a machine_root path.
   mount --bind "${machine_root}/var/lib" /var/lib
   mkdir -p "${workspace}"
   mount --bind /mnt/prodigy-vdc-workspace "${workspace}"
   [[ "${machine_root}/var/lib" -ef /var/lib ]]
   # Production prodigy.service runs `install -d -m 0700 /var/lib/prodigy`
   # before every start (ExecStartPre, prodigy/remote.bootstrap.h). This fake
   # machine execs Prodigy directly, so make the same directory here.
   install -d -m 0700 /var/lib/prodigy
   mount --bind "${machine_root}/root" /root
   mount --bind "${containers_root}" /containers
   mkdir -p /containers/store

   local device=""
   for device in $(seq 1 "${storage_device_count}")
   do
      local target="/mnt/prodigy-storage/${device}"
      mkdir -p "${target}"
      mount --bind "${storage_root}/${device}" "${target}"
   done
}

run_machine()
{
   [[ "$#" -eq 13 || "$#" -eq 15 ]]
   local workspace="$1"
   local machine_root="$2"
   local containers_root="$3"
   local storage_root="$4"
   local storage_device_count="$5"
   local child_ns="$6"
   local boot_path="$7"
   local transport_tls_path="$8"
   local host_netns_inode="$9"
   local brain_count="${10}"
   local fake_ingress="${11}"
   local machine_bpffs="${12}"
   local machine_index="${13}"
   [[ "${machine_index}" =~ ^[1-9][0-9]*$ ]]
   # Read the OS update record before /var/lib is rebound over the workspace.
   local os_update_config="" os_id="" os_version="" os_cadence="" os_deadline=""
   if [[ -e "${workspace}/virtual-datacenter.os-update" ]]
   then
      os_update_config="$(<"${workspace}/virtual-datacenter.os-update")"
      valid_os_update_config "${os_update_config}"
      read -r os_id os_version os_cadence os_deadline <<< "${os_update_config}"
   fi

   [[ "${machine_bpffs}" == /mnt/prodigy-vdc-*/machine-bpffs/machine* && -d "${machine_bpffs}" && ! -L "${machine_bpffs}" ]]
   mountpoint -q "${machine_bpffs}"
   [[ "$(findmnt -n -o FSTYPE -T "${machine_bpffs}")" == "bpf" ]]

   local -a enter=(ip netns exec "${child_ns}")
   local storage_mounts="" device
   for device in $(seq 1 "${storage_device_count}")
   do
      [[ -z "${storage_mounts}" ]] || storage_mounts+=":"
      storage_mounts+="/mnt/prodigy-storage/${device}"
   done
   local mnt_fd="" cgroup_fd=""
   if [[ "$#" -eq 15 ]]
   then
      # A timed crash resets the whole machine cgroup, but the machine
      # namespaces belong to the provider. ip netns exec would unshare the
      # mount namespace again. Enter the retained set directly instead.
      local previous="${14}" machine_cgroup="${15}" kind
      [[ "${previous}" =~ ^[1-9][0-9]*$ ]]
      local saved="/run/netns/.restart-${child_ns}-${previous}"
      [[ -d "${saved}" && ! -L "${saved}" ]]
      for kind in mnt cgroup
      do
         [[ "$(findmnt -n -o FSTYPE -M "${saved}/${kind}")" == nsfs ]]
      done
      exec {mnt_fd}<"${saved}/mnt" {cgroup_fd}<"${saved}/cgroup"
      # Detach these private nsfs mounts while our descriptors still pin
      # the namespaces. The exec below checks both identities after entry.
      umount -l "${saved}/mnt" "${saved}/cgroup"
      rm "${saved}/mnt" "${saved}/cgroup"
      umount -l "${saved}"
      rmdir "${saved}"
      printf '%s\n' "$$" > "${machine_cgroup}/cgroup.procs"
      enter=(nsenter --mount="/proc/self/fd/${mnt_fd}" --cgroup="/proc/self/fd/${cgroup_fd}" --net="/run/netns/${child_ns}" --)
   else
      mount_machine_roots
   fi

   local environment=(
      "PRODIGY_DEV_MODE=1"
      "PRODIGY_DEV_TEST_OVERCOMMIT_CPUS=1"
      "PRODIGY_HOST_NETNS_INO=${host_netns_inode}"
      "PRODIGY_BOOTSTRAP_BRAIN_COUNT=${brain_count}"
      "PRODIGY_CRASH_REPORT_PATH=/root/prodigy-crashreport.txt"
      "PRODIGY_STATE_DB=/containers/prodigy.state"
      "PRODIGY_VDC_MACHINE_BPFFS=${machine_bpffs}"
      "PRODIGY_VDC_MACHINE_INDEX=${machine_index}"
      "PRODIGY_VDC_WORKER_EXEC_FAULT_PATH=/mnt/prodigy-vdc-workspace/worker-exec-fault-${machine_index}"
      "PRODIGY_VDC_POST_EXEC_DIGEST_FAULT_PATH=/mnt/prodigy-vdc-workspace/post-exec-digest-fault-${machine_index}"
   )
   if [[ "${PRODIGY_DEV_CANCEL_TEST_DIR:-}" == "/mnt/prodigy-vdc-workspace/cancel-deployment-test" ]]
   then
      environment+=("PRODIGY_DEV_CANCEL_TEST_DIR=/mnt/prodigy-vdc-workspace/cancel-deployment-test")
   fi
   environment+=("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS=${storage_mounts}")
   if [[ -n "${os_update_config}" ]]
   then
      # Each fake machine reports its own writable os-release. Its OS update
      # command asks for a whole-machine reboot through the request path.
      local os_update_root="/mnt/prodigy-vdc-workspace/machines/${machine_index}/os-update"
      environment+=(
         "PRODIGY_DEV_OS_RELEASE_PATH=${os_update_root}/os-release"
         "PRODIGY_VDC_MACHINE_REBOOT_REQUEST_PATH=${os_update_root}/reboot-request"
      )
      [[ "${os_cadence}" == 0 ]] || environment+=("PRODIGY_DEV_OS_UPDATE_CADENCE_MS=${os_cadence}")
      [[ "${os_deadline}" == 0 ]] || environment+=("PRODIGY_DEV_OS_UPDATE_COMMAND_REBOOT_DEADLINE_MS=${os_deadline}")
   fi
   if [[ -n "${fake_ingress}" ]]
   then
      environment+=(
         "PRODIGY_DEV_FAKE_IPV4_MODE=1"
         "PRODIGY_HOST_INGRESS_EBPF=${fake_ingress}"
         "PRODIGY_HOST_EGRESS_EBPF=/root/prodigy/host.egress.router.ebpf.o"
      )
   fi
   # Only the provider's typed record configures a machine's OS identity and
   # update timing; an inherited value never reaches Prodigy. The host's
   # TMPDIR names a host path, not one inside this machine, so the machine
   # starts without one, as prodigy.service does, and Prodigy uses /tmp.
   exec "${enter[@]}" env -u PRODIGY_DEV_OS_RELEASE_PATH -u PRODIGY_DEV_OS_UPDATE_CADENCE_MS \
      -u PRODIGY_DEV_OS_UPDATE_COMMAND_REBOOT_DEADLINE_MS -u PRODIGY_VDC_MACHINE_REBOOT_REQUEST_PATH \
      -u PRODIGY_VDC_MACHINE_OS_UPDATE -u TMPDIR "${environment[@]}" bash -c '
      set -euo pipefail
      mnt_fd=$1 cgroup_fd=$2
      shift 2
      if [[ -n "$mnt_fd" ]]
      then
         [[ /proc/self/ns/mnt -ef /proc/self/fd/$mnt_fd && /proc/self/ns/cgroup -ef /proc/self/fd/$cgroup_fd ]]
         exec {mnt_fd}<&- {cgroup_fd}<&-
         [[ /root -ef /mnt/prodigy-vdc-workspace/machines/$PRODIGY_VDC_MACHINE_INDEX/root &&
            /sys/fs/bpf -ef "$PRODIGY_VDC_MACHINE_BPFFS" ]]
         mkdir -p /sys/fs/cgroup/prodigy-runtime
         printf "%s\n" "$$" > /sys/fs/cgroup/prodigy-runtime/cgroup.procs
         exec "$@"
      fi
      mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
      umount /sys/fs/cgroup >/dev/null 2>&1 || true
      mount -t cgroup2 -o nsdelegate cgroup2 /sys/fs/cgroup
      mkdir -p /sys/fs/cgroup/prodigy-runtime
      printf "%s\n" "$$" > /sys/fs/cgroup/prodigy-runtime/cgroup.procs
      umount /sys/fs/bpf >/dev/null 2>&1 || true
      [[ -d "${PRODIGY_VDC_MACHINE_BPFFS}" && ! -L "${PRODIGY_VDC_MACHINE_BPFFS}" ]]
      mountpoint -q "${PRODIGY_VDC_MACHINE_BPFFS}"
      [[ "$(findmnt -n -o FSTYPE -T "${PRODIGY_VDC_MACHINE_BPFFS}")" == "bpf" ]]
      mount --bind "${PRODIGY_VDC_MACHINE_BPFFS}" /sys/fs/bpf
      exec "$@"
   ' _ "${mnt_fd}" "${cgroup_fd}" /root/prodigy/prodigy --isolated --netdev=bond0 "--boot-json-path=${boot_path}" "--transport-tls-json-path=${transport_tls_path}"
}

prepare_spare_root()
{
   local index="$1" containers_root="${filesystem_root}/machines/$1"
   local root="${containers_root}/.machine-os" material="${workspace}/spare-bootstrap"
   [[ -x /usr/lib/systemd/systemd && -x /usr/bin/sshd && -r "${material}/sshd_config" ]]
   # This is disposable machine OS userspace, never an app deployment artifact.
   # A complete private copy keeps ordinary SSH installer writes off the guest
   # root. Charge it to the same bounded Btrfs machine quota as its containers.
   local bytes
   bytes=$(du -sx -B1 /usr | awk '{print $1}')
   [[ "$bytes" =~ ^[0-9]+$ && "$bytes" -lt "$((machine_storage_mb * 1048576 * 3 / 4))" ]]
   mkdir -p "$root" "$containers_root/runtime-containers"
   cp -a --reflink=auto /usr "$root/usr"
   mkdir -p "$root"/{etc/ssh,etc/systemd/system/prodigy.service.d,etc/systemd/system.conf.d,root/.ssh,var/empty,var/lib/sshd,var/log/prodigy,run,tmp,proc,sys,dev,containers}
   ln -s usr/bin "$root/bin"
   ln -s usr/bin "$root/sbin"
   ln -s usr/lib "$root/lib"
   [[ ! -e /lib64 ]] || cp -a /lib64 "$root/lib64"
   for name in os-release ld.so.cache ld.so.conf; do
      [[ ! -f "/etc/$name" ]] || cp -L "/etc/$name" "$root/etc/$name"
   done
   for name in passwd group nsswitch.conf; do install -m 0644 "$material/$name" "$root/etc/$name"; done
   install -m 0600 "$material/shadow" "$root/etc/shadow"
   install -m 0600 "$material/client-public" "$root/root/.ssh/authorized_keys"
   chmod 0700 "$root/root/.ssh"
   install -m 0600 "$material/host-private" "$root/etc/ssh/ssh_host_ed25519_key"
   install -m 0644 "$material/host-public" "$root/etc/ssh/ssh_host_ed25519_key.pub"
   install -m 0600 "$material/sshd_config" "$root/etc/ssh/sshd_config"
   install -m 0644 "$material/sshd.service" "$root/etc/systemd/system/sshd.service"
   install -m 0644 "$material/machine.target" "$root/etc/systemd/system/prodigy-test-machine.target"
   for name in basic sysinit network-online multi-user sockets; do
      install -m 0644 "$material/empty.target" "$root/etc/systemd/system/$name.target"
      # Suppress the image's host boot dependencies inside this private OS.
      mkdir -p "$root/etc/systemd/system/$name.target.wants"
      for unit in "$root/usr/lib/systemd/system/$name.target.wants/"*; do
         [[ -e "$unit" || -L "$unit" ]] || continue
         ln -s /dev/null "$root/etc/systemd/system/$name.target.wants/${unit##*/}"
      done
   done
   install -m 0644 "$material/manager.conf" "$root/etc/systemd/system.conf.d/10-mothership.conf"
   install -m 0644 "$material/prodigy.conf" "$root/etc/systemd/system/prodigy.service.d/10-mothership.conf"
   chmod 1777 "$root/tmp"
   : > "$root/etc/machine-id"
   printf 'MOTHERSHIP_SPARE_OS_PREPARED machine=%s userspaceBytes=%s\n' "$index" "$bytes"
}

enter_spare_machine()
{
   trap 'printf "MOTHERSHIP_SPARE_SETUP_FAILED status=%s line=%s\n" "$?" "$LINENO" >&2' ERR
   [[ "$#" -eq 7 ]]
   local machine_cgroup="$1" child_ns="$4"
   mkdir -p "$machine_cgroup/console" "$machine_cgroup/os"
   printf '%s\n' "$$" > "$machine_cgroup/console/cgroup.procs"
   local controller
   for controller in cpuset cpu memory pids; do
      printf '+%s\n' "$controller" > "$machine_cgroup/cgroup.subtree_control"
   done
   local os_cgroup_fd
   exec {os_cgroup_fd}>"$machine_cgroup/os/cgroup.procs"
   shift
   # PID 1 reopens /dev/console and requires a real terminal. Allocate an owned
   # PTY before the private PID namespace and forward its output to the existing
   # bounded machine log. The same machine cgroup owns init and this relay.
   exec ip netns exec "$child_ns" python3 - "$0" "$os_cgroup_fd" "$@" <<'PY'
import errno,os,pty,re,subprocess,sys,tty
script,os_cgroup_fd,*args=sys.argv[1:]
match=re.fullmatch(r'/proc/self/fd/([0-9]+)',script)
if not match: raise SystemExit('spare bootstrap requires the sealed provider descriptor')
script_fd=int(match[1])
if os.readlink(script) != '/memfd:mothership-vdc-provider (deleted)':
    raise SystemExit('spare bootstrap provider descriptor identity mismatch')
master,slave=pty.openpty()
tty.setraw(slave)
console=os.ttyname(slave)
# Only PID 1 enters the OS subtree before creating its cgroup namespace. The
# relay/unshare supervisors remain bounded siblings outside systemd's root.
enter_os='set -euo pipefail; os_fd=$1; printf "%s\\n" "$$" >&"$os_fd"; exec {os_fd}>&-; shift; exec unshare --cgroup -- bash "$@"'
child=subprocess.Popen(['unshare','--pid','--fork','--kill-child=KILL',
    '--mount','--propagation','private','--uts','--ipc','--','bash','-c',enter_os,'_',os_cgroup_fd,script,'--run-spare',*args,console],
    stdin=slave,stdout=slave,stderr=slave,close_fds=True,pass_fds=(script_fd,int(os_cgroup_fd)))
os.close(int(os_cgroup_fd))
os.close(slave)
while True:
    try: data=os.read(master,65536)
    except OSError as error:
        if error.errno==errno.EIO: break
        raise
    if not data: break
    view=memoryview(data)
    while view:
        view=view[os.write(1,view):]
os.close(master)
result=child.wait()
sys.exit(result if result>=0 else 128-result)
PY
}

run_spare_machine()
{
   trap 'printf "MOTHERSHIP_SPARE_SETUP_FAILED status=%s line=%s\n" "$?" "$LINENO" >&2' ERR
   [[ "$#" -eq 7 ]]
   local root="$1" containers_root="$2" child_ns="$3" machine_bpffs="$4" log_root="$5" host_netns="$6" console="$7"
   [[ "$console" == /dev/pts/[0-9]* && -c "$console" ]]
   [[ "$root" == /mnt/prodigy-vdc-*/machines/*/.machine-os && -x "$root/usr/lib/systemd/systemd" ]]
   [[ "$(stat -Lc %i /proc/self/ns/net)" != "$host_netns" ]]
   mount --bind "$root" "$root"
   mount --bind "$containers_root" "$root/containers"
   mount --bind "$log_root" "$root/var/log/prodigy"
   # Prodigy's ordinary user/PID-namespace containers mount their own procfs.
   # A covered parent procfs is rejected by Linux's mount_too_revealing check;
   # expose this private PID namespace's complete procfs as on initial machines.
   mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
   mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$root/sys"
   mount -t cgroup2 -o nsdelegate cgroup2 "$root/sys/fs/cgroup"
   [[ "$(findmnt -n -o FSTYPE -T "$machine_bpffs")" == bpf ]]
   mount --bind "$machine_bpffs" "$root/sys/fs/bpf"
   mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs "$root/run"
   mount -t tmpfs -o mode=0755,nosuid tmpfs "$root/dev"
   local name major minor
   while read -r name major minor; do mknod -m 0666 "$root/dev/$name" c "$major" "$minor"; done <<'DEVICES'
null 1 3
zero 1 5
full 1 7
random 1 8
urandom 1 9
tty 5 0
DEVICES
   touch "$root/dev/console"
   mount --bind "$console" "$root/dev/console"
   ln -s /proc/self/fd "$root/dev/fd"
   mkdir "$root/dev/pts" "$root/dev/shm"
   mount -t devpts -o newinstance,ptmxmode=0666,mode=0620 devpts "$root/dev/pts"
   ln -s pts/ptmx "$root/dev/ptmx"
   chmod 1777 "$root/dev/shm"
   # Give the OS an actual root mount. Its ordinary service/generator
   # sandboxing remounts / and cannot operate on a mere chroot directory.
   mkdir -p "$root/.old-root"
   cd "$root"
   pivot_root . .old-root
   cd /
   umount -l /.old-root
   rmdir /.old-root
   # Bash has already parsed this function. Do not lend the provider image or
   # any provider lock/control handle to the private operating system.
   local script_fd=${0##*/}
   [[ "$0" == /proc/self/fd/[0-9]* && "$script_fd" =~ ^[0-9]+$ ]]
   exec {script_fd}<&-
   printf 'MOTHERSHIP_SPARE_INIT_EXEC pid=%s netns=%s\n' "$$" "$child_ns"
   exec /usr/bin/env -i PATH=/usr/bin:/usr/sbin container=prodigy-vdc /usr/lib/systemd/systemd --system --unit=prodigy-test-machine.target --log-target=console --log-level=debug --show-status=no
}

bounded_machine_log()
{
   [[ "$#" -eq 4 ]]
   local log_path="$1"
   local segments="$2"
   local segment_bytes="$3"
   local first_bytes="$4"
   [[ "${log_path}" == /*/* && "${segments}" =~ ^[1-9][0-9]*$ && "${segments}" -le 8 &&
      "${segment_bytes}" =~ ^[1-9][0-9]*$ && "${segment_bytes}" -le 1073741824 &&
      "${first_bytes}" =~ ^[1-9][0-9]*$ && "${first_bytes}" -le "${segment_bytes}" ]]
   [[ -d "${log_path%/*}" && ! -L "${log_path}" ]]
   exec python3 -c '
import os
import sys

path = sys.argv[1]
segments = int(sys.argv[2])
segment_bytes = int(sys.argv[3])
first_bytes = int(sys.argv[4])
first_path = path + ".first"

def rotate():
    oldest = f"{path}.{segments}"
    try:
        os.unlink(oldest)
    except FileNotFoundError:
        pass
    for index in range(segments - 1, 0, -1):
        source = f"{path}.{index}"
        try:
            os.replace(source, f"{path}.{index + 1}")
        except FileNotFoundError:
            pass
    try:
        os.replace(path, f"{path}.1")
    except FileNotFoundError:
        pass

first_size = os.path.getsize(first_path) if os.path.exists(first_path) else 0
current_size = os.path.getsize(path) if os.path.exists(path) else 0
output = open(path, "ab", buffering=0)
first = open(first_path, "ab", buffering=0) if first_size < first_bytes else None
try:
    while True:
        chunk = os.read(sys.stdin.fileno(), 1024 * 1024)
        if not chunk:
            break
        if first is not None:
            prefix = chunk[:max(0, first_bytes - first_size)]
            first.write(prefix)
            first_size += len(prefix)
            if first_size >= first_bytes:
                first.close()
                first = None
        offset = 0
        while offset < len(chunk):
            if current_size >= segment_bytes:
                output.close()
                rotate()
                output = open(path, "ab", buffering=0)
                current_size = 0
            part = chunk[offset:offset + segment_bytes - current_size]
            output.write(part)
            current_size += len(part)
            offset += len(part)
finally:
    output.close()
    if first is not None:
        first.close()
' "${log_path}" "${segments}" "${segment_bytes}" "${first_bytes}"
}

# Mothership derives every workspace from the cluster UUID under one fixed
# root-owned base.  The provider creates and recursively deletes it as root, so
# never accept any other caller-selected directory.
valid_workspace()
{
   local canonical
   [[ "$1" =~ ^/var/lib/prodigy-test-clusters/prodigy-vdc-0x[0-9a-fA-F]{1,32}$ ]] || return 1
   canonical="$(realpath -m -- "$1")" || return 1
   [[ "${canonical}" == "$1" ]]
}

vdc_interface_suffix()
{
   [[ "$#" -eq 1 && "$1" =~ ^[1-9][0-9]*$ ]] || return 2
   # Bash's negative slice is empty when the value is shorter than the offset.
   # Retain a short identity in full so it cannot collapse to the shared vdh/vdp
   # names used by legacy provider instances.
   if [[ "${#1}" -le 8 ]]
   then
      printf '%s\n' "$1"
   else
      printf '%s\n' "${1: -8}"
   fi
}

vdc_boundary_pair_owned()
{
   [[ "$#" -eq 3 ]] || return 2
   local runtime="$1" host_edge="$2" parent_edge="$3" parent_ns="pvd-p-${1}"
   local host_link peer_link
   [[ "$runtime" =~ ^[1-9][0-9]*$ && -e "/run/netns/${parent_ns}" ]] || return 1
   host_link="$(ip -d -j link show dev "$host_edge")" || return 1
   peer_link="$(ip netns exec "$parent_ns" ip -d -j link show dev "$parent_edge")" || return 1
   python3 - "$host_link" "$peer_link" <<'PY'
import json
import sys

try:
    host, = json.loads(sys.argv[1])
    peer, = json.loads(sys.argv[2])
    owned = (host['linkinfo']['info_kind'] == peer['linkinfo']['info_kind'] == 'veth'
             and host['ifindex'] == peer['link_index'] and host['link_index'] == peer['ifindex'])
except (KeyError, TypeError, ValueError):
    owned = False
raise SystemExit(0 if owned else 1)
PY
}

vdc_resolve_owned_boundary()
{
   [[ "$#" -eq 3 ]] || return 2
   local runtime="$1" host_variable="$2" parent_variable="$3" suffix="" candidate_host="" candidate_parent=""
   suffix="$(vdc_interface_suffix "$runtime")" || return 2
   candidate_host="vdh${suffix}"
   candidate_parent="vdp${suffix}"
   if ! vdc_boundary_pair_owned "$runtime" "$candidate_host" "$candidate_parent"
   then
      # Older providers used bare vdh/vdp when their identity was shorter than
      # eight digits.  Retain removal/configuration compatibility only after
      # proving that those interfaces pair with this exact runtime namespace.
      [[ "${#runtime}" -le 8 ]] || return 1
      candidate_host=vdh
      candidate_parent=vdp
      vdc_boundary_pair_owned "$runtime" "$candidate_host" "$candidate_parent" || return 1
   fi
   printf -v "$host_variable" '%s' "$candidate_host"
   printf -v "$parent_variable" '%s' "$candidate_parent"
}

disable_owned_boundary_host_tx_checksum()
{
   local runtime="$1" parent_ns="$2" host_ifindex host_iflink parent_ifindex parent_iflink
   local host_edge="" parent_edge=""
   [[ "$runtime" =~ ^[1-9][0-9]*$ && "$parent_ns" == "pvd-p-${runtime}" ]] || return 2
   vdc_resolve_owned_boundary "$runtime" host_edge parent_edge || return 1
   command -v ethtool >/dev/null && command -v ip >/dev/null || return 1
   host_ifindex="$(<"/sys/class/net/${host_edge}/ifindex")"; host_iflink="$(<"/sys/class/net/${host_edge}/iflink")"
   parent_ifindex="$(ip netns exec "$parent_ns" cat "/sys/class/net/${parent_edge}/ifindex")"
   parent_iflink="$(ip netns exec "$parent_ns" cat "/sys/class/net/${parent_edge}/iflink")"
   [[ "$host_ifindex" =~ ^[1-9][0-9]*$ && "$host_iflink" == "$parent_ifindex" && "$parent_iflink" == "$host_ifindex" ]] || return 1
   ethtool -K "$host_edge" tx off
   ethtool -k "$host_edge" | grep -Eq '^[[:space:]]*tx-checksum-ip-generic: off([[:space:]]|$)'
}

repair_machines()
{
   python3 -I - "$@" <<'PY'
import json, os, re, sys
runtime, manifest, workspace, parent, provider_pid = sys.argv[1:]
with open(manifest) as source:
    m = json.load(source)
if (m["workspaceRoot"], m["parentNamespace"], m["parentPid"]) != (workspace, parent, int(provider_pid)):
    sys.exit("repair: manifest belongs to another provider")
machines = {}
with open(runtime, newline="") as source:
    for index, line in enumerate(source, 1):
        pid = line.rstrip("\n")
        if pid == "0":
            continue
        if not re.fullmatch("[1-9][0-9]*", pid) or not os.path.isdir(f"/proc/{pid}"):
            sys.exit(f"repair: missing process for machine {index}")
        machines[index] = int(pid)
if not machines or len(m["nodes"]) != len(machines) or m["machineCount"] != len(machines):
    sys.exit("repair: manifest and runtime machine counts differ")
nodes = {n["index"]: (n["pid"], n["namespace"]) for n in m["nodes"]}
for index, pid in machines.items():
    if nodes.get(index) != (pid, f"pvd-m{index}-{parent[6:]}"):
        sys.exit(f"repair: manifest mismatch for machine {index}")
for index, pid in machines.items():
    print(index, pid)
PY
}

valid_control_socket_path()
{
   [[ "$1" =~ ^/tmp/prodigy-vdc-0x[0-9a-fA-F]{1,32}(-d([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]))?/mothership\.sock$ ]]
}

# The workspace and control socket are both derived from the same cluster UUID.
# Bind them so one cluster's lifecycle can never clean another's paths.
valid_workspace_control_pair()
{
   local workspace="$1" control_socket_path="$2" cluster_id
   valid_workspace "${workspace}" && valid_control_socket_path "${control_socket_path}" || return 1
   cluster_id="${control_socket_path#/tmp/prodigy-vdc-}"
   cluster_id="${cluster_id%/mothership.sock}"
   cluster_id="${cluster_id%-d*}"
   [[ "${workspace}" == "/var/lib/prodigy-test-clusters/prodigy-vdc-${cluster_id}" ]]
}

network_fragment_from_control_socket_path()
{
   local control_socket_path="$1"
   if [[ "${control_socket_path}" =~ -d([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])/mothership\.sock$ ]]
   then
      printf '%s\n' "${BASH_REMATCH[1]}"
   else
      printf '1\n'
   fi
}

resolve_cgroup_scope()
{
   local hierarchy=""
   local controllers=""
   local relative=""
   while IFS=: read -r hierarchy controllers relative
   do
      [[ "${hierarchy}" != "0" || -n "${controllers}" ]] || break
   done < /proc/self/cgroup
   [[ "${hierarchy}" == "0" && -z "${controllers}" && "${relative}" == /* ]]
   if [[ "${relative}" =~ ^(.*)/prodigy-vdc-control$ || "${relative}" =~ ^(.*)/prodigy-vdc-[0-9]+(/.*)?$ ]]
   then
      relative="${BASH_REMATCH[1]}"
      [[ -n "${relative}" ]] || relative="/"
   fi
   cgroup_scope="/sys/fs/cgroup${relative%/}"
   [[ -d "${cgroup_scope}" && -w "${cgroup_scope}/cgroup.procs" && -w "${cgroup_scope}/cgroup.subtree_control" ]]
   cgroup_control="${cgroup_scope}/prodigy-vdc-control"
   cgroup_lock="/run/prodigy-vdc-cgroup-$(stat -Lc %i "${cgroup_scope}").lock"
}

move_cgroup_processes()
{
   local source="$1"
   local destination="$2"
   local -a processes=()
   local process=""
   for _ in {1..10}
   do
      mapfile -t processes < "${source}/cgroup.procs"
      [[ "${#processes[@]}" -gt 0 ]] || return 0
      for process in "${processes[@]}"
      do
         printf '%s\n' "${process}" > "${destination}/cgroup.procs" 2>/dev/null || [[ ! -d "/proc/${process}" ]]
      done
   done
   [[ ! -s "${source}/cgroup.procs" ]]
}

prepare_cgroup_scope()
{
   resolve_cgroup_scope
   (
      exec {cgroup_lock_fd}>"${cgroup_lock}"
      flock "${cgroup_lock_fd}"

      local child=""
      while IFS= read -r child
      do
         [[ "${child}" == "${cgroup_control}" || "${child##*/}" =~ ^prodigy-vdc-[0-9]+$ ]] || {
            echo "virtual datacenter requires a dedicated Mothership cgroup" >&2
            return 1
         }
      done < <(find "${cgroup_scope}" -mindepth 1 -maxdepth 1 -type d -print)

      if [[ ! -d "${cgroup_control}" ]]
      then
         [[ ! -s "${cgroup_scope}/cgroup.subtree_control" ]] || {
            echo "virtual datacenter requires an undelegated Mothership cgroup" >&2
            return 1
         }
         mkdir "${cgroup_control}"
      fi
      move_cgroup_processes "${cgroup_scope}" "${cgroup_control}"

      local available=" $(<"${cgroup_scope}/cgroup.controllers") "
      local enabled=" $(<"${cgroup_scope}/cgroup.subtree_control") "
      local controller=""
      for controller in cpuset cpu memory pids
      do
         [[ "${available}" == *" ${controller} "* ]] || {
            echo "virtual datacenter requires cgroup controller ${controller}" >&2
            return 1
         }
         if [[ "${enabled}" != *" ${controller} "* ]]
         then
            printf '+%s\n' "${controller}" > "${cgroup_scope}/cgroup.subtree_control"
         fi
      done
      flock -u "${cgroup_lock_fd}"
   )
}

valid_retained_cgroup_root()
{
   local retained_cgroup_root="$1"
   local runtime_identity="$2"
   local canonical=""
   [[ "${runtime_identity}" =~ ^[0-9]+$ ]] || return 1
   canonical="$(realpath -m -- "${retained_cgroup_root}")" || return 1
   [[ "${canonical}" == "${retained_cgroup_root}" ]] || return 1
   [[ "${retained_cgroup_root}" == "/sys/fs/cgroup/prodigy-vdc-${runtime_identity}" ||
      "${retained_cgroup_root}" == /sys/fs/cgroup/*/prodigy-vdc-"${runtime_identity}" ]]
}

# An adopter may find that the empty control leaf was removed while the
# retained provider and its machine leaves remained live.  The control leaf is
# only the provider-launch parking leaf; it is never runtime ownership.  Do
# not rebuild scope delegation here: recover only its exact empty pathname
# while the live provider cgroup authenticates the retained root.
retained_cgroup_control_absent_recoverable()
{
   local retained_cgroup_scope="$1" retained_cgroup_root="$2" runtime_identity="$3"
   local canonical_scope="" child="" children="" enabled="" processes=""
   valid_retained_cgroup_root "${retained_cgroup_root}" "${runtime_identity}" || return 1
   canonical_scope="$(realpath -m -- "${retained_cgroup_scope}")" || return 1
   [[ "${canonical_scope}" == "${retained_cgroup_scope}" &&
      "${retained_cgroup_root}" == "${retained_cgroup_scope}/prodigy-vdc-${runtime_identity}" &&
      ( "${retained_cgroup_scope}" == /sys/fs/cgroup || "${retained_cgroup_scope}" == /sys/fs/cgroup/* ) &&
      -d "${retained_cgroup_scope}" && -d "${retained_cgroup_root}" &&
      ! -e "${retained_cgroup_scope}/prodigy-vdc-control" && ! -L "${retained_cgroup_scope}/prodigy-vdc-control" &&
      -r "${retained_cgroup_scope}/cgroup.procs" && -r "${retained_cgroup_scope}/cgroup.subtree_control" ]] || return 1
   [[ "$(findmnt -n -o FSTYPE -T "${retained_cgroup_scope}")" == cgroup2 ]] || return 1
   processes="$(cat -- "${retained_cgroup_scope}/cgroup.procs")" || return 1
   [[ -z "${processes}" ]] || return 1
   enabled=" $(<"${retained_cgroup_scope}/cgroup.subtree_control") "
   local controller=""
   for controller in cpuset cpu memory pids
   do
      [[ "${enabled}" == *" ${controller} "* ]] || return 1
   done
   children="$(find "${retained_cgroup_scope}" -mindepth 1 -maxdepth 1 -type d -print)" || return 1
   while IFS= read -r child
   do
      [[ -z "${child}" ]] && continue
      [[ "${child##*/}" =~ ^prodigy-vdc-[0-9]+$ ]] || return 1
   done <<< "${children}"
}

restore_retained_cgroup_control_if_absent()
{
   local retained_cgroup_scope="$1" retained_cgroup_root="$2" runtime_identity="$3"
   local retained_cgroup_lock=""
   retained_cgroup_control_absent_recoverable "${retained_cgroup_scope}" "${retained_cgroup_root}" "${runtime_identity}" || return 1
   retained_cgroup_lock="/run/prodigy-vdc-cgroup-$(stat -Lc %i "${retained_cgroup_scope}").lock" || return 1
   (
      exec {retained_cgroup_lock_fd}>"${retained_cgroup_lock}" || return 1
      flock "${retained_cgroup_lock_fd}" || return 1
      retained_cgroup_control_absent_recoverable "${retained_cgroup_scope}" "${retained_cgroup_root}" "${runtime_identity}" || return 1
      mkdir "${retained_cgroup_scope}/prodigy-vdc-control" || return 1
      flock -u "${retained_cgroup_lock_fd}"
   )
}

restore_cgroup_scope_if_idle()
{
   if [[ -n "${1:-}" ]]
   then
      cgroup_scope="$1"
      [[ "${cgroup_scope}" == /sys/fs/cgroup || "${cgroup_scope}" == /sys/fs/cgroup/* ]] || return 1
      # Killing the final owned VDC cgroup can make systemd remove its empty
      # service scope before this best-effort delegation restoration runs.
      # Absence is therefore already-clean, but an existing invalid scope must
      # retain the normal failure behavior below.
      [[ -d "${cgroup_scope}" ]] || return 0
      cgroup_control="${cgroup_scope}/prodigy-vdc-control"
      cgroup_lock="/run/prodigy-vdc-cgroup-$(stat -Lc %i "${cgroup_scope}").lock"
   else
      resolve_cgroup_scope || return 0
   fi
   (
      exec {cgroup_restore_lock_fd}>"${cgroup_lock}"
      flock "${cgroup_restore_lock_fd}"

      local child=""
      local active=0
      for child in "${cgroup_scope}"/prodigy-vdc-[0-9]*
      do
         [[ ! -d "${child}" ]] || active=1
      done
      if [[ "${active}" -eq 0 && -d "${cgroup_control}" ]]
      then
         local enabled=" $(<"${cgroup_scope}/cgroup.subtree_control") "
         local controller=""
         for controller in cpuset cpu memory pids
         do
            if [[ "${enabled}" == *" ${controller} "* ]]
            then
               printf -- '-%s\n' "${controller}" > "${cgroup_scope}/cgroup.subtree_control" 2>/dev/null || true
            fi
         done
         move_cgroup_processes "${cgroup_control}" "${cgroup_scope}" || true
         rmdir "${cgroup_control}" 2>/dev/null || true
      fi
      flock -u "${cgroup_restore_lock_fd}"
   )
}

provider_process()
{
   local candidate="$1"
   local workspace="$2"
   [[ "${candidate}" =~ ^[0-9]+$ && "${candidate}" -gt 1 && -r "/proc/${candidate}/cmdline" ]] || return 1
   local -a arguments=()
   mapfile -d '' -t arguments < "/proc/${candidate}/cmdline" || return 1
   [[ "${arguments[0]:-}" == bash || "${arguments[0]:-}" == /bin/bash ]] || return 1
   [[ "${arguments[1]:-}" =~ ^/proc/self/fd/[0-9]+$ ]] || return 1
   case "${arguments[2]:-}" in
      --serve) [[ ( "${#arguments[@]}" -eq 15 || "${#arguments[@]}" -eq 16 || "${#arguments[@]}" -eq 17 || "${#arguments[@]}" -eq 18 ) && "${arguments[3]}" == "${workspace}" ]] ;;
      --serve-adopt) [[ ( "${#arguments[@]}" -eq 17 || "${#arguments[@]}" -eq 18 || "${#arguments[@]}" -eq 19 || "${#arguments[@]}" -eq 20 ) && "${arguments[3]}" =~ ^[0-9]+$ && "${arguments[5]}" == "${workspace}" && "${arguments[4]}" == "${workspace}/virtual-datacenter.recovery/"* ]] ;;
      *) return 1 ;;
   esac
}

# Proves a pid (read from virtual-datacenter.runtime, or $! after the job may
# have exited) still names this workspace's fake machine <index> before anyone
# signals it. As root, kill -- -1 signals every process on the host, kill 0
# the caller's own group, and a pid reused after exit names whatever process
# now holds it. A machine is a decimal pid above 1 that leads its own process
# group (it starts under setsid), sits in its machine cgroup (or, before it has
# entered it, is still this provider's own child), and is signalled by group.
provider_machine_process()
{
   local candidate="$1" index="$2" cgroup="" stat=""
   [[ "${candidate}" =~ ^[1-9][0-9]*$ && "${index}" =~ ^[1-9][0-9]*$ ]] || return 1
   (( candidate > 1 )) || return 1
   stat="$(cat "/proc/${candidate}/stat" 2>/dev/null)" || return 1
   local rest="${stat##*) }"
   local -a fields=( ${rest} )
   # fields: state, ppid, pgrp
   [[ "${fields[2]:-}" == "${candidate}" ]] || return 1
   cgroup="$(cat "/proc/${candidate}/cgroup" 2>/dev/null)" || return 1
   [[ "${cgroup}" == 0::*/machine${index} || "${cgroup}" == 0::*/machine${index}/* || "${fields[1]:-}" == "$$" ]]
}

# Names the provider that holds the public test boundary, for a provider that
# could not acquire it.  The owner record is advisory: it never releases the
# boundary.  A provider killed before its cleanup leaves host routes and NAT
# rules behind with the lock, so a stale owner is reported, never reclaimed.
vdc_boundary_owner_summary()
{
   [[ "$#" -eq 1 ]] || return 2
   local lock="$1" owner_runtime="" owner_workspace="" owner_pid="" line=""
   if [[ ! -f "${lock}/owner" || -L "${lock}/owner" ]]
   then
      printf 'owner unrecorded'
      return 0
   fi
   while IFS= read -r line
   do
      case "${line}" in
         runtimeIdentity=*) owner_runtime="${line#runtimeIdentity=}" ;;
         workspace=*) owner_workspace="${line#workspace=}" ;;
      esac
   done < <(head -c 4096 -- "${lock}/owner")
   if ! [[ "${owner_runtime}" =~ ^[1-9][0-9]*$ && "${owner_workspace}" == /* ]]
   then
      printf 'owner record unreadable'
      return 0
   fi
   [[ ! -r "${owner_workspace}/virtual-datacenter.pid" ]] || owner_pid="$(head -c 32 -- "${owner_workspace}/virtual-datacenter.pid")"
   if provider_process "${owner_pid}" "${owner_workspace}"
   then
      printf 'owner runtime=%s workspace=%s provider=%s running' "${owner_runtime}" "${owner_workspace}" "${owner_pid}"
   else
      printf 'stale owner runtime=%s workspace=%s: its provider is not running and its boundary needs out-of-band cleanup' \
         "${owner_runtime}" "${owner_workspace}"
   fi
}

runtime_identity_for_workspace()
{
   local workspace="$1" actual_pid="$2" identity_path="${workspace}/virtual-datacenter.identity" identity=""
   if [[ -r "${identity_path}" ]]
   then
      identity="$(<"${identity_path}")"
      [[ "${identity}" =~ ^[0-9]+$ && "${identity}" -gt 1 ]] || return 1
      printf "%s\n" "${identity}"
   else
      printf "%s\n" "${actual_pid}"
   fi
}

sleep_milliseconds()
{
   local milliseconds="$1"
   local seconds=""
   printf -v seconds '%d.%03d' "$((milliseconds / 1000))" "$((milliseconds % 1000))"
   sleep "${seconds}"
}

validate_machine_indices()
{
   local indices="$1"
   local machine_count="$2"
   local index=""
   local -a parsed=()
   IFS=, read -r -a parsed <<< "${indices}"
   [[ "${#parsed[@]}" -gt 0 ]]
   for index in "${parsed[@]}"
   do
      [[ "${index}" =~ ^[0-9]+$ && "${index}" -ge 1 && "${index}" -le "${machine_count}" ]]
   done
}

fault_monotonic_ms()
{
   python3 -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000)'
}

# Cheap boot-clock milliseconds for the supervisor's 100 ms loop: /proc/uptime
# carries centisecond resolution, enough for a timed fault deadline.
fault_uptime_ms()
{
   local uptime="" rest=""
   read -r uptime rest < /proc/uptime
   [[ "${uptime}" =~ ^([0-9]+)\.([0-9]{2})$ ]] || return 1
   printf '%s\n' "$(( BASH_REMATCH[1] * 1000 + 10#${BASH_REMATCH[2]} * 10 ))"
}

# The supervisor is the sole owner that ends a timed whole-machine fault. When
# the marker's deadline has passed, convert it into the reset ticket for the
# exact runtime the fault killed. Returns 0 when the fault has ended (or has
# no marker), 1 while the fault must still hold the machine down.
expire_timed_machine_fault()
{
   local index="$1"
   local marker="${workspace}/fault-machine-${index}"
   local ticket="${workspace}/fault-machine-reset-${index}"
   local fault_pid="" deadline="" extra="" now=""
   [[ -e "${marker}" ]] || return 0
   read -r fault_pid deadline extra < "${marker}" || return 1
   # A permanent fault, or a marker from an older fault command that ends its
   # own fault, keeps holding the machine.
   [[ "${fault_pid}" =~ ^[0-9]+$ && "${deadline}" =~ ^[0-9]+$ && -z "${extra}" ]] || return 1
   now="$(fault_uptime_ms)" || return 1
   [[ "${now}" -ge "${deadline}" ]] || return 1
   printf '%s\n' "${fault_pid}" > "${ticket}.${pid}.tmp"
   mv -f "${ticket}.${pid}.tmp" "${ticket}"
   rm -f "${marker}"
   printf 'MOTHERSHIP_RUNTIME_FAULT_EXPIRED epoch=%(%s)T machine=%s pid=%s deadlineMs=%s nowMs=%s\n' \
      -1 "${index}" "${fault_pid}" "${deadline}" "${now}" >>"${workspace}/machine-exits.log" || true
   return 0
}

# A fault can outlive provider adoption. Resolve the published owner at each
# link transition and bind it to the original retained namespace identity.
fault_link_set()
{
   [[ "$#" -eq 4 ]] || return 2
   local workspace="$1"
   local expected_runtime_identity="$2"
   local link_name="$3"
   local link_state="$4"
   valid_workspace "${workspace}" || return 2
   [[ "${expected_runtime_identity}" =~ ^[0-9]+$ && "${expected_runtime_identity}" -gt 1 ]] || return 2
   [[ "${link_name}" =~ ^vp[1-9][0-9]*$ && ( "${link_state}" == down || "${link_state}" == up ) ]] || return 2
   local pid_path="${workspace}/virtual-datacenter.pid"
   local current_provider_pid=""
   [[ -r "${pid_path}" ]] || return 1
   current_provider_pid="$(<"${pid_path}")"
   provider_process "${current_provider_pid}" "${workspace}" || return 1
   local current_runtime_identity=""
   current_runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${current_provider_pid}")" || return 1
   [[ "${current_runtime_identity}" == "${expected_runtime_identity}" ]] || return 1
   # A down witness starts only after its mutation succeeds; an up witness ends
   # before its mutation so the recorded interval never includes resumed traffic.
   local monotonic_ms=""
   if [[ "${link_state}" == up ]]; then monotonic_ms="$(fault_monotonic_ms)" || return 1; fi
   nsenter -t "${current_provider_pid}" -m -- ip netns exec "pvd-p-${expected_runtime_identity}" ip link set "${link_name}" "${link_state}" || return 1
   if [[ "${link_state}" == down ]]; then monotonic_ms="$(fault_monotonic_ms)" || return 1; fi
   printf 'fault-link runtime=%s link=%s state=%s atMs=%s monotonicMs=%s\n' "${expected_runtime_identity}" "${link_name}" "${link_state}" "$(date +%s%3N)" "${monotonic_ms}" >> "${workspace}/fault-events.log"
}

# Hold the original namespace identities across the timed outage. The
# provider owns a private tmpfs at /run/netns, including after adoption.
# An interrupted fault command cannot strand the supervisor without them.
retain_machine_namespaces()
{
   local provider="$1" runtime="$2" index="$3" machine="$4"
   nsenter -t "${provider}" -m -- bash -eu -c '
      child="pvd-m${2}-${1}"
      saved="/run/netns/.restart-${child}-${3}"
      machine="/proc/${3}/ns"
      [[ "$machine/net" -ef "/run/netns/$child" &&
         ! "$machine/mnt" -ef /proc/self/ns/mnt && ! "$machine/cgroup" -ef /proc/self/ns/cgroup ]]
      mkdir -m 0700 "$saved"
      # iproute2 shares /run/netns, and each running "ip netns exec" has a copy
      # that follows it. The kernel refuses to bind a mount namespace where
      # another one would get it too, so this directory is a private mount.
      mount --bind "$saved" "$saved"
      mount --make-private "$saved"
      for kind in mnt cgroup
      do
         : > "$saved/$kind"
         mount --bind "$machine/$kind" "$saved/$kind"
         [[ "$machine/$kind" -ef "$saved/$kind" ]]
      done
   ' _ "${runtime}" "${index}" "${machine}"
}

# Give machines the addresses that a new router hands out: another private IPv4
# subnet, another unique local IPv6 one, and another public IPv6 address. The
# link and its link-local address stay. A second call moves them back. The old
# router leaves with its last machine.
renumber_machines()
{
   local provider="$1" runtime="$2" indices="$3" machine_count="$4"
   nsenter -t "${provider}" -m -- python3 -I - "pvd-p-${runtime}" "${runtime}" "${indices}" "${machine_count}" <<'RENUMBER'
import ipaddress, json, os, subprocess, sys, time
parent, runtime, indices, count = sys.argv[1:]

def run(*command, check=True):
    return subprocess.run(command, check=check, stdout=subprocess.PIPE, stderr=None if check else subprocess.DEVNULL, text=True).stdout
def show(namespace, *command):
    return json.loads(run("ip", "-n", namespace, "-j", *command) or "[]")
def family(address):
    return "-6" if address.version == 6 else "-4"

# The counterpart of a provider address, or None for any other address.
def moved(text):
    address = ipaddress.ip_address(text)
    value = int(address)
    if address.version == 4:
        return ipaddress.ip_address(value ^ 1 << 16) if address in ipaddress.ip_network("10.0.0.0/15") else None
    for network, bit in (("fd00:10::/31", 96), ("2001:db8:100::/47", 80), ("2602:fac0:0:12ab:34cd::/111", 16)):
        if address in ipaddress.ip_network(network):
            return ipaddress.ip_address(value ^ 1 << bit)
    return None
def held(namespace, device):
    for link in show(namespace, "addr", "show", "dev", device):
        for entry in link["addr_info"]:
            if entry["scope"] == "global" and entry["prefixlen"] in (24, 64) and moved(entry["local"]) is not None:
                yield ipaddress.ip_interface(f'{entry["local"]}/{entry["prefixlen"]}')
def add(namespace, device, address, prefix):
    run("ip", "-n", namespace, "addr", "replace", f"{address}/{prefix}", "dev", device, *(["nodad"] if address.version == 6 else []))
def routes(namespace):
    for option in ("-4", "-6"):
        for route in show(namespace, option, "route", "show"):
            if "gateway" in route and moved(route["gateway"]) is not None:
                yield option, route
# Leads `route` through the counterparts of its next hop and its source.
def reroute(namespace, option, route, destination=None):
    old = route["dst"]
    run("ip", "-n", namespace, option, "route", "del", old, "via", route["gateway"], "dev", route["dev"], check=False)
    extra = ["proto", str(route["protocol"])] if "protocol" in route else []
    if route.get("prefsrc") and moved(route["prefsrc"]) is not None: extra += ["src", str(moved(route["prefsrc"]))]
    if "metric" in route: extra += ["metric", str(route["metric"])]
    for metrics in route.get("metrics", []):
        if "mtu" in metrics: extra += ["mtu", str(metrics["mtu"])]
    run("ip", "-n", namespace, option, "route", "replace", destination or old, "via", str(moved(route["gateway"])), "dev", route["dev"], *extra)

machine_namespaces = {index: f"pvd-m{index}-{runtime}" for index in range(1, int(count) + 1)}
machine_namespaces = {index: name for index, name in machine_namespaces.items() if os.path.exists(f"/run/netns/{name}")}
targets = [int(index) for index in indices.split(",")]
if any(index not in machine_namespaces for index in targets): sys.exit("a machine to renumber has no network namespace")

for router in list(held(parent, "vdcbr0")): add(parent, "vdcbr0", moved(str(router.ip)), router.network.prefixlen)
for key in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
    run("ip", "netns", "exec", parent, "sysctl", "-q", "-w", f"{key}=1")
rules = run("ip", "netns", "exec", parent, "iptables", "-t", "nat", "-S", "POSTROUTING").splitlines()
for rule in rules:
    words = rule.split()
    if "-s" not in words: continue
    source = ipaddress.ip_network(words[words.index("-s") + 1])
    successor = moved(str(source.network_address))
    if successor is None: continue
    words[words.index("-s") + 1] = f"{successor}/{source.prefixlen}"
    if " ".join(words) not in rules: run("ip", "netns", "exec", parent, "iptables", "-t", "nat", *words)

for index in targets:
    namespace = machine_namespaces[index]
    before, led = list(held(namespace, "bond0")), list(routes(namespace))
    if not before: sys.exit(f"machine {index} holds no provider address")
    for address in before: run("ip", "-n", namespace, "addr", "del", str(address), "dev", "bond0")
    for address in before: add(namespace, "bond0", moved(str(address.ip)), address.network.prefixlen)
    for option, route in led: reroute(namespace, option, route)
    old = {str(address.ip) for address in before}
    for option, route in list(routes(parent)):
        if route["gateway"] not in old: continue
        own = route["dst"].split("/")[0]
        reroute(parent, option, route, str(moved(own)) if own in old else None)
    print("fault-renumber runtime=%s machine=%s from=%s to=%s atMs=%d" % (
        runtime, index, ",".join(str(address.ip) for address in before),
        ",".join(str(moved(str(address.ip))) for address in before), time.time() * 1000), flush=True)

used = {address.network for namespace in machine_namespaces.values() for address in held(namespace, "bond0")}
for router in list(held(parent, "vdcbr0")):
    if router.network not in used: run("ip", "-n", parent, "addr", "del", str(router), "dev", "vdcbr0")
RENUMBER
}

fault_datacenter()
{
   [[ "$#" -eq 7 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1"
   local mode="$2"
   local indices="$3"
   local duration_ms="$4"
   local cycles="$5"
   local down_ms="$6"
   local up_ms="$7"
   valid_workspace "${workspace}" || return 2
   [[ "${mode}" == "link" || "${mode}" == "crash" || "${mode}" == "flap" || "${mode}" == "renumber" ]] || return 2
   for value in "${duration_ms}" "${cycles}" "${down_ms}" "${up_ms}"
   do
      [[ "${value}" =~ ^[0-9]+$ && "${value}" -le 3600000 ]] || return 2
   done

   local pid_path="${workspace}/virtual-datacenter.pid"
   local runtime_path="${workspace}/virtual-datacenter.runtime"
   local provider_pid=""
   [[ -r "${pid_path}" && -r "${runtime_path}" ]] || return 1
   provider_pid="$(<"${pid_path}")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   command -v ip >/dev/null
   command -v nsenter >/dev/null
   local runtime_identity=""
   runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   local -a machine_pids=()
   mapfile -t machine_pids < "${runtime_path}"
   validate_machine_indices "${indices}" "${#machine_pids[@]}" || return 2

   if [[ "${mode}" == "renumber" ]]
   then
      renumber_machines "${provider_pid}" "${runtime_identity}" "${indices}" "${#machine_pids[@]}" >> "${workspace}/fault-events.log" || return 1
      return 0
   fi

   local index=""
   local cycle=""
   local -a parsed=()
   IFS=, read -r -a parsed <<< "${indices}"
   if [[ "${mode}" == "link" || "${mode}" == "flap" ]]
   then
      local repetitions=1
      local link_down_ms="${duration_ms}"
      local link_up_ms=0
      if [[ "${mode}" == "flap" ]]
      then
         repetitions="${cycles}"
         link_down_ms="${down_ms}"
         link_up_ms="${up_ms}"
         [[ "${repetitions}" -gt 0 ]] || return 2
      fi
      for cycle in $(seq 1 "${repetitions}")
      do
         for index in "${parsed[@]}"
         do
            fault_link_set "${workspace}" "${runtime_identity}" "vp${index}" down || return 1
         done
         if [[ "${mode}" == "link" && "${duration_ms}" -eq 0 ]]
         then
            return 0
         fi
         sleep_milliseconds "${link_down_ms}"
         for index in "${parsed[@]}"
         do
            fault_link_set "${workspace}" "${runtime_identity}" "vp${index}" up || return 1
         done
         [[ "${cycle}" -eq "${repetitions}" ]] || sleep_milliseconds "${link_up_ms}"
      done
      return 0
   fi

   local marker="" fault_pid="" deadline=""
   for index in "${parsed[@]}"
   do
      marker="${workspace}/fault-machine-${index}"
      fault_pid="${machine_pids[$((index - 1))]}"
      provider_machine_process "${fault_pid}" "${index}" || return 1
      # Bind a timed whole-machine fault to the exact runtime it killed. A
      # timed fault carries its own boot-clock deadline: the long-lived
      # supervisor turns it into the reset ticket once the deadline passes,
      # so the outage ends on time even if this fault command is interrupted
      # (for example by a client timeout that signals its process group).
      # A permanent fault (duration 0) carries no deadline.
      if [[ "${duration_ms}" -ne 0 ]]
      then
         if [[ -f "${workspace}/boot/${index}.json" ]]
         then
            retain_machine_namespaces "${provider_pid}" "${runtime_identity}" "${index}" "${fault_pid}" || return 1
            provider_machine_process "${fault_pid}" "${index}" || return 1
         fi
         deadline="$(( $(fault_uptime_ms) + duration_ms ))"
         printf '%s %s\n' "${fault_pid}" "${deadline}" > "${marker}.$$.tmp"
      else
         printf '%s\n' "${fault_pid}" > "${marker}.$$.tmp"
      fi
      mv -f "${marker}.$$.tmp" "${marker}"
      kill -KILL -- "-${fault_pid}" >/dev/null 2>&1 || true
      kill -KILL "${fault_pid}" >/dev/null 2>&1 || true
      printf 'fault-crash runtime=%s machine=%s atMs=%s monotonicMs=%s\n' "${runtime_identity}" "${index}" "$(date +%s%3N)" "$(fault_monotonic_ms)" >> "${workspace}/fault-events.log"
   done
   [[ "${duration_ms}" -ne 0 ]] || return 0
   sleep_milliseconds "${duration_ms}"

   local ready=0
   for _ in $(seq 1 300)
   do
      ready=1
      mapfile -t current_pids < "${runtime_path}"
      for index in "${parsed[@]}"
      do
         if [[ "${current_pids[$((index - 1))]:-}" == "${machine_pids[$((index - 1))]}" ]] || ! kill -0 "${current_pids[$((index - 1))]:-0}" >/dev/null 2>&1
         then
            ready=0
         fi
      done
      [[ "${ready}" -eq 0 ]] || return 0
      sleep 0.1
   done
   return 1
}

# Asks the workspace's supervisor to end one fake machine and waits for it.
# The supervisor owns the machine's resources and would otherwise start the
# machine again. A receipt from an earlier request answers a repeated one.
remove_datacenter_machine()
{
   [[ "$#" -eq 3 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" index="$2" uuid="$3"
   valid_workspace "${workspace}" || return 2
   [[ "${index}" =~ ^[1-9][0-9]{0,2}$ && "${uuid}" =~ ^0x[0-9a-f]{1,32}$ ]] || return 2
   local request="${workspace}/remove-machine-${index}"
   local receipt="${workspace}/removed-machine-${index}"
   local refusal="${workspace}/remove-machine-failure-${index}"
   local provider_pid="" asked=0
   for _ in $(seq 1 900)
   do
      if [[ -r "${receipt}" ]]
      then
         [[ "$(<"${receipt}")" == "${uuid}" ]] && return 0
         echo "another machine held slot ${index}" >&2
         return 1
      fi
      provider_pid="$(<"${workspace}/virtual-datacenter.pid")" || return 1
      provider_process "${provider_pid}" "${workspace}" || { echo "the virtual datacenter is not running" >&2; return 1; }
      if [[ "${asked}" -eq 0 ]]
      then
         rm -f -- "${refusal:?}" || return 1
         printf '%s\n' "${uuid}" > "${request}.$$.tmp" || return 1
         mv -f "${request}.$$.tmp" "${request}" || return 1
         asked=1
      elif [[ -r "${refusal}" ]]
      then
         echo "removal of machine ${index} $(<"${refusal}")" >&2
         return 1
      fi
      sleep 0.1
   done
   echo "timed out waiting for the removal of machine ${index}" >&2
   return 1
}

fault_management_endpoint()
{
   [[ "$#" -eq 4 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" address="$2" port="$3" duration_ms="$4"
   local provider_pid runtime parent_edge caller_netns lock_fd
   valid_workspace "${workspace}" || return 2
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" == apple-container && -n "${PRODIGY_DEV_APPLE_CONTAINER_ID:-}" &&
      "$(uname -r)" == *-appledev && "$(systemd-detect-virt --container)" == container-other ]] || return 2
   [[ -f "${workspace}/virtual-datacenter.pid" && ! -L "${workspace}/virtual-datacenter.pid" ]] || return 1
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   runtime="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   caller_netns="$(readlink /proc/self/ns/net)" || return 1
   [[ "$(readlink "/proc/${provider_pid}/ns/net")" == "${caller_netns}" ]] || return 1
   parent_edge="$({ declare -f vdc_interface_suffix vdc_boundary_pair_owned vdc_resolve_owned_boundary
      printf '%s\n' 'set -euo pipefail' 'vdc_resolve_owned_boundary "$1" host_edge parent_edge' 'printf "%s\n" "${parent_edge}"'; } |
      nsenter -t "${provider_pid}" -m -- bash -s -- "${runtime}")" || return 1
   [[ "${parent_edge}" =~ ^vdp[0-9]{0,8}$ ]] || return 1
   command -v nft >/dev/null || return 1
   exec {lock_fd}>"${workspace}/virtual-datacenter.management-endpoint-fault.lock"
   flock -n "${lock_fd}" || return 1
   nsenter -t "${provider_pid}" -m -- ip netns exec "pvd-p-${runtime}" \
      python3 - "${workspace}" "${runtime}" "${parent_edge}" "${caller_netns}" "${address}" "${port}" "${duration_ms}" <<'ENDPOINT_FAULT'
import ipaddress
import os
import signal
import subprocess
import sys
import time

workspace, runtime, edge, caller_netns, address, port, duration = sys.argv[1:]
ip = ipaddress.IPv6Address(address)
port, duration = int(port), int(duration)
if (os.readlink('/proc/self/ns/net') == caller_netns
        or ip not in ipaddress.IPv6Network('2602:fac0:0:12ab:34cd::/88')
        or not 1 <= port <= 65535 or not 1 <= duration <= 60000):
    raise SystemExit('management endpoint fault requires the owned synthetic IPv6 ingress')

# The table is private to this invocation and the parent namespace. The
# kernel expires its only match even if the provider is killed before cleanup.
table = f'prodigy_management_fault_{os.getpid()}'
ttl = duration + 5000
rules = f'''create table ip6 {table} {{
    set active {{ type ipv6_addr; flags timeout; elements = {{ {ip} timeout {ttl}ms }}; }}
    chain ingress {{
        type filter hook prerouting priority -150; policy accept;
        iifname "{edge}" ip6 daddr @active tcp dport {port} counter drop
    }}
}}
'''
signals = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)

def interrupted(signum, frame):
    raise SystemExit(128 + signum)

def boottime_ms():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000

def receipt(state, monotonic_ms):
    with open(f'{workspace}/fault-events.log', 'a') as events:
        print(f'fault-management-endpoint runtime={runtime} endpoint=[{ip}]:{port} state={state} '
              f'atMs={time.time_ns() // 1_000_000} monotonicMs={monotonic_ms}', file=events)

for signum in signals:
    signal.signal(signum, interrupted)
installed = False
try:
    signal.pthread_sigmask(signal.SIG_BLOCK, signals)
    earliest_expiry = boottime_ms() + ttl
    subprocess.run(['nft', '-f', '-'], input=rules, text=True, check=True)
    installed = True
    receipt('down', boottime_ms())
    signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
    time.sleep(duration / 1000)
finally:
    if installed:
        signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        # Never include time after either deletion or kernel expiry in the
        # guaranteed outage interval.
        up_at = min(boottime_ms(), earliest_expiry)
        subprocess.run(['nft', 'delete', 'table', 'ip6', table], check=True)
        receipt('up', up_at)
ENDPOINT_FAULT
}

arm_worker_exec_fault()
{
   [[ "$#" -eq 8 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" index="$2" cluster_uuid="$3" worker_uuid="$4" operation_uuid="$5" source_sha="$6" target_sha="$7" mode="$8"
   valid_workspace "${workspace}" || return 2
   [[ "${index}" =~ ^[1-9][0-9]*$ && "${cluster_uuid}" =~ ^0x[0-9a-f]+$ && "${worker_uuid}" =~ ^0x[0-9a-f]+$ &&
      "${operation_uuid}" =~ ^0x[0-9a-f]+$ && "${source_sha}" =~ ^[0-9a-f]{64}$ && "${target_sha}" =~ ^[0-9a-f]{64}$ &&
      "${source_sha}" != "${target_sha}" && ( "${mode}" == late-revocation || "${mode}" == target-exec-failed ) ]] || return 2
   local runtime_path="${workspace}/virtual-datacenter.runtime" provider_pid="" marker="${workspace}/worker-exec-fault-${index}"
   [[ -r "${workspace}/virtual-datacenter.pid" && -r "${runtime_path}" && ! -e "${marker}" && ! -L "${marker}" ]] || return 1
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   local -a machine_pids=()
   mapfile -t machine_pids < "${runtime_path}"
   [[ "${index}" -le "${#machine_pids[@]}" && "${machine_pids[$((index - 1))]}" =~ ^[0-9]+$ ]] || return 1
   # The provider is the sole external mutator.  The no-clobber link makes an
   # already armed or stale descriptor a hard failure rather than a wildcard.
   local temporary="${marker}.$$.tmp"
   (umask 077; printf 'v1|%s|%s|%s|%s|%s|%s|%s\n' "${mode}" "${cluster_uuid}" "${worker_uuid}" "${index}" "${operation_uuid}" "${source_sha}" "${target_sha}" > "${temporary}") || return 1
   ln "${temporary}" "${marker}" 2>/dev/null || { rm -f -- "${temporary}"; return 1; }
   rm -f -- "${temporary}"
   printf 'worker-exec-fault armed=1 machine=%s mode=%s operation=%s source=%s target=%s\n' "${index}" "${mode}" "${operation_uuid}" "${source_sha}" "${target_sha}"
}

# A bounded post-exec bundle digest mismatch.  While a machine's descriptor is
# armed and that machine runs the named target, its Neuron registers with the
# source digest.  The provider removes every descriptor it armed when the
# duration ends or the operation fails; a cleared Neuron re-registers itself.
post_exec_digest_fault_armed=()
post_exec_digest_fault_clear()
{
   local marker=""
   for marker in "${post_exec_digest_fault_armed[@]}"
   do
      rm -f -- "${marker}"
   done
   post_exec_digest_fault_armed=()
}

post_exec_digest_fault()
{
   [[ "$#" -eq 6 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" indices="$2" cluster_uuid="$3" source_sha="$4" target_sha="$5" duration_ms="$6"
   valid_workspace "${workspace}" || return 2
   [[ "${cluster_uuid}" =~ ^0x[0-9a-f]+$ && "${source_sha}" =~ ^[0-9a-f]{64}$ && "${target_sha}" =~ ^[0-9a-f]{64}$ &&
      "${source_sha}" != "${target_sha}" && "${duration_ms}" =~ ^[1-9][0-9]*$ && "${duration_ms}" -le 3600000 ]] || return 2
   local runtime_path="${workspace}/virtual-datacenter.runtime" provider_pid=""
   [[ -r "${workspace}/virtual-datacenter.pid" && -r "${runtime_path}" ]] || return 1
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   local -a machine_pids=() parsed=()
   mapfile -t machine_pids < "${runtime_path}"
   validate_machine_indices "${indices}" "${#machine_pids[@]}" || return 2
   IFS=, read -r -a parsed <<< "${indices}"
   trap 'post_exec_digest_fault_clear; exit 1' INT TERM
   local index="" marker="" temporary=""
   for index in "${parsed[@]}"
   do
      marker="${workspace}/post-exec-digest-fault-${index}"
      temporary="${marker}.$$.tmp"
      (umask 077; printf 'v1|post-exec-digest-mismatch|%s|%s|%s|%s\n' "${cluster_uuid}" "${index}" "${source_sha}" "${target_sha}" > "${temporary}") ||
         { rm -f -- "${temporary}"; post_exec_digest_fault_clear; return 1; }
      # No clobber: an already armed or stale descriptor is a hard failure.
      ln "${temporary}" "${marker}" 2>/dev/null || { rm -f -- "${temporary}"; post_exec_digest_fault_clear; return 1; }
      rm -f -- "${temporary}"
      post_exec_digest_fault_armed+=("${marker}")
   done
   printf 'post-exec-digest-fault armed=1 machines=%s source=%s target=%s\n' "${indices}" "${source_sha}" "${target_sha}"
   sleep "$((duration_ms / 1000)).$(printf '%03d' "$((duration_ms % 1000))")"
   post_exec_digest_fault_clear
   trap - INT TERM
   printf 'post-exec-digest-fault cleared=1 machines=%s\n' "${indices}"
}

# One or two selected fake-public listeners keep their peer addresses in both
# directions.  The scalar form remains accepted for existing callers.
# This runs in the retained provider's mount namespace, including its netns handles.
public_ingress_policy()
{
   [[ "$#" -eq 4 || "$#" -eq 6 || ( "$#" -eq 7 && ( -z "$7" || "$7" == cleanup || "$7" == inverse ) ) ]] || return 2
   local workspace="$1" runtime="$2" previous="$3" selected="$4"
   local previous_bindings="${5:-}" selected_bindings="${6:-}"
   local host_edge="" parent_edge=""
   vdc_resolve_owned_boundary "${runtime}" host_edge parent_edge || return 1
   python3 - "${workspace}" "${runtime}" "${previous}" "${selected}" "${host_edge}" "${parent_edge}" "${previous_bindings}" "${selected_bindings}" "${7:-}" "${public_ingress_mtu}" <<'PUBLIC_INGRESS_POLICY'
import ipaddress, json, os, pathlib, shlex, subprocess, sys, tempfile
workspace, runtime, previous, selected, edge, parent_edge, previous_routes, selected_routes, mode, expected_mtu = sys.argv[1:]
parent = 'pvd-p-' + runtime
prefix = ['ip', 'netns', 'exec', parent]
tag = 'prodigy-public-ingress-' + runtime
receipt = pathlib.Path(workspace) / 'virtual-datacenter.public-ingress-source'
def require(condition, message):
    if not condition: raise RuntimeError(message)
def run(*args, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=6)
    if result.returncode: raise RuntimeError(f'{shlex.join(args)} failed: {result.stderr.strip()}')
    return result.stdout
def load(*args): return json.loads(run(*args))
def addresses(value):
    if not value: return []
    result = value.split(',')
    require(1 <= len(result) <= 2 and len(set(result)) == len(result), 'invalid selected listener list')
    numeric = []
    for address in result:
        require(str(ipaddress.IPv4Address(address)) == address and address.startswith('198.18.') and 0 < int(address.split('.')[-1]) < 255, 'invalid selected listener')
        numeric.append(int(ipaddress.IPv4Address(address)))
    require(numeric == sorted(numeric), 'selected listener list is not canonical')
    return result
def bindings(value):
    if not value: return {}
    result = {}
    listeners = []
    for field in value.split(','):
        destination, gateway = field.split('=')
        address, length = destination.split('/')
        require(length == '32' and destination not in result and str(ipaddress.IPv4Address(gateway)) == gateway,
                'invalid ingress route binding')
        listeners.append(address)
        result[destination] = gateway
    addresses(','.join(listeners))
    return result
# A binding names its machine by the address that the machine was made with.
# faultTestCluster renumber gives the machine another one, in the same place of
# the counterpart subnet, and the routes follow that one.
def machine_of(gateway):
    return f'pvd-m{(int(ipaddress.IPv4Address(gateway)) & 255) - 9}-{runtime}'
def present(routes):
    result = {}
    for destination, gateway in routes.items():
        if os.path.exists('/run/netns/' + machine_of(gateway)):
            links = load('ip', 'netns', 'exec', machine_of(gateway), 'ip', '-j', '-4', 'addr', 'show', 'dev', 'bond0')
            held = {row.get('local') for link in links for row in link.get('addr_info', [])}
            counterpart = str(ipaddress.IPv4Address(int(ipaddress.IPv4Address(gateway)) ^ 1 << 16))
            if gateway not in held and counterpart in held: gateway = counterpart
        result[destination] = gateway
    return result
def receipt_text(source, routes):
    return source + '\n' + (routes + '\n' if routes else '')
def read_receipt():
    require(not receipt.is_symlink(), 'policy receipt is a symlink')
    return receipt.read_text() if receipt.exists() else None
stored_receipt = read_receipt()
prior_receipt = stored_receipt
pending_inverse = stored_receipt is not None and stored_receipt.startswith('pending-inverse\n')
pending = pending_inverse or (stored_receipt is not None and stored_receipt.startswith('pending\n'))
interrupted_source, interrupted_routes = '', ''
if pending:
    lines = stored_receipt.splitlines()
    require(len(lines) == 6 and lines[1] in ('present', 'absent'), 'invalid pending ingress receipt')
    saved_source, saved_routes, interrupted_source, interrupted_routes = lines[2:]
    require(lines[1] == 'present' or (not saved_source and not saved_routes), 'invalid pending prior ingress receipt')
    prior_receipt = receipt_text(saved_source, saved_routes) if lines[1] == 'present' else None
    if pending_inverse:
        # The destination of a failed inverse is the registry's committed
        # policy. Recover it, even if the next request selects another policy.
        if mode == 'cleanup' or (mode == 'inverse' and
                (previous, previous_routes, selected, selected_routes) == tuple(lines[2:])):
            previous, previous_routes = interrupted_source, interrupted_routes
        require((previous, previous_routes) == (interrupted_source, interrupted_routes),
                'pending ingress inverse must match the committed registry policy')
        prior_receipt = receipt_text(previous, previous_routes)
        interrupted_source, interrupted_routes = saved_source, saved_routes
    elif mode == 'cleanup':
        previous, previous_routes = saved_source, saved_routes
    else:
        require((previous, previous_routes, selected, selected_routes) == tuple(lines[2:]),
                'retry must match the exact pending ingress receipt')
elif mode == 'cleanup' and prior_receipt is not None:
    lines = prior_receipt.splitlines()
    require(len(lines) in (1, 2), 'invalid committed ingress receipt')
    previous = lines[0]
    previous_routes = lines[1] if len(lines) == 2 else ''
previous_addresses, selected_addresses = addresses(previous), addresses(selected)
old_routes, new_routes = present(bindings(previous_routes)), present(bindings(selected_routes))
interrupted_addresses, interrupted = addresses(interrupted_source), present(bindings(interrupted_routes))
expected_receipt = receipt_text(previous, previous_routes)
target_receipt = receipt_text(selected, selected_routes)
require(runtime.isdigit() and int(runtime) > 1, 'invalid runtime identity')
already_applied = not pending and prior_receipt == target_receipt
require(already_applied or prior_receipt == expected_receipt or
        (prior_receipt is None and not previous and not previous_routes), 'persisted provider policy differs')
# Prove that the selected interfaces are the retained VDC's veth pair.
host = load('ip', '-d', '-j', 'link', 'show', 'dev', edge)[0]
peer = load(*prefix, 'ip', '-d', '-j', 'link', 'show', 'dev', parent_edge)[0]
require(host['linkinfo']['info_kind'] == peer['linkinfo']['info_kind'] == 'veth' and host['ifindex'] == peer['link_index'] and host['link_index'] == peer['ifindex'], 'boundary veth ownership differs')
require(os.stat('/proc/self/ns/net').st_ino != os.stat('/run/netns/' + parent).st_ino, 'parent namespace is not isolated')
pinned = load('bpftool', '-j', 'prog', 'show', 'pinned', str(pathlib.Path(workspace)/'boundary-bpffs/programs/fake_nat_eg'))
if isinstance(pinned, list): pinned = pinned[0]
filters = load(*prefix, 'tc', '-j', 'filter', 'show', 'dev', parent_edge, 'egress')
require(any(f.get('kind') == 'bpf' and int(f.get('pref', 0)) > 100 and f.get('options', {}).get('prog', {}).get('id', f.get('options', {}).get('id')) == pinned['id'] and f.get('options', {}).get('direct-action') is True for f in filters), f'owned boundary NAT filter differs: expected id={pinned["id"]}, observed={filters}')
base = ['iptables', '-w', '5', '-t', 'nat']
generic = ['!', '-s', '172.31.0.0/30', '-d', '198.18.0.0/16', '-o', edge, '-j', 'SNAT', '--to-source', '172.31.0.1']
run(*base, '-C', 'POSTROUTING', *generic)
def rule(address, protocol):
    return ['!', '-s', '172.31.0.0/30', '-d', address+'/32', '-o', edge, '-p', protocol, '-m', protocol, '--dport', '443', '-m', 'comment', '--comment', tag, '-j', 'ACCEPT']
def nat_matches(addresses, nat):
    owned = [line for line in nat if tag in line]
    expected = [['-A', 'POSTROUTING', *rule(address, p)] for address in addresses for p in ('tcp', 'udp')]
    if sorted(owned) != sorted(expected): return False
    if addresses:
        generic_index = next(i for i, line in enumerate(nat) if line == ['-A', 'POSTROUTING', *generic])
        return all(nat.index(line) < generic_index for line in owned)
    return True
def nat_rows():
    return [shlex.split(line) for line in run(*base, '-S', 'POSTROUTING').splitlines()]
def audit(addresses):
    require(nat_matches(addresses, nat_rows()), 'owned ingress NAT rules differ')
    expected_pairs = {(address, protocol) for address in addresses for protocol in ('tcp', 'udp')}
    require(set(tc_rows()) == expected_pairs, 'reply filter address/protocol coverage differs')
def tc_rows():
    rows = load(*prefix, 'tc', '-j', 'filter', 'show', 'dev', parent_edge, 'egress', 'pref', '100')
    result = {}
    for row in rows:
        require(row.get('kind') == 'flower' and row.get('protocol') == 'ip', 'reply filter owner differs')
        opt = row.get('options', {})
        if 'handle' not in opt:
            continue
        keys = opt.get('keys', {})
        handle = int(str(opt['handle']), 0)
        selector = ipaddress.IPv4Interface(keys['src_ip'])
        address = str(selector.ip)
        protocol = keys.get('ip_proto')
        require(1 <= handle <= 8 and selector.network.prefixlen == 32 and addresses(address)
                and protocol in ('tcp', 'udp') and int(keys.get('src_port', 0)) == 443
                and set(keys) <= {'eth_type', 'ip_proto', 'src_ip', 'src_port'}, 'reply filter selector differs')
        actions = opt.get('actions', [])
        require(len(actions) == 1 and actions[0].get('kind') == 'gact'
                and actions[0].get('control_action', {}).get('type') == 'pass', 'reply filter action differs')
        require((address, protocol) not in result and handle not in result.values(), 'reply filter identity overlaps')
        result[(address, protocol)] = handle
    return result
def tc_set(addresses, prune=False):
    if not addresses:
        # Preflight has proved that this preference belongs exclusively to us.
        if load(*prefix, 'tc', '-j', 'filter', 'show', 'dev', parent_edge, 'egress', 'pref', '100'):
            run(*prefix, 'tc', 'filter', 'del', 'dev', parent_edge, 'egress', 'pref', '100')
    else:
        current = tc_rows()
        used = set(current.values())
        desired = [(address, protocol) for address in addresses for protocol in ('tcp', 'udp')]
        for address, protocol in desired:
            if (address, protocol) in current:
                continue
            # Old and new selections can contain two different addresses each.
            handle = next((candidate for candidate in range(1, 9) if candidate not in used), None)
            require(handle is not None, 'reply filter handles are exhausted')
            used.add(handle)
            run(*prefix, 'tc', 'filter', 'replace', 'dev', parent_edge, 'egress', 'protocol', 'ip', 'pref', '100', 'handle', str(handle), 'flower', 'skip_hw', 'src_ip', address+'/32', 'ip_proto', protocol, 'src_port', '443', 'action', 'pass')
        if prune:
            for (address, protocol), handle in tc_rows().items():
                if (address, protocol) not in desired:
                    run(*prefix, 'tc', 'filter', 'del', 'dev', parent_edge, 'egress', 'protocol', 'ip', 'pref', '100', 'handle', str(handle), 'flower')
def nat_set(old, new):
    lines = ['*nat']
    lines += [' '.join(['-D', 'POSTROUTING', *rule(address, p)]) for address in old for p in ('tcp', 'udp')]
    lines += [' '.join(['-I', 'POSTROUTING', '1', *rule(address, p)]) for address in new for p in ('udp', 'tcp')]
    run('iptables-restore', '--wait', '5', '--noflush', data='\n'.join(lines + ['COMMIT', '']))

# Only this operation's /32s carry this protocol in the VDC main table.
# An existing automatic or foreign route at the same destination is a conflict.
route = [*prefix, 'ip', '-4', '-N']
protocol = '242'
destinations = list(dict.fromkeys([*old_routes, *new_routes, *interrupted]))
def subnet_of(address):
    return ipaddress.IPv4Network((address, 24), strict=False)
def source_of(gateway):
    return str(subnet_of(gateway).network_address + 1)
def route_mtu(row):
    metrics = row.get('metrics', {})
    if isinstance(metrics, dict): metrics = [metrics]
    values = [metric['mtu'] for metric in metrics if 'mtu' in metric]
    if 'mtu' in row: values.append(row['mtu'])
    require(len(set(values)) <= 1, 'conflicting route MTU readback')
    return values[0] if values else None
if destinations:
    fallback = load(*route, '-j', 'route', 'show', 'table', 'main', 'exact', '198.18.0.0/16')
    require(len(fallback) == 1 and fallback[0].get('dev') == 'vdcbr0' and
            'gateway' in fallback[0] and 'prefsrc' in fallback[0], 'ingress fallback route differs')
    source = ipaddress.IPv4Address(fallback[0]['prefsrc'])
    network = subnet_of(source)
    counterpart = subnet_of(int(network.network_address) ^ 1 << 16)
    # The first machine takes the fallback until it is removed, then another one.
    require(source == network.network_address + 1 and
            10 <= int(ipaddress.IPv4Address(fallback[0]['gateway'])) - int(network.network_address) <= 254,
            'ingress fallback subnet differs')
    mtu = route_mtu(fallback[0])
    require(mtu == int(expected_mtu), 'ingress fallback route MTU differs')
    for gateway in set(old_routes.values()) | set(new_routes.values()) | set(interrupted.values()):
        require(subnet_of(gateway) in (network, counterpart) and
                10 <= int(ipaddress.IPv4Address(gateway)) - int(subnet_of(gateway).network_address) <= 254,
                'ingress next hop is outside the owned VDC')
    for gateway in set(new_routes.values()):
        index = int(ipaddress.IPv4Address(gateway)) - int(subnet_of(gateway).network_address) - 9
        child = machine_of(gateway)
        child_links = load('ip', 'netns', 'exec', child, 'ip', '-j', '-4', 'addr', 'show', 'dev', 'bond0')
        parent_links = load(*prefix, 'ip', '-j', 'link', 'show', 'dev', 'vp'+str(index))
        require(len(child_links) == 1 and len(parent_links) == 1 and parent_links[0].get('master') == 'vdcbr0' and
                child_links[0].get('link_index') == parent_links[0].get('ifindex') and
                parent_links[0].get('link_index') == child_links[0].get('ifindex') and
                any(row.get('local') == gateway and row.get('prefixlen') == 24
                    for row in child_links[0].get('addr_info', [])),
                f'ingress next hop {gateway} differs from its VDC machine link')
def current_route(destination):
    rows = load(*route, '-j', 'route', 'show', 'table', 'main', 'exact', destination)
    if not rows: return None
    row = rows[0]
    require(len(rows) == 1 and row.get('dev') == 'vdcbr0' and str(row.get('protocol')) == protocol and
            'gateway' in row and row.get('prefsrc') == source_of(row['gateway']) and route_mtu(row) == mtu and
            not row.get('multipath') and row.get('metric', 0) == 0,
            f'foreign or conflicting ingress route for {destination}')
    return row['gateway']
def audit_routes(expected):
    for destination in destinations:
        gateway = expected.get(destination)
        require(current_route(destination) == gateway, f'ingress route readback differs for {destination}')
        if gateway:
            rows = load(*route, '-j', 'route', 'get', destination.split('/')[0])
            require(len(rows) == 1 and rows[0].get('dev') == 'vdcbr0' and rows[0].get('gateway') == gateway,
                    f'ingress forwarding lookup differs for {destination}')
def set_route(destination, current, desired):
    if current == desired: return
    if desired is None:
        run(*route, 'route', 'del', destination, 'table', 'main', 'proto', protocol, 'via', current, 'dev', 'vdcbr0')
    else:
        run(*route, 'route', 'replace' if current else 'add', destination, 'table', 'main', 'proto', protocol,
            'via', desired, 'dev', 'vdcbr0', 'src', source_of(desired), 'mtu', str(mtu))
def fsync_receipt_directory():
    fd = os.open(receipt.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def publish(value):
    temporary = None
    try:
        if value is None:
            receipt.unlink()
        else:
            with tempfile.NamedTemporaryFile(mode='w', dir=receipt.parent, prefix=receipt.name+'.', delete=False) as out:
                temporary = pathlib.Path(out.name)
                out.write(value)
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, receipt)
        fsync_receipt_directory()
    finally:
        if temporary is not None: temporary.unlink(missing_ok=True)
def report():
    print(f'PUBLIC_INGRESS_SOURCE runtimeIdentity={runtime} ipv4={selected} tcp443={int(bool(selected_addresses))} udp443={int(bool(selected_addresses))} bindings={selected_routes}')
def restore_prior(target_addresses, target_routes):
    errors = []
    for destination in reversed(destinations):
        try:
            current = current_route(destination)
            require(current in (old_routes.get(destination), target_routes.get(destination)),
                    f'ingress route changed during rollback for {destination}')
            set_route(destination, current, old_routes.get(destination))
        except Exception as error:
            errors.append(str(error))
    try:
        nat = nat_rows()
        was_previous = nat_matches(previous_addresses, nat)
        require(was_previous or nat_matches(target_addresses, nat), 'ingress NAT changed during rollback')
        allowed_replies = {(address, protocol) for address in previous_addresses + target_addresses
                           for protocol in ('tcp', 'udp')}
        require(set(tc_rows()) <= allowed_replies, 'ingress reply filters changed during rollback')
        if previous_addresses: tc_set(previous_addresses)
        if not was_previous: nat_set(target_addresses, previous_addresses)
        if previous_addresses: tc_set(previous_addresses, prune=True)
        else: tc_set([])
        audit(previous_addresses)
        audit_routes(old_routes)
    except Exception as error:
        errors.append(str(error))
    require(not errors, f'ingress rollback incomplete: {errors}')
    if read_receipt() != prior_receipt: publish(prior_receipt)
if pending:
    restore_prior(interrupted_addresses, interrupted)
if already_applied:
    audit(selected_addresses)
    audit_routes(new_routes)
    fsync_receipt_directory()
    report()
    sys.exit(0)
audit(previous_addresses)
audit_routes(old_routes)
if previous_addresses == selected_addresses and old_routes == new_routes:
    report()
    sys.exit(0)

pending_receipt = '\n'.join(('pending-inverse' if mode == 'inverse' else 'pending',
                              'absent' if prior_receipt is None else 'present',
                              previous, previous_routes, selected, selected_routes, ''))
try:
    # Persist the exact inverse before either route or the source policy can change.
    publish(pending_receipt)
    # Prepare replies before admitting preserved ingress; restore SNAT before
    # removing reply exceptions. Each NAT pair commits as one table transaction.
    for destination, gateway in new_routes.items():
        set_route(destination, old_routes.get(destination), gateway)
    if previous_addresses != selected_addresses:
        if selected_addresses: tc_set(selected_addresses)
        nat_set(previous_addresses, selected_addresses)
        if selected_addresses: tc_set(selected_addresses, prune=True)
        else: tc_set([])
    for destination in old_routes:
        if destination in new_routes: continue
        set_route(destination, old_routes[destination], None)
    audit(selected_addresses)
    audit_routes(new_routes)
    publish(target_receipt)
except BaseException as failure:
    if mode == 'inverse' and read_receipt() == pending_receipt:
        # Keep custody of the already-committed target for the next invocation.
        raise RuntimeError(f'{failure}; committed ingress policy inverse remains pending') from failure
    try:
        restore_prior(selected_addresses, new_routes)
    except Exception as error:
        raise RuntimeError(f'{failure}; ingress rollback failed: {error}') from failure
    raise
report()
PUBLIC_INGRESS_POLICY
}

# C++ supplies one validated canonical listener list; the provider binds the operation to
# the retained supervisor, its mount namespace, and its fake-boundary veth pair.
configure_public_ingress_source()
{
   [[ ( "$#" -eq 3 || "$#" -eq 5 || ( "$#" -eq 6 && ( "$6" == cleanup || "$6" == inverse ) ) ) && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" previous="$2" selected="$3" provider_pid="" runtime="" lock_fd=""
   local previous_bindings="${4:-}" selected_bindings="${5:-}"
   valid_workspace "${workspace}" || return 2
   [[ -f "${workspace}/virtual-datacenter.pid" && ! -L "${workspace}/virtual-datacenter.pid" ]] || return 1
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   runtime="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   local -a arguments=()
   mapfile -d '' -t arguments < "/proc/${provider_pid}/cmdline"
   local offset=3
   [[ "${arguments[2]}" != --serve-adopt ]] || offset=5
   [[ "${arguments[$((offset + 4))]}" == 1 && "$(stat -Lc %i /proc/self/ns/net)" == "$(stat -Lc %i "/proc/${provider_pid}/ns/net")" ]] || return 1
   # Serialize just this policy. The lifecycle owner already holds its own lock
   # during stop, so this is deliberately separate from the workspace stop lock.
   exec {lock_fd}>"${workspace}/virtual-datacenter.public-ingress-source.lock"
   flock -n "${lock_fd}" || { exec {lock_fd}>&-; return 1; }
   local status=0
   { declare -p public_ingress_mtu; declare -f vdc_interface_suffix vdc_boundary_pair_owned vdc_resolve_owned_boundary public_ingress_policy; printf '\npublic_ingress_policy "$@"\n'; } |
      timeout --foreground 25s nsenter -t "${provider_pid}" -m -- bash -s -- "${workspace}" "${runtime}" "${previous}" "${selected}" "${previous_bindings}" "${selected_bindings}" "${6:-}" || status=$?
   # A caller may change the policy again from the same process.
   exec {lock_fd}>&-
   return "${status}"
}

repair_transport()
{
   [[ "$#" -eq 3 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" pass_elf="$2" expected_sha="$3" provider_pid="" runtime=""
   valid_workspace "${workspace}" || return 2
   [[ "${pass_elf}" == /* && -f "${pass_elf}" && ! -L "${pass_elf}" && "${expected_sha}" =~ ^[0-9a-f]{64}$ ]] || return 2
   [[ -r "${workspace}/virtual-datacenter.pid" && -r "${workspace}/virtual-datacenter.runtime" && -r "${workspace}/test-cluster-manifest.json" ]] || return 1
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   runtime="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   command -v bpftool >/dev/null && command -v nsenter >/dev/null && command -v sha256sum >/dev/null && command -v timeout >/dev/null || return 1
   # The retained provider is the namespace owner; a new provider invocation
   # must enter that exact mount namespace before resolving its netns handles.
   { declare -f vdc_interface_suffix vdc_boundary_pair_owned vdc_resolve_owned_boundary disable_owned_boundary_host_tx_checksum repair_machines; cat <<'VDC_REPAIR'; } | timeout --foreground 30s nsenter -t "${provider_pid}" -m -- bash -s -- "${workspace}" "${pass_elf}" "${expected_sha}" "${runtime}" "${provider_pid}"
set -Eeuo pipefail
workspace="$1"; pass_elf="$2"; expected_sha="$3"; runtime="$4"; provider_pid="$5"
[[ "$(stat -Lc %i /proc/self/ns/mnt)" == "$(stat -Lc %i "/proc/${provider_pid}/ns/mnt")" ]]
[[ "$(sha256sum "${pass_elf}" | awk '{print $1}')" == "${expected_sha}" ]]
parent="pvd-p-${runtime}"; bpffs="${workspace}/boundary-bpffs"
[[ -d /run/netns && ! -L /run/netns && -e "/run/netns/${parent}" && ! -L "/run/netns/${parent}" ]]
[[ -d "${bpffs}" && ! -L "${bpffs}" && "$(findmnt -n -o FSTYPE -T "${bpffs}")" == bpf ]]
[[ "$(ip netns exec "${parent}" stat -Lc %i /proc/self/ns/net)" == "$(stat -Lc %i "/run/netns/${parent}")" ]]
[[ "$(stat -Lc %i "/run/netns/${parent}")" != "$(stat -Lc %i "/proc/${provider_pid}/ns/net")" ]]
machines="$(repair_machines "${workspace}/virtual-datacenter.runtime" "${workspace}/test-cluster-manifest.json" "${workspace}" "${parent}" "${provider_pid}")"
indices=()
while read -r index pid; do
  indices+=("${index}")
  [[ "${pid}" =~ ^[1-9][0-9]*$ && -e "/proc/${pid}/ns/net" && -e "/run/netns/pvd-m${index}-${runtime}" ]]
  [[ "$(stat -Lc %i "/proc/${pid}/ns/net")" == "$(stat -Lc %i "/run/netns/pvd-m${index}-${runtime}")" ]]
  ip netns exec "${parent}" ip link show "vp${index}" >/dev/null
done <<< "${machines}"
pin_dir="${bpffs}/transport-peer-pass-${runtime}"
if [[ ! -e "${pin_dir}" && ! -L "${pin_dir}" ]]; then
  mkdir -m 0700 "${pin_dir}"
fi
[[ -d "${pin_dir}" && ! -L "${pin_dir}" ]]
pin="${pin_dir}/vdc_peer_pass"
if [[ ! -e "${pin}" ]]; then
  bpftool prog loadall "${pass_elf}" "${pin_dir}"
fi
[[ -r "${pin}" ]]
meta="$(bpftool -j prog show pinned "${pin}")"
program_id="$(printf '%s' "${meta}" | python3 -c 'import json,sys; p=json.load(sys.stdin); p=p[0] if isinstance(p,list) else p; assert p["name"]=="vdc_peer_pass" and p["type"]=="xdp" and not p.get("map_ids",[]) and int(p.get("bytes_xlated",0))==16; print(p["id"])')"
umask 077
raw="${workspace}/transport-peer-pass.xlated.$$.bin"
: > "${raw}"
bpftool prog dump xlated pinned "${pin}" file "${raw}"
chmod 0600 "${raw}"
[[ "$(wc -c < "${raw}")" == 16 ]] && cmp -s "${raw}" <(printf '\xb4\x00\x00\x00\x02\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00')
rm -f "${raw}"
xdp_program_id()
{
  ip netns exec "${parent}" ip -j link show dev "$1" | python3 -c 'import json,sys
x=json.load(sys.stdin)[0].get("xdp", {}); p=x.get("prog"); attached=x.get("attached", [])
if not isinstance(p, dict): print("foreign" if attached else 0)
elif len(attached)==1 and attached[0].get("mode")==1 and attached[0].get("prog", {}).get("id")==p.get("id"): print(p["id"])
else: print("foreign")'
}
for index in "${indices[@]}"; do
  dev="vp${index}"
  attached="$(xdp_program_id "${dev}")"
  [[ "${attached}" == 0 || "${attached}" == "${program_id}" ]]
done
disable_owned_boundary_host_tx_checksum "${runtime}" "${parent}"
for index in "${indices[@]}"; do
  dev="vp${index}"
  attached="$(xdp_program_id "${dev}")"
  if [[ "${attached}" == 0 ]]; then
    # No force/replace flag: an intervening or pre-existing XDP owner fails closed.
    ip netns exec "${parent}" ip link set dev "${dev}" xdpdrv pinned "${pin}"
  fi
  [[ "$(xdp_program_id "${dev}")" == "${program_id}" ]]
done
printf 'version=1 runtimeIdentity=%s parentNamespace=%s programID=%s programSHA256=%s parentVethCount=%s\n' "${runtime}" "${parent}" "${program_id}" "${expected_sha}" "${#indices[@]}" > "${workspace}/transport-peer-pass.receipt.$$.tmp"
mv -f "${workspace}/transport-peer-pass.receipt.$$.tmp" "${workspace}/transport-peer-pass.receipt"
VDC_REPAIR
}


probe_namespace_for_source()
{
   [[ "$#" -eq 2 ]] || return 2
   local workspace="$1" source_index="$2" provider_pid="" runtime_identity="" namespace=""
   valid_workspace "${workspace}" || return 2
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   namespace="pvd-p-${runtime_identity}"
   if [[ "${source_index}" != 0 ]]
   then
      local -a machine_pids=()
      mapfile -t machine_pids < "${workspace}/virtual-datacenter.runtime"
      [[ "${source_index}" =~ ^[0-9]+$ && "${source_index}" -ge 1 && "${source_index}" -le "${#machine_pids[@]}" ]] || return 2
      namespace="pvd-m${source_index}-${runtime_identity}"
   fi
   printf '%s\n' "${provider_pid}" "${namespace}"
}

probe_traffic_datacenter()
{
   [[ "$#" -eq 10 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" address="$2" port="$3" payload="$4" expected="$5" request_timeout_ms="$6" source_index="$7" clients="$8" requests_per_client="$9" interval_ms="${10}"
   [[ "${address}" =~ ^[0-9A-Fa-f:.]+$ && "${port}" =~ ^[0-9]+$ && "${port}" -ge 1 && "${port}" -le 65535 &&
      "${request_timeout_ms}" =~ ^[0-9]+$ && "${request_timeout_ms}" -ge 1 && "${request_timeout_ms}" -le 5000 &&
      "${clients}" == 4 && "${requests_per_client}" =~ ^[1-9][0-9]*$ && "${requests_per_client}" -le 15000 &&
      "${interval_ms}" =~ ^[0-9]+$ && "${interval_ms}" -le 1000 ]] || return 2
   local planned_work_ms=""
   if (( interval_ms == 0 ))
   then planned_work_ms=$(( requests_per_client * request_timeout_ms ))
   else planned_work_ms=$(( (requests_per_client - 1) * interval_ms + request_timeout_ms ))
   fi
   local client_bound_ms=$(( planned_work_ms + 100 )) # fixed common worker origin
   (( clients * requests_per_client <= 60000 && client_bound_ms <= 1201000 )) || return 2
   [[ "${#payload}" -le 4096 && "${#expected}" -le 4096 ]] || return 2
   command -v ip >/dev/null && command -v nsenter >/dev/null && command -v timeout >/dev/null && command -v python3 >/dev/null || return 1
   local probe_namespace_output=""
   probe_namespace_output="$(probe_namespace_for_source "${workspace}" "${source_index}")" || return $?
   local -a probe_namespace=()
   mapfile -t probe_namespace <<< "${probe_namespace_output}"
   [[ "${#probe_namespace[@]}" -eq 2 ]] || return 1
   local provider_pid="${probe_namespace[0]}" namespace="${probe_namespace[1]}"
   local outer_timeout_ms=$(( client_bound_ms + 10000 )) timeout_seconds=""
   printf -v timeout_seconds '%d.%03d' "$((outer_timeout_ms / 1000))" "$((outer_timeout_ms % 1000))"
   nsenter -t "${provider_pid}" -m -- ip netns exec "${namespace}" timeout --foreground "${timeout_seconds}" python3 - \
      "${address}" "${port}" "${payload}" "${expected}" "${request_timeout_ms}" "${clients}" "${requests_per_client}" "${interval_ms}" <<'PROBE_TRAFFIC'
import json, socket, sys, threading, time
address, port, payload, expected, timeout_ms, clients, per_client, interval_ms = sys.argv[1:]
port=int(port); timeout_ns=int(timeout_ms)*1_000_000; clients=int(clients); per_client=int(per_client); interval_ms=int(interval_ms); interval_ns=interval_ms*1_000_000
origin=time.monotonic_ns()+100_000_000
results=[]; output_lock=threading.Lock()
def close(sock):
    if sock is not None:
        try: sock.close()
        except OSError: pass
    return None
def worker(client):
    sock=None; connection=0; buffer=b''
    for sequence in range(per_client):
        scheduled=origin + sequence*interval_ns
        remaining=scheduled-time.monotonic_ns()
        if remaining > 0: time.sleep(remaining/1e9)
        start=time.monotonic_ns(); deadline=(scheduled+timeout_ns) if interval_ns else (start+timeout_ns); success=False; outcome='connect'
        try:
            if sock is None:
                remaining=(deadline-time.monotonic_ns())/1e9
                if remaining <= 0: raise socket.timeout()
                sock=socket.create_connection((address,port), remaining); connection+=1; buffer=b''
            while True:
                remaining=(deadline-time.monotonic_ns())/1e9
                if remaining <= 0: raise socket.timeout()
                sock.settimeout(remaining)
                sock.sendall((payload+'\n').encode())
                break
            while b'\n' not in buffer:
                if len(buffer) >= 4096:
                    outcome='response'; raise ValueError()
                remaining=(deadline-time.monotonic_ns())/1e9
                if remaining <= 0: raise socket.timeout()
                sock.settimeout(remaining)
                chunk=sock.recv(min(4096-len(buffer),4096))
                if not chunk: raise EOFError()
                buffer+=chunk
            line,buffer=buffer.split(b'\n',1)
            if line.decode(errors='replace') == expected: success=True; outcome='pong'
            else: outcome='unexpected'; sock=close(sock); buffer=b''
        except socket.timeout:
            outcome='timeout'; sock=close(sock); buffer=b''
        except EOFError:
            outcome='eof'; sock=close(sock); buffer=b''
        except ValueError:
            sock=close(sock); buffer=b''
        except OSError:
            outcome='connect' if sock is None else 'write'; sock=close(sock); buffer=b''
        end=time.monotonic_ns()
        item={'type':'request','client':client,'sequence':sequence,'scheduledNs':scheduled,'startNs':start,'endNs':end,
              'latencyNs':end-start,'success':success,'outcome':outcome,'connection':connection}
        with output_lock:
            results.append(item)
            print(json.dumps(item,separators=(',',':')), flush=True)
    close(sock)
threads=[threading.Thread(target=worker,args=(client,)) for client in range(clients)]
for thread in threads: thread.start()
for thread in threads: thread.join()
successes=sum(item['success'] for item in results)
print(json.dumps({'type':'summary','summary':True,'clients':clients,'requestsPerClient':per_client,'attempts':len(results),
                  'successes':successes,'failures':len(results)-successes,'intervalMs':interval_ms},separators=(',',':')), flush=True)
sys.exit(0 if len(results)==clients*per_client and successes==len(results) else 1)
PROBE_TRAFFIC
}


probe_datacenter()
{
   [[ "$#" -eq 7 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1"
   local address="$2"
   local port="$3"
   local payload="$4"
   local expected="$5"
   local timeout_ms="$6"
   local source_index="$7"
   valid_workspace "${workspace}" || return 2
   [[ "${address}" =~ ^[0-9A-Fa-f:.]+$ && "${port}" =~ ^[0-9]+$ && "${port}" -ge 1 && "${port}" -le 65535 ]] || return 2
   [[ "${#payload}" -le 4096 && "${#expected}" -le 4096 && "${timeout_ms}" =~ ^[0-9]+$ && "${timeout_ms}" -ge 1 && "${timeout_ms}" -le 60000 ]] || return 2

   local provider_pid=""
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   command -v ip >/dev/null
   command -v nsenter >/dev/null
   command -v timeout >/dev/null
   local runtime_identity=""
   runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   local namespace="pvd-p-${runtime_identity}"
   if [[ "${source_index}" != "0" ]]
   then
      local -a machine_pids=()
      mapfile -t machine_pids < "${workspace}/virtual-datacenter.runtime"
      [[ "${source_index}" =~ ^[0-9]+$ && "${source_index}" -ge 1 && "${source_index}" -le "${#machine_pids[@]}" ]] || return 2
      namespace="pvd-m${source_index}-${runtime_identity}"
   fi
   local timeout_seconds=""
   printf -v timeout_seconds '%d.%03d' "$((timeout_ms / 1000))" "$((timeout_ms % 1000))"
   nsenter -t "${provider_pid}" -m -- ip netns exec "${namespace}" timeout "${timeout_seconds}" bash -c '
      exec 3<>"/dev/tcp/$1/$2" || exit 1
      printf "%s\n" "$3" >&3 || exit 1
      [[ -n "$4" ]] || exit 0
      response=""
      IFS= read -r response <&3
      if [[ "$4" == contains:* ]]
      then
         required="${4#contains:}"
         IFS="|" read -r -a tokens <<< "${required}"
         for token in "${tokens[@]}"
         do
            [[ -n "${token}" && "${response}" == *"${token}"* ]] || exit 1
         done
      else
         [[ "${response}" == "$4" ]]
      fi
   ' _ "${address}" "${port}" "${payload}" "${expected}"
}


pair_workspace_lifecycle_lock_path()
{
   local digest
   digest="$(printf '%s' "$1" | sha256sum | awk '{print $1}')" || return 1
   [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
   printf '/run/prodigy-vdc-workspace-%s.lock\n' "$digest"
}

pair_lock_workspace()
{
   local workspace="$1" variable="$2" path fd
   path="$(pair_workspace_lifecycle_lock_path "$workspace")" || return 1
   exec {fd}>"$path" || return 1
   flock -n "$fd" || { eval "exec ${fd}>&-"; return 1; }
   printf -v "$variable" '%s' "$fd"
}

pair_unlock_workspace()
{
   local fd="$1"
   [[ "$fd" =~ ^[0-9]+$ ]] || return 1
   flock -u "$fd" || return 1
   eval "exec ${fd}>&-"
}

pair_workspace_fence_path()
{
   printf '%s/virtual-datacenter.pair-guest-reset\n' "$1"
}

pair_regular_root_receipt()
{
   local path="$1" uid mode
   [[ -f "$path" && ! -L "$path" ]] || return 1
   uid="$(stat -Lc %u "$path")"; mode="$(stat -Lc %a "$path")"
   [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
   (( (8#$mode & 022) == 0 ))
}

pair_receipt_exact()
{
   local path="$1" expected="$2"
   pair_regular_root_receipt "$path" || return 1
   python3 - "$path" "$expected" <<'PAIR_RECEIPT_EXACT'
import pathlib,sys
assert pathlib.Path(sys.argv[1]).read_bytes() == (sys.argv[2] + '\n').encode()
PAIR_RECEIPT_EXACT
}

vdc_cleanup_receipt_text()
{
   [[ "$#" -eq 1 && "$1" =~ ^[0-9]+$ && "$1" -gt 1 ]] || return 2
   printf 'version=1\nruntimeIdentity=%s\ncleanup=complete' "$1"
}

vdc_cleanup_receipt_exact()
{
   [[ "$#" -eq 2 ]] || return 2
   local path="$1" runtime_identity="$2" expected=""
   expected="$(vdc_cleanup_receipt_text "$runtime_identity")" || return 1
   pair_receipt_exact "$path" "$expected"
}

# Removes one exact firewall rule until it is gone. iptables -C exits 1 only
# when the rule is absent; any other failure leaves the rule unproven.
vdc_remove_firewall_rule()
{
   local tool="$1" table="$2" status=0
   shift 2
   for _ in 1 2 3 4
   do
      "${tool}" -w 5 -t "${table}" -C "$@" >/dev/null 2>&1 || { status=$?; [[ "${status}" == 1 ]]; return; }
      "${tool}" -w 5 -t "${table}" -D "$@" >/dev/null 2>&1 || return 1
   done
   return 1
}

# A provider that was KILLed, or that died on its own, never ran its EXIT
# cleanup. Its private mount namespace takes its netns handles, mounts and
# loop devices with it, and stop kills its cgroup. Host state it created
# outlives it: the shared test-boundary lock, host firewall and policy rules,
# the host forwarding sysctls it raised, public-ingress rules tagged with its
# identity, and its filesystem mountpoint directory. Every rule here exists
# only while the boundary lock names this exact provider, so release them only
# under that proof and report anything left behind.
vdc_release_dead_provider_host_state()
{
   [[ "$#" -eq 4 && "$2" =~ ^[1-9][0-9]*$ ]] || return 2
   local workspace="$1" runtime="$2" lock="$3" filesystem_root="$4"
   local suffix="" host_edge="" rule="" ipv4="" ipv6="" ok=1
   local -a fields=()
   suffix="$(vdc_interface_suffix "${runtime}")" || return 1
   host_edge="vdh${suffix}"
   if [[ -d "${lock}" && ! -L "${lock}" && -f "${lock}/owner" && ! -L "${lock}/owner" &&
         "$(head -c 4096 -- "${lock}/owner")" == "runtimeIdentity=${runtime}"$'\n'"workspace=${workspace}" ]]
   then
      while IFS= read -r rule
      do
         read -r -a fields <<< "${rule//\"/}"
         [[ "${fields[0]:-}" == -A && "${fields[1]:-}" == POSTROUTING ]] || { ok=0; continue; }
         vdc_remove_firewall_rule iptables nat "${fields[@]:1}" || ok=0
      done < <(iptables -w 5 -t nat -S POSTROUTING 2>/dev/null |
         awk -v tag="prodigy-public-ingress-${runtime}" '{ for (i = 1; i < NF; ++i) { value = $(i + 1); gsub(/"/, "", value); if ($i == "--comment" && value == tag) { print; next } } }')
      vdc_remove_firewall_rule iptables filter FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT || ok=0
      vdc_remove_firewall_rule iptables filter FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || ok=0
      vdc_remove_firewall_rule iptables nat POSTROUTING ! -s 172.31.0.0/30 -d 198.18.0.0/16 -o "${host_edge}" -j SNAT --to-source 172.31.0.1 || ok=0
      vdc_remove_firewall_rule iptables nat POSTROUTING -s 172.31.0.2/32 ! -o "${host_edge}" -j MASQUERADE || ok=0
      vdc_remove_firewall_rule ip6tables filter FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT || ok=0
      vdc_remove_firewall_rule ip6tables filter FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || ok=0
      # These carry no interface identity; the lock proves they are this provider's.
      vdc_remove_firewall_rule ip6tables nat POSTROUTING -s 2602:fac0:0:12ab:34cd::/88 -j MASQUERADE || ok=0
      vdc_remove_firewall_rule ip6tables nat POSTROUTING -s fd00:31::2/128 -j MASQUERADE || ok=0
      while ip -6 rule show priority 32700 2>/dev/null | grep -F "to 2602:fac0:0:12ab:34cd::/88 lookup main" >/dev/null
      do
         ip -6 rule del priority 32700 to 2602:fac0:0:12ab:34cd::/88 lookup main >/dev/null 2>&1 || { ok=0; break; }
      done
      if [[ -r "${workspace}/virtual-datacenter.forwarding" ]]
      then
         read -r ipv4 ipv6 < "${workspace}/virtual-datacenter.forwarding" || true
         if [[ "${ipv4}" =~ ^[01]$ && "${ipv6}" =~ ^[01]$ ]]
         then
            sysctl -q -w "net.ipv4.ip_forward=${ipv4}" >/dev/null 2>&1 || ok=0
            sysctl -q -w "net.ipv6.conf.all.forwarding=${ipv6}" >/dev/null 2>&1 || ok=0
         else
            ok=0
         fi
      fi
      # The peer died with the provider's namespace; the kernel frees the
      # host end asynchronously.
      for _ in $(seq 1 50)
      do
         ip link show dev "${host_edge}" >/dev/null 2>&1 || break
         sleep 0.1
      done
      ! ip link show dev "${host_edge}" >/dev/null 2>&1 || ok=0
      if [[ "${ok}" == 1 ]]
      then
         rm -f -- "${lock}/owner" && rmdir -- "${lock}" || ok=0
      fi
   fi
   if [[ -e "${filesystem_root}" || -L "${filesystem_root}" ]]
   then
      if [[ -d "${filesystem_root}" && ! -L "${filesystem_root}" ]] && ! mountpoint -q "${filesystem_root}"
      then
         rmdir -- "${filesystem_root}" 2>/dev/null || ok=0
      else
         ok=0
      fi
   fi
   [[ "${ok}" == 1 ]]
}

pair_workspace_reset_flagged()
{
   local path
   path="$(pair_workspace_fence_path "$1")"
   # Presence itself is a one-way startup/cleanup block.  Validation belongs
   # to arm/remove/stop and a malformed marker must never look absent.
   [[ -e "$path" || -L "$path" ]]
}





stop_datacenter_locked()
{
   [[ "$#" -eq 2 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1"
   local control_socket_path="$2"
   command -v find >/dev/null
   command -v findmnt >/dev/null
   command -v flock >/dev/null
   command -v ip >/dev/null
   command -v realpath >/dev/null
   command -v seq >/dev/null
   command -v tr >/dev/null
   valid_workspace_control_pair "${workspace}" "${control_socket_path}" || return 2
   if pair_workspace_reset_flagged "${workspace}"; then
      # Guest-reset fences were armed only by the retired cross-cluster test
      # pair boundary, whose reset-only cleanup owner left with it.  Fail
      # closed instead of treating a fenced workspace as ordinary state.
      echo "workspace carries a retired test-pair guest-reset fence; remove it out of band" >&2
      return 1
   fi
   local pid_path="${workspace}/virtual-datacenter.pid"
   local cleanup_receipt_path="${workspace}/virtual-datacenter.cleanup"
   local provider_pid="" runtime_identity="" retained_cgroup_root="" retained_scope=""
   local provider_mount_namespace="" cleanup_receipt_ok=1
   [[ ! -r "${pid_path}" ]] || provider_pid="$(<"${pid_path}")"
   if [[ "${provider_pid}" =~ ^[0-9]+$ && "${provider_pid}" -gt 1 ]]
   then
      runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
      if provider_process "${provider_pid}" "${workspace}"
      then
         local provider_cgroup="$(cut -d: -f3 "/proc/${provider_pid}/cgroup")"
         provider_mount_namespace="$(stat -Lc %i "/proc/${provider_pid}/ns/mnt")" || return 1
         # A provider stopped while it still bootstraps may not have entered
         # its cgroup yet. Its published record names that cgroup once the
         # provider has stopped.
         if [[ "${provider_cgroup}" == */prodigy-vdc-${runtime_identity}/provider ]]
         then
            retained_cgroup_root="/sys/fs/cgroup${provider_cgroup%/provider}"
            valid_retained_cgroup_root "${retained_cgroup_root}" "${runtime_identity}" || return 1
         fi
      fi
   fi
   if [[ -e "${workspace}/virtual-datacenter.site-router.pid" ]]
   then
      bash "$0" --internet-leave "${workspace}" "${control_socket_path}" || return 1
   fi
   if provider_process "${provider_pid}" "${workspace}"
   then
      if [[ -s "${workspace}/virtual-datacenter.public-ingress-source" ]]; then
         configure_public_ingress_source "${workspace}" "" "" "" "" cleanup || return 1
      fi
      kill -TERM -- "-${provider_pid}"
      for _ in $(seq 1 150)
      do
         provider_process "${provider_pid}" "${workspace}" || break
         sleep 0.2
      done
      provider_process "${provider_pid}" "${workspace}" && kill -KILL -- "-${provider_pid}"
      for _ in $(seq 1 50)
      do
         provider_process "${provider_pid}" "${workspace}" || break
         sleep 0.1
      done
      provider_process "${provider_pid}" "${workspace}" && return 1
   fi
   if [[ "${provider_pid}" =~ ^[0-9]+$ && "${provider_pid}" -gt 1 ]]
   then
      # A provider publishes its PID before its cgroup record, and that record
      # before it creates the cgroup, so a stopped provider without a record
      # created no cgroup.
      if [[ -z "${retained_cgroup_root}" && -r "${workspace}/virtual-datacenter.cgroup" ]]
      then
         retained_cgroup_root="$(<"${workspace}/virtual-datacenter.cgroup")"
      fi
      if [[ -n "${retained_cgroup_root}" ]]
      then
         valid_retained_cgroup_root "${retained_cgroup_root}" "${runtime_identity}" || return 1
         retained_scope="${retained_cgroup_root%/prodigy-vdc-${runtime_identity}}"
      fi
   fi
   # A provider whose own cleanup reported failure keeps that evidence and
   # fails closed. One that left no receipt at all never finished cleanup.
   local provider_cleanup_missing=0
   if [[ -n "${runtime_identity}" ]] &&
      ! vdc_cleanup_receipt_exact "${cleanup_receipt_path}" "${runtime_identity}"
   then
      if [[ -e "${cleanup_receipt_path}" || -L "${cleanup_receipt_path}" ]]
      then
         cleanup_receipt_ok=0
      else
         provider_cleanup_missing=1
      fi
   fi
   if [[ "${provider_pid}" =~ ^[0-9]+$ && "${provider_pid}" -gt 1 ]]
   then
      local cgroup_root="${retained_cgroup_root}"
      local host_edge="" parent_edge=""
      if [[ -n "${cgroup_root}" ]]
      then
         [[ ! -w "${cgroup_root}/cgroup.kill" ]] || printf '1\n' > "${cgroup_root}/cgroup.kill"
         for _ in $(seq 1 50)
         do
            find "${cgroup_root}" -depth -type d -exec rmdir {} \; >/dev/null 2>&1 || true
            [[ -d "${cgroup_root}" ]] || break
            sleep 0.02
         done
         [[ ! -d "${cgroup_root}" ]] || cleanup_receipt_ok=0
      fi
      if vdc_resolve_owned_boundary "${runtime_identity}" host_edge parent_edge
      then
         ip link del "${host_edge}" >/dev/null 2>&1 || true
      fi
   fi
   [[ -z "${retained_scope}" ]] || restore_cgroup_scope_if_idle "${retained_scope}"
   # The provider never wrote its cleanup receipt: it was KILLed above or died
   # on its own. Release what it left on the host once nothing can still hold
   # its private mount namespace.
   if [[ "${provider_cleanup_missing}" == 1 ]]
   then
      local mount_namespace_held=0 process=""
      if [[ -n "${provider_mount_namespace}" ]]
      then
         for _ in $(seq 1 50)
         do
            mount_namespace_held=0
            for process in /proc/[0-9]*
            do
               [[ "$(stat -Lc %i "${process}/ns/mnt" 2>/dev/null)" != "${provider_mount_namespace}" ]] || { mount_namespace_held=1; break; }
            done
            [[ "${mount_namespace_held}" == 1 ]] || break
            sleep 0.1
         done
      fi
      if [[ "${mount_namespace_held}" == 0 ]] &&
         vdc_release_dead_provider_host_state "${workspace}" "${runtime_identity}" \
            /run/prodigy-virtual-datacenter.boundary.lock "/mnt/prodigy-vdc-${runtime_identity}"
      then
         # Loop devices auto-clear once the namespace's last mount goes.
         for _ in $(seq 1 100)
         do
            [[ -n "$(losetup -j "${workspace}/virtual-datacenter.btrfs" 2>/dev/null)" ]] || break
            sleep 0.1
         done
         [[ -z "$(losetup -j "${workspace}/virtual-datacenter.btrfs" 2>/dev/null)" ]] || cleanup_receipt_ok=0
      else
         cleanup_receipt_ok=0
      fi
   fi
   rm -f -- "${control_socket_path}" || cleanup_receipt_ok=0
   if [[ -e "${control_socket_path%/*}" || -L "${control_socket_path%/*}" ]]
   then
      rmdir -- "${control_socket_path%/*}" 2>/dev/null || cleanup_receipt_ok=0
   fi
   # Preserve the provider identity and failure receipt for recovery. Otherwise
   # a retry sees no PID and can report success with a stranded boundary.
   if [[ "${cleanup_receipt_ok}" != 1 ]]; then
      echo "virtual datacenter cleanup incomplete, retained workspace ${workspace}" >&2
      return 1
   fi
   rm -rf -- "${workspace}" || cleanup_receipt_ok=0
   [[ ! -e "${control_socket_path}" && ! -L "${control_socket_path}" &&
      ! -e "${control_socket_path%/*}" && ! -L "${control_socket_path%/*}" &&
      ! -e "${workspace}" && ! -L "${workspace}" ]] || cleanup_receipt_ok=0
   [[ "${cleanup_receipt_ok}" == 1 ]]
}


stop_datacenter()
{
   [[ "$#" -eq 2 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" lifecycle_fd="" provider_pid="" status
   valid_workspace "${workspace}" || return 2
   if pair_lock_workspace "${workspace}" lifecycle_fd
   then
      stop_datacenter_locked "$@"; status=$?
      pair_unlock_workspace "$lifecycle_fd" || return 1
      return "$status"
   fi
   # A provider retains the startup lock until its initial members are ready.
   # Removal must still be able to terminate a stalled partial bootstrap, but
   # only after binding the published PID to this exact sealed workspace.
   [[ -r "${workspace}/virtual-datacenter.pid" ]] || return 1
   provider_pid="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   stop_datacenter_locked "$@"
}

launch_datacenter()
{
   # The BGP underlay selector is an optional second tail argument.
   # The source-preserving public-ingress selector is a third tail argument.
   # Keep the legacy twelve- and spare-machine thirteen-argument forms exact.
   [[ ( "$#" -eq 12 || "$#" -eq 13 || "$#" -eq 14 || "$#" -eq 15 ) && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1"
   local control_socket_path="${12}"
   valid_workspace_control_pair "${workspace}" "${control_socket_path}" || return 2
   command -v nohup >/dev/null
   command -v realpath >/dev/null
   command -v setsid >/dev/null
   command -v tr >/dev/null
   # Hold the pre-fork slice under the same workspace flock.  Release before
   # spawning --serve so no lock descriptor crosses an exec boundary; --serve
   # reacquires it after its mount-namespace reexec before runtime effects.
   local lifecycle_fd=""
   pair_lock_workspace "${workspace}" lifecycle_fd || return 1
   if pair_workspace_reset_flagged "${workspace}"; then
      pair_unlock_workspace "$lifecycle_fd"
      return 1
   fi
   stop_datacenter_locked "${workspace}" "${control_socket_path}" || { pair_unlock_workspace "$lifecycle_fd"; return 1; }
   mkdir -p "${workspace%/*}" "${workspace}" || { pair_unlock_workspace "$lifecycle_fd"; return 1; }
   pair_unlock_workspace "$lifecycle_fd" || return 1
   setsid nohup bash "$0" --serve "$@" > "${workspace}/virtual-datacenter.log" 2>&1 < /dev/null &
}

# Fresh VDC providers own their netns-handle mount.  Adoption enters the
# existing provider mount namespace and must retain that mount unchanged.
fresh_provider_netns_handles()
{
   [[ "${adopted_mode}" -eq 0 ]] || return 0
   local self_mount init_mount
   [[ "${PRODIGY_VDC_MOUNT_NAMESPACE_READY:-0}" == 1 ]] || return 1
   self_mount="$(stat -Lc %i /proc/self/ns/mnt)" || return 1
   init_mount="$(stat -Lc %i /proc/1/ns/mnt)" || return 1
   [[ "$self_mount" =~ ^[1-9][0-9]*$ && "$init_mount" =~ ^[1-9][0-9]*$ && "$self_mount" != "$init_mount" ]] || return 1
   [[ ! -e "${provider_netns_handle_root}" || ( -d "${provider_netns_handle_root}" && ! -L "${provider_netns_handle_root}" ) ]] || return 1
   mkdir -p "${provider_netns_handle_root}" || return 1
   [[ -d "${provider_netns_handle_root}" && ! -L "${provider_netns_handle_root}" ]] || return 1
   mount -t tmpfs -o mode=0700,nosuid,nodev tmpfs "${provider_netns_handle_root}" || return 1
   # The host may already self-bind /run/netns (iproute2 does for named
   # namespaces), so the mountpoint can list stacked mounts. Require that the
   # topmost one is the fresh, empty tmpfs mounted above.
   [[ "$(findmnt -rn -o FSTYPE,SOURCE --mountpoint "${provider_netns_handle_root}" | tail -n 1)" == "tmpfs tmpfs" ]] || return 1
   [[ -z "$(ls -A "${provider_netns_handle_root}")" ]]
}

adopted_mode=0
adopted_runtime_identity=""
adopted_operation_dir=""
# A machine's storage image is itself a file on this host. Where the host's
# filesystem is XFS, attach the image as Neuron attaches container storage:
# through a descriptor that leaves its timestamps alone, so a flush does not
# also commit the host filesystem's log. Otherwise attach it ordinarily.
mount_xfs_storage_image()
{
   python3 - "$1" "$2" <<'PYXFSIMAGE'
import ctypes
import errno
import fcntl
import os
import struct
import subprocess
import sys

image, target = sys.argv[1:]
# fs/xfs/libxfs/xfs_fs.h and linux/loop.h
XFS_IOC_FD_TO_HANDLE, XFS_IOC_OPEN_BY_HANDLE = 0xC038586A, 0xC038586B
LOOP_CONFIGURE, LOOP_CTL_GET_FREE, LO_FLAGS_AUTOCLEAR = 0x4C0A, 0x4C82, 4

def without_timestamps(backing):
    handle, length = ctypes.create_string_buffer(64), ctypes.c_uint32(64)
    def request(fd, flags, source, size):
        return bytearray(struct.pack("@IPIPIPP", fd, 0, flags, source, size,
                                     ctypes.addressof(handle), ctypes.addressof(length)))
    try:
        fcntl.ioctl(backing, XFS_IOC_FD_TO_HANDLE, request(backing, 0, 0, 0))
        directory = os.open(os.path.dirname(image), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        quiet = fcntl.ioctl(directory, XFS_IOC_OPEN_BY_HANDLE,
                            request(0, os.O_RDWR, ctypes.addressof(handle), length.value))
        os.close(directory)
    except OSError:
        return backing
    os.set_inheritable(quiet, False)
    same = os.fstat(quiet)[1:3] == os.fstat(backing)[1:3]
    return quiet if same else backing

backing = without_timestamps(os.open(image, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC))
control = os.open("/dev/loop-control", os.O_RDWR | os.O_CLOEXEC)
for attempt in range(16):
    device = "/dev/loop%d" % fcntl.ioctl(control, LOOP_CTL_GET_FREE)
    loop = os.open(device, os.O_RDWR | os.O_CLOEXEC)
    config = bytearray(304)
    struct.pack_into("=II", config, 0, backing, 0)
    struct.pack_into("=I", config, 60, LO_FLAGS_AUTOCLEAR)
    try:
        fcntl.ioctl(loop, LOOP_CONFIGURE, config)
        break
    except OSError as error:
        os.close(loop)
        if error.errno != errno.EBUSY:
            raise
else:
    raise SystemExit("no free loop device for " + image)
# The mount holds the loop once this process closes its own descriptor.
raise SystemExit(subprocess.run(["mount", "-t", "xfs", device, target]).returncode)
PYXFSIMAGE
}

# A replacement test machine has its own private mount namespace. Its applications
# can still hold the original Btrfs /data subvolumes in their child namespaces.
recover_storage_mounts()
{
   python3 - "$@" <<'PYSTORAGE'
import ctypes
import fcntl
import os
from pathlib import Path
import re
import stat
import struct
import sys

def require(condition, message):
    if not condition:
        raise SystemExit("retained storage: " + message)

def identity(path):
    value = os.stat(path)
    return value.st_dev, value.st_ino

def read_mounts(path):
    rows = []
    for line in path.read_text().splitlines():
        fields = line.split()
        separator = fields.index("-")
        rows.append((fields[3], fields[4], fields[5:separator],
                     fields[separator + 1], fields[separator + 2]))
    return rows

def cgroup(proc):
    lines = (proc / "cgroup").read_text().splitlines()
    return lines[0][3:] if len(lines) == 1 and lines[0].startswith("0::") else ""

def start_tick(proc):
    return int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])

require(len(sys.argv) == 5, "expected workspace, machine, mode, and container IDs")
workspace, index, mode, selection = sys.argv[1:]
workspace = Path(workspace)
ids = selection.split(",")
require(mode in ("--check", "--apply") and index.isdecimal() and int(index) > 0, "invalid mode or machine")
require(0 < len(ids) <= 255 and len(ids) == len(set(ids)) and
        all(re.fullmatch(r"[1-9][0-9]{0,38}", x) and int(x) < 1 << 128 for x in ids),
        "invalid selection")
require(workspace.is_absolute() and workspace.resolve() == workspace, "invalid workspace")
lock = open(workspace / "virtual-datacenter.recovery.lock", "rb")
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
journal = workspace / "virtual-datacenter.recovery"
machines = (workspace / "virtual-datacenter.runtime").read_text().splitlines()
require(int(index) <= len(machines), "unknown machine")
active = (journal / "active").read_text().strip()
require(re.fullmatch(r"machine[1-9][0-9]*-[0-9a-f]{64}-[0-9a-f]{64}", active), "invalid recovery identity")
def current_identity(machine_index):
    try:
        current_pid = int(machines[int(machine_index) - 1])
        current = Path("/proc") / str(current_pid)
        return current_pid, start_tick(current), (current / "ns/net").stat().st_ino
    except (IndexError, OSError, ValueError):
        return None
def completed(name, requested=None):
    op = journal / name
    try:
        pid, tick, netns = map(int, (op / "replaced").read_text().split())
        selected = (op / "selected-machine").read_text().strip()
        named = re.fullmatch(r"machine([1-9][0-9]*)-[0-9a-f]{64}-[0-9a-f]{64}", name)
        if named is None or selected != named.group(1) or (requested is not None and selected != requested):
            return False, op, 0, 0, 0
        current = current_identity(selected)
        return (current is not None and
                (op / "complete").read_text().strip() == name and
                current == (pid, tick, netns)), op, pid, tick, netns
    except (AttributeError, OSError, ValueError): return False, op, 0, 0, 0
ok, op, pid, tick, netns = completed(active)
if not ok:
    active_op = journal / active
    require((active_op / "complete").is_file(), "active recovery operation is incomplete")
    raise SystemExit("retained storage: active recovery receipt is malformed or stale")
if (op / "selected-machine").read_text().strip() != index:
    candidates = [completed(p.name, index) for p in journal.iterdir()
                  if p.is_dir() and re.fullmatch(r"machine" + index + r"-[0-9a-f]{64}-[0-9a-f]{64}", p.name)]
    candidates = [x for x in candidates if x[0]]
    require(len(candidates) == 1, "no unique completed replacement for this machine")
    _, op, pid, tick, netns = candidates[0]
machine = Path("/proc") / str(pid)
machine_pidfd = os.pidfd_open(pid)
namespace = os.open(machine / "ns/mnt", os.O_RDONLY)
root = machine / "root"
require(start_tick(machine) == tick and (machine / "ns/net").stat().st_ino == netns and
        identity(machine / "ns/net") != identity("/proc/self/ns/net") and
        identity(machine / "ns/mnt") != identity("/proc/self/ns/mnt") and
        identity(root / "mnt/prodigy-vdc-workspace") == identity(workspace), "machine boundary changed")
group = cgroup(machine)
require(group.endswith("/machine" + index + "/prodigy-runtime"), "invalid machine cgroup")
owner = group.rsplit("/", 1)[0]
wanted = {owner + "/containers.slice/" + value + ".slice/leaf": value for value in ids}
live = {}
for proc in Path("/proc").glob("[0-9]*"):
    try:
        value = wanted.get(cgroup(proc))
        if value is None:
            continue
        matches = [m for m in read_mounts(proc / "mountinfo") if m[1] == "/storage"]
        require(len(matches) == 1, "ambiguous application storage for " + value)
        origin, _, _, filesystem, device = matches[0]
        require(origin == "/data" and filesystem == "btrfs" and re.fullmatch(r"/dev/loop[0-9]+", device),
                "unexpected application storage for " + value)
        payload = identity(proc / "root/storage")
        if value in live:
            require(live[value][1:3] == (payload, device), "conflicting application storage for " + value)
        else:
            live[value] = (proc, payload, device, os.pidfd_open(int(proc.name)))
    except (FileNotFoundError, ProcessLookupError):
        continue
require(set(live) == set(ids), "selected application is missing")

def matching_mounts(value):
    dest = "/containers/storage/" + value
    table = read_mounts(machine / "mountinfo")
    covering = [m for m in table if m[1] == "/" or dest == m[1] or dest.startswith(m[1] + "/")]
    require(bool(covering), "target has no containing mount")
    cover = max(covering, key=lambda m:len(m[1]))
    require(not any(x.startswith("shared:") for x in cover[2]), "target mount propagates outside machine")
    return [m for m in table if m[1] == dest]

# Check the whole selection before mounting anything. Pin the existing devices,
# payload identity, and destination directories. Existing exact mounts are valid
# on a retry. No volume creation, filesystem formatting, or detach is involved.
pending = []
for value in ids:
    proc, payload, dev, _ = live[value]
    backing = workspace / ".prodigy/container-storage" / (value + ".btrfs.loop")
    require(stat.S_ISREG(backing.lstat().st_mode), "unexpected backing file for " + value)
    device_fd = os.open(dev, os.O_RDONLY | os.O_NOFOLLOW)
    require(stat.S_ISBLK(os.fstat(device_fd).st_mode), "invalid loop device")
    info = fcntl.ioctl(device_fd, 0x4c05, bytes(232))   # LOOP_GET_STATUS64
    backing_dev, backing_ino, _, offset, limit = struct.unpack_from("=5Q", info)
    require((backing_dev, backing_ino) == identity(backing) and offset == 0 and limit == 0,
            "loop backing differs for " + value)
    dest = root / "containers/storage" / value
    target_fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    mounts = matching_mounts(value)
    if mounts:
        require(len(mounts)==1 and mounts[0][0]=="/" and mounts[0][3:]==("btrfs",dev) and
                identity(dest / "data") == payload, "conflicting existing mount for " + value)
        continue
    require(not os.listdir(target_fd), "target would conceal existing content for " + value)
    pending.append((value, device_fd, target_fd, payload, dev))
require(start_tick(machine)==tick, "machine changed during inspection")
print("verified=%d missing=%d mode=%s" % (len(ids), len(pending), mode), flush=True)
if mode == "--apply" and pending:
    os.setns(namespace, os.CLONE_NEWNS)
    libc = ctypes.CDLL(None, use_errno=True)
    for value, source, target, payload, dev in pending:
        proc = live[value][0]
        require(cgroup(proc) in wanted and wanted[cgroup(proc)] == value and identity(proc / "root/storage") == payload and
                identity(root / "containers/storage" / value) == identity("/proc/self/fd/" + str(target)) and
                start_tick(machine)==tick and not matching_mounts(value), "storage identity changed before mount")
        require(os.stat(dev, follow_symlinks=False).st_rdev == os.fstat(source).st_rdev, "loop device changed")
        # Btrfs retains the source name in mountinfo. Use its stable kernel device
        # name while the verified descriptor pins this loop's association.
        source_name = os.fsencode(dev)
        target_name = os.fsencode("/proc/self/fd/" + str(target))
        if libc.mount(source_name, target_name, b"btrfs", ctypes.c_ulong(2 | 4), b"subvolid=5") != 0:
            raise OSError(ctypes.get_errno(), "reattach " + value)
        dest = root / "containers/storage" / value
        rows = matching_mounts(value)
        require(len(rows)==1 and rows[0][0]=="/" and rows[0][3:]==("btrfs",dev) and
                identity(dest / "data") == payload, "reattached payload identity differs for " + value)
        print("reattached=" + value, flush=True)
PYSTORAGE
}

# This deliberately handles only the no-device test backend on VDC machines.
# The ordinary loop-backed backend is a Neuron
# resource (and can span devices), so it must never be copied or replaced here.
# Mothership admits the authenticated cohort and exact ContainerView UUID before
# calling this provider verb; this code proves that the admitted live process
# still owns the one canonical direct-storage directory before it freezes it.
fault_member_storage()
{
   [[ "$#" -eq 5 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" action="$2" index="$3" uuid="$4" operation="$5"
   valid_workspace "${workspace}" || return 2
   [[ "${action}" == capture || "${action}" == restore ]] || return 2
   [[ "${index}" =~ ^[1-9][0-9]*$ && "${uuid}" =~ ^[1-9][0-9]{0,38}$ ]] || return 2
   [[ "${operation}" =~ ^(0x)?[0-9a-f]{1,32}$ ]] || return 2

   local pid_path="${workspace}/virtual-datacenter.pid"
   local runtime_path="${workspace}/virtual-datacenter.runtime"
   [[ -r "${pid_path}" && -r "${runtime_path}" ]] || return 1
   local provider_pid="$(<"${pid_path}")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   local runtime_identity=""
   runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   local -a machine_pids=()
   mapfile -t machine_pids < "${runtime_path}"
   [[ "${index}" -le "${#machine_pids[@]}" ]] || return 2
   local machine_pid="${machine_pids[$((index - 1))]}"
   [[ "${machine_pid}" =~ ^[1-9][0-9]*$ && -r "/proc/${machine_pid}/stat" ]] || return 1

   # The provider's mount namespace owns the VDC Btrfs filesystem.  The Python
   # side then joins only the selected machine's mount/cgroup namespaces to
   # prove and freeze the exact container cgroup; it never joins a container.
   nsenter -t "${provider_pid}" -m -- python3 - "${workspace}" "${runtime_identity}" \
      "${action}" "${index}" "${uuid}" "${operation}" "${machine_pid}" <<'PYMEMBERSTORAGE'
import ctypes
import errno
import fcntl
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time

BTRFS_SUPER_MAGIC = 0x9123683e
RENAME_EXCHANGE = 2
AT_FDCWD = -100

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def identity_fd(fd):
    value = os.fstat(fd)
    return value.st_dev, value.st_ino

def identity(path):
    value = os.stat(path, follow_symlinks=False)
    return value.st_dev, value.st_ino

def statfs_type(fd):
    class StatFS(ctypes.Structure):
        _fields_ = [("f_type", ctypes.c_long), ("_rest", ctypes.c_byte * 248)]
    result = StatFS()
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.fstatfs(fd, ctypes.byref(result)) == 0, "could not inspect storage filesystem")
    return ctypes.c_ulong(result.f_type).value

def atomic_text(directory, name, value):
    temporary = name + ".tmp-" + str(os.getpid())
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        data = value.encode()
        require(os.write(fd, data) == len(data), "short journal write")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)

def read_text(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
    try:
        return os.read(fd, 4096).decode()
    finally:
        os.close(fd)

def file_exists(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False

def directory_fd(parent, name, create=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
    return os.open(name, flags, dir_fd=parent)

def proc_start(pid):
    return int((Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[19])

def proc_cgroup(pid):
    rows = (Path("/proc") / str(pid) / "cgroup").read_text().splitlines()
    require(len(rows) == 1 and rows[0].startswith("0::"), "container cgroup is ambiguous")
    return rows[0][3:]

def mount_for_storage(pid):
    matches = []
    for line in (Path("/proc") / str(pid) / "mountinfo").read_text().splitlines():
        fields = line.split()
        separator = fields.index("-")
        if fields[4] == "/storage":
            matches.append((fields[3], fields[separator + 1], fields[separator + 2]))
    require(len(matches) == 1, "container storage mount is ambiguous")
    origin, filesystem, device = matches[0]
    # The VDC's *outer* Btrfs is itself deliberately loop-mounted.  What
    # distinguishes the unsupported per-member backend is its different
    # mounted storage identity, checked against the authoritative direct path.
    require(filesystem == "btrfs", "member storage is not Btrfs")

def cgroup_pids(cgroup):
    values = (cgroup / "cgroup.procs").read_text().split()
    require(len(values) == 1 and values[0].isdigit() and int(values[0]) > 0,
            "exact member cgroup must contain one live process")
    return int(values[0])

def cgroup_frozen(cgroup):
    rows = dict(line.split(None, 1) for line in (cgroup / "cgroup.events").read_text().splitlines() if " " in line)
    return rows.get("frozen") == "1"

def freeze(cgroup):
    (cgroup / "cgroup.freeze").write_text("1")
    for _ in range(1000):
        if cgroup_frozen(cgroup):
            return
        time.sleep(.001)
    (cgroup / "cgroup.freeze").write_text("0")
    raise RuntimeError("container cgroup did not freeze")

def unfreeze(cgroup):
    (cgroup / "cgroup.freeze").write_text("0")
    for _ in range(1000):
        if not cgroup_frozen(cgroup):
            return
        time.sleep(.001)
    raise RuntimeError("container cgroup did not resume")

def copy_reflink(source_fd, operation_fd, destination):
    require(not file_exists(operation_fd, destination), "operation clone path already exists")
    # Pass both descriptors across exec.  The trailing '/.' dereferences the
    # proc descriptor as a directory rather than copying its symlink spelling.
    source = "/proc/self/fd/" + str(source_fd) + "/."
    target = "/proc/self/fd/{}/{}".format(operation_fd, destination)
    completed = subprocess.run(["cp", "--reflink=always", "-a", "--no-target-directory", source, target],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               pass_fds=(source_fd, operation_fd))
    require(completed.returncode == 0, "reflink clone failed: " + completed.stderr.decode(errors="replace")[:256])
    fd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=operation_fd)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(operation_fd)

def current_storage_identity(storage_parent_fd, uuid):
    fd = os.open(uuid, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=storage_parent_fd)
    try:
        return identity_fd(fd)
    finally:
        os.close(fd)

def exchange(storage_parent_fd, uuid, operation_fd, clone):
    libc = ctypes.CDLL(None, use_errno=True)
    left = uuid.encode()
    right = ("/proc/self/fd/{}/{}".format(operation_fd, clone)).encode()
    result = libc.renameat2(storage_parent_fd, ctypes.c_char_p(left), AT_FDCWD, ctypes.c_char_p(right), RENAME_EXCHANGE)
    require(result == 0, "storage exchange failed errno={}".format(ctypes.get_errno()))
    os.sync()

def kill_exact(pid, pid_start):
    require(proc_start(pid) == pid_start, "container PID identity changed before kill")
    pidfd = os.pidfd_open(pid)
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        waiter = select.poll()
        waiter.register(pidfd, select.POLLIN)
        require(bool(waiter.poll(1000)), "exact container did not report pidfd exit")
    finally:
        os.close(pidfd)
    for _ in range(1000):
        if not (Path("/proc") / str(pid)).exists():
            return
        time.sleep(.001)
    raise RuntimeError("exact container PID remained after pidfd exit")

def inspect_live(cgroup, uuid, source_identity):
    pid = cgroup_pids(cgroup)
    expected = "/containers.slice/{}.slice/leaf".format(uuid)
    require(proc_cgroup(pid).endswith(expected), "container cgroup identity changed")
    mount_for_storage(pid)
    payload = identity(Path("/proc") / str(pid) / "root/storage")
    require(payload == source_identity, "live container storage identity differs from authoritative storage")
    return pid, proc_start(pid)

def restart_observation(cgroup, old_pid):
    try:
        members = [value for value in (cgroup / "cgroup.procs").read_text().split() if value.isdigit()]
        member_text = ",".join(members)[:128] if members else "none"
    except (FileNotFoundError, ProcessLookupError, OSError):
        return "cgroupPids=unreadable"
    result = "cgroupPids=" + member_text
    if len(members) != 1:
        return result + " storageMounts=unavailable"
    pid = int(members[0])
    try:
        comm = (Path("/proc") / str(pid) / "comm").read_text().strip().replace("\n", " ")[:64]
    except (FileNotFoundError, ProcessLookupError, OSError):
        comm = "unreadable"
    try:
        mount_namespace = os.readlink("/proc/{}/ns/mnt".format(pid))[:64]
    except (FileNotFoundError, ProcessLookupError, OSError):
        mount_namespace = "unreadable"
    try:
        root = os.stat("/proc/{}/root".format(pid))
        root_state = "{}:{}".format(root.st_dev, root.st_ino)
    except (FileNotFoundError, ProcessLookupError, OSError):
        root_state = "unreadable"
    try:
        matches = 0
        for line in (Path("/proc") / str(pid) / "mountinfo").read_text().splitlines():
            fields = line.split()
            if len(fields) > 4 and fields[4] == "/storage":
                matches += 1
        mount_state = str(matches)
    except (FileNotFoundError, ProcessLookupError, OSError):
        mount_state = "unreadable"
    old = "gone" if not (Path("/proc") / str(old_pid)).exists() else "present"
    return "{} comm={} mountNS={} rootDevIno={} storageMounts={} old={}".format(
        result, comm, mount_namespace, root_state, mount_state, old)

def verify_member_restart(cgroup, uuid, restored_identity, old_pid, old_start, machine_pid, machine_start):
    # The provider command has a 70-second controller envelope. Reserve time
    # for the restore journal and result transfer, but let a real Neuron finish
    # its process and mount initialization rather than sampling for 3 seconds.
    deadline = time.monotonic_ns() + 60_000_000_000
    last = "no replacement observation"
    while time.monotonic_ns() < deadline:
        require(proc_start(machine_pid) == machine_start and
                proc_cgroup(machine_pid) == "/prodigy-runtime",
                "machine or Neuron runtime changed during member restart")
        try:
            new_pid, new_start = inspect_live(cgroup, uuid, restored_identity)
            if (new_pid, new_start) != (old_pid, old_start):
                return new_pid, new_start
            last = "cgroup still resolves old process pid={} start={}".format(new_pid, new_start)
        except (FileNotFoundError, ProcessLookupError, RuntimeError) as error:
            last = "{} {}".format(str(error)[:160], restart_observation(cgroup, old_pid))
        time.sleep(.05)
    raise RuntimeError("timed out waiting for same-UUID member restart on restored storage; last=" + last)

def record_old_pidfd_exit(operation_fd, pid, pid_start):
    atomic_text(operation_fd, "old-pidfd-exited", "{} {}\n".format(pid, pid_start))

def read_old_pidfd_exit(operation_fd, pid, pid_start):
    require(file_exists(operation_fd, "old-pidfd-exited") and
            read_text(operation_fd, "old-pidfd-exited") == "{} {}\n".format(pid, pid_start),
            "restore lacks an exact old-pidfd exit receipt")

def parse_pair(text, label):
    fields = text.strip().split()
    require(len(fields) == 2 and all(x.isdigit() for x in fields), "malformed " + label)
    return int(fields[0]), int(fields[1])

try:
    require(len(sys.argv) == 8, "expected workspace, runtime, action, machine, UUID, operation, and machine PID")
    workspace_text, runtime, action, index, uuid, operation_text, machine_pid_text = sys.argv[1:]
    require(action in ("capture", "restore") and index.isdecimal() and int(index) > 0 and
            re.fullmatch(r"[1-9][0-9]{0,38}", uuid) is not None and int(uuid) < 1 << 128,
            "invalid member storage request")
    require(re.fullmatch(r"(?:0x)?[0-9a-f]{1,32}", operation_text) is not None,
            "invalid operation UUID")
    operation = "{:032x}".format(int(operation_text, 16))
    workspace = Path(workspace_text)
    require(workspace.is_absolute() and workspace.resolve() == workspace, "invalid workspace")
    ready = (workspace / "virtual-datacenter.ready").read_text()
    require(re.search(r"(?:^|\s)storageDeviceCount=0(?:\s|$)", ready) is not None,
            "member storage fault requires direct VDC storage")
    runtime_lines = (workspace / "virtual-datacenter.runtime").read_text().splitlines()
    require(int(index) <= len(runtime_lines) and runtime_lines[int(index) - 1] == machine_pid_text,
            "machine runtime changed")
    machine_pid = int(machine_pid_text)
    machine = Path("/proc") / str(machine_pid)
    machine_start = proc_start(machine_pid)
    machine_group = proc_cgroup(machine_pid)
    require(machine_group.endswith("/machine{}/prodigy-runtime".format(index)), "machine cgroup changed")
    machine_mount = os.open(machine / "ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
    machine_cgroup_ns = os.open(machine / "ns/cgroup", os.O_RDONLY | os.O_CLOEXEC)

    filesystem = Path("/mnt/prodigy-vdc-" + runtime)
    machine_root = filesystem / "machines" / index
    for parent in (filesystem, filesystem / "machines", machine_root):
        metadata = parent.lstat()
        require(stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode), "storage parent is unsafe")
    # An initial machine mounts the machine subvolume directly at /containers;
    # a spare mounts its runtime-containers directory there. Prove the live
    # mount resolves to one of those two provider-owned locations before use.
    owner_fd = os.open(machine / "root/containers", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    owner_identity = identity_fd(owner_fd)
    if owner_identity != identity(machine_root):
        spare_root = machine_root / "runtime-containers"
        require(stat.S_ISDIR(spare_root.lstat().st_mode) and owner_identity == identity(spare_root),
                "machine containers mount is outside its VDC storage owner")
    storage_parent_fd = directory_fd(owner_fd, "storage")
    storage_fd = directory_fd(storage_parent_fd, uuid)
    source_identity = identity_fd(storage_fd)
    require(statfs_type(storage_fd) == BTRFS_SUPER_MAGIC, "authoritative storage is not Btrfs")
    show = subprocess.run(["btrfs", "subvolume", "show", "/proc/self/fd/" + str(storage_fd)],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          pass_fds=(storage_fd,))
    require(show.returncode != 0, "storage subvolume requires Neuron-owned handling")

    operation_parent = directory_fd(owner_fd, ".mothership-member-storage-faults", True)
    operation_fd = directory_fd(operation_parent, operation, True)
    lock_fd = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=operation_fd)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    request = "machine={} uuid={} operation={}\n".format(index, uuid, operation)
    if file_exists(operation_fd, "request"):
        require(read_text(operation_fd, "request") == request, "operation UUID was bound to another request")
    else:
        require(set(os.listdir("/proc/self/fd/" + str(operation_fd))) == {"lock"}, "operation directory is not empty")
        atomic_text(operation_fd, "request", request)

    # Join the machine only after all VDC paths have been opened by descriptor.
    os.setns(machine_mount, os.CLONE_NEWNS)
    os.setns(machine_cgroup_ns, os.CLONE_NEWCGROUP)
    cgroup = Path("/sys/fs/cgroup/containers.slice/{}.slice/leaf".format(uuid))
    require(cgroup.is_dir() and not cgroup.is_symlink(), "exact member cgroup is unavailable")
    # setns(machine_cgroup_ns) rebases /proc/<pid>/cgroup at this machine's
    # cgroup root; its global /machineN prefix is no longer visible here.
    require(proc_start(machine_pid) == machine_start and proc_cgroup(machine_pid) == "/prodigy-runtime",
            "machine identity changed before member operation")

    if action == "capture":
        if file_exists(operation_fd, "capture"):
            require(file_exists(operation_fd, "snapshot") and read_text(operation_fd, "state") == "captured\n",
                    "capture receipt is incomplete")
            print("fault-member-storage action=capture replay=1 operation={} uuid={}".format(operation, uuid))
            raise SystemExit(0)
        require(not file_exists(operation_fd, "state") and not file_exists(operation_fd, "snapshot"),
                "incomplete capture requires explicit cleanup")
        pid, pid_start = inspect_live(cgroup, uuid, source_identity)
        freeze(cgroup)
        try:
            require(inspect_live(cgroup, uuid, source_identity) == (pid, pid_start), "member changed while freezing")
            os.sync()
            copy_reflink(storage_fd, operation_fd, "snapshot")
            atomic_text(operation_fd, "capture", "{} {}\n".format(*source_identity))
            atomic_text(operation_fd, "state", "captured\n")
        finally:
            unfreeze(cgroup)
        print("fault-member-storage action=capture replay=0 operation={} uuid={}".format(operation, uuid))
        raise SystemExit(0)

    require(file_exists(operation_fd, "capture") and file_exists(operation_fd, "snapshot"), "restore requires captured snapshot")
    captured_identity = parse_pair(read_text(operation_fd, "capture"), "capture receipt")
    state = read_text(operation_fd, "state") if file_exists(operation_fd, "state") else ""
    if state == "restored\n":
        require(file_exists(operation_fd, "original-after-restore") and file_exists(operation_fd, "cleanup-required") and
                file_exists(operation_fd, "member-restart-verified"),
                "restore receipt is incomplete")
        print(read_text(operation_fd, "member-restart-verified").strip() + " replay=1")
        raise SystemExit(0)
    require(state in ("captured\n", "restoring\n"), "restore state is invalid")

    if state == "captured\n":
        require(source_identity == captured_identity, "current storage differs from captured original")
        pid, pid_start = inspect_live(cgroup, uuid, source_identity)
        freeze(cgroup)
        restore_journaled = False
        try:
            require(inspect_live(cgroup, uuid, source_identity) == (pid, pid_start), "member changed while freezing")
            copy_reflink(os.open("snapshot", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=operation_fd),
                         operation_fd, "restore-clone")
            clone_fd = os.open("restore-clone", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=operation_fd)
            try:
                clone_identity = identity_fd(clone_fd)
            finally:
                os.close(clone_fd)
            restore_fields = (pid, pid_start, *captured_identity, *clone_identity)
            atomic_text(operation_fd, "restore", " ".join(map(str, restore_fields)) + "\n")
            atomic_text(operation_fd, "state", "restoring\n")
            restore_journaled = True
            exchange(storage_parent_fd, uuid, operation_fd, "restore-clone")
            require(current_storage_identity(storage_parent_fd, uuid) == clone_identity,
                    "exchange did not publish the captured clone")
            kill_exact(pid, pid_start)
            record_old_pidfd_exit(operation_fd, pid, pid_start)
            unfreeze(cgroup)
        except BaseException:
            # A restoring journal is intentionally replayable: if exchange
            # happened before an interruption, the next invocation sees the
            # pinned identities and completes only the exact old PID's kill.
            if not restore_journaled and cgroup_frozen(cgroup):
                unfreeze(cgroup)
            raise
    else:
        fields = read_text(operation_fd, "restore").strip().split()
        require(len(fields) == 6 and all(x.isdigit() for x in fields), "malformed restore journal")
        old_pid, old_start, old_dev, old_ino, clone_dev, clone_ino = map(int, fields)
        clone_fd = os.open("restore-clone", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=operation_fd)
        try:
            require(identity_fd(clone_fd) == (old_dev, old_ino), "original storage preservation changed")
        finally:
            os.close(clone_fd)
        current_identity = current_storage_identity(storage_parent_fd, uuid)
        require(current_identity in ((old_dev, old_ino), (clone_dev, clone_ino)),
                "restore replay storage identity changed")
        # If the old member survived an interruption, it must still be frozen
        # and is the only process this replay may kill.  A different process is
        # already Neuron's replacement and is merely checked against restored
        # storage; provider lifecycle work stops here.
        try:
            pid = cgroup_pids(cgroup)
        except RuntimeError:
            pid = 0
        if pid == old_pid:
            require(cgroup_frozen(cgroup) and proc_start(pid) == old_start,
                    "old member is not safely frozen for restore replay")
            require(inspect_live(cgroup, uuid, (old_dev, old_ino)) == (pid, old_start),
                    "old member storage changed during restore replay")
            if current_identity == (old_dev, old_ino):
                exchange(storage_parent_fd, uuid, operation_fd, "restore-clone")
                current_identity = current_storage_identity(storage_parent_fd, uuid)
                require(current_identity == (clone_dev, clone_ino), "restore replay did not publish clone")
            kill_exact(pid, old_start)
            record_old_pidfd_exit(operation_fd, pid, old_start)
            unfreeze(cgroup)
        elif pid != 0:
            require(current_identity == (clone_dev, clone_ino) and
                    inspect_live(cgroup, uuid, current_identity)[0] == pid,
                    "replacement member does not serve restored storage")
        elif cgroup_frozen(cgroup):
            require(current_identity == (clone_dev, clone_ino), "frozen replay did not publish clone")
            unfreeze(cgroup)

    fields = read_text(operation_fd, "restore").strip().split()
    require(len(fields) == 6 and all(x.isdigit() for x in fields), "malformed restore journal")
    old_pid, old_start, old_dev, old_ino, clone_dev, clone_ino = map(int, fields)
    restored_identity = (clone_dev, clone_ino)
    require(current_storage_identity(storage_parent_fd, uuid) == restored_identity,
            "restored storage identity changed before restart proof")
    read_old_pidfd_exit(operation_fd, old_pid, old_start)
    replacement_pid, replacement_start = verify_member_restart(
        cgroup, uuid, restored_identity, old_pid, old_start, machine_pid, machine_start)
    require(current_storage_identity(storage_parent_fd, uuid) != captured_identity,
            "restored storage was not published")
    atomic_text(operation_fd, "original-after-restore", "{} {}\n".format(*captured_identity))
    atomic_text(operation_fd, "cleanup-required", "Mothership must explicitly retire operation {} after qualification\n".format(operation))
    atomic_text(operation_fd, "member-restart-verified",
                "memberRestartVerified=1 operation={} uuid={} machinePID={} machineStart={} neuronPID={} neuronStart={} oldPID={} oldStart={} replacementPID={} replacementStart={} storageDevice={} storageInode={}\n".format(
                    operation, uuid, machine_pid, machine_start, machine_pid, machine_start,
                    old_pid, old_start, replacement_pid, replacement_start, *restored_identity))
    atomic_text(operation_fd, "state", "restored\n")
    print(read_text(operation_fd, "member-restart-verified").strip() + " replay=0")
except SystemExit:
    raise
except BaseException as error:
    print("fault-member-storage failed: {}".format(error), file=sys.stderr)
    raise SystemExit(1)
PYMEMBERSTORAGE
}

# ---- the simulated internet of a fleet of test clusters ----
#
# Joined test clusters reach one another, and the host reaches them, only
# through one more namespace that stands for the internet. Each cluster's
# parent namespace is its site's border router. A site router process there
# takes the BGP sessions of the machines and carries their prefixes to the
# internet, where the best site of a shared prefix is the one with the lowest
# preference. The internet drops what a real one would: a source address that
# is not the site's, a prefix that is too long or that the site may not
# announce, and any private address.

readonly test_internet_ns=pvd-internet
readonly test_internet_lock=/run/prodigy-test-internet.lock
readonly test_internet_aggregate=/run/prodigy-test-internet.aggregate

# Sets site_domain, site_link and the addresses of a site from its fragment.
test_internet_site()
{
   [[ "$1" =~ ^([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$ ]] || return 2
   site_fragment="$1"
   site_domain="$(($1 - 1))"
   site_link="site${site_domain}"
   site_global6=2001:db8:100
   [[ "${site_domain}" -eq 0 ]] || site_global6+=":$(printf '%x' "${site_domain}")"
   site_transit6="fd00:32:$(printf '%x' "${site_domain}")"
   site_transit4="100.64.${site_domain}"
}

# Finds the running provider of a workspace. Sets site_provider, site_runtime
# and site_parent, a path to the parent namespace.
test_internet_provider()
{
   local workspace="$1"
   [[ -r "${workspace}/virtual-datacenter.pid" ]] || return 1
   site_provider="$(<"${workspace}/virtual-datacenter.pid")"
   provider_process "${site_provider}" "${workspace}" || return 1
   site_runtime="$(runtime_identity_for_workspace "${workspace}" "${site_provider}")" || return 1
   site_parent="/proc/${site_provider}/root/run/netns/pvd-p-${site_runtime}"
   [[ -e "${site_parent}" ]]
}

site_router_process()
{
   local candidate="$1" workspace="$2"
   [[ "${candidate}" =~ ^[1-9][0-9]*$ && "${candidate}" -gt 1 && -r "/proc/${candidate}/cmdline" ]] || return 1
   local -a arguments=()
   mapfile -d '' -t arguments < "/proc/${candidate}/cmdline" || return 1
   [[ "${arguments[0]:-}" == python3 && "${arguments[1]:-}" == - && "${arguments[2]:-}" == prodigy-site-router && "${arguments[3]:-}" == "${workspace}" ]]
}

site_router_signal()
{
   local signal_name="$1" router="$2" workspace="$3"
   site_router_process "${router}" "${workspace}" && [[ "${router}" -gt 1 ]] || return 1
   kill "-${signal_name}" "${router}" 2>/dev/null
}

# Runs in the parent namespace of a cluster until it is stopped.
site_router()
{
   exec python3 - prodigy-site-router "$@" <<'SITEROUTER'
import asyncio
import ipaddress
import json
import os
import signal
import struct
import subprocess
import sys
import time

workspace, domain, gateway6, gateway4, transit6, transit4, site_link, internet_ns, aggregate = sys.argv[2:]
domain = int(domain)
aggregate = ipaddress.IPv6Network(aggregate)
MARKER = b'\xff' * 16
PROTO = '186'
HOLD = 9
LOCAL_AS = 64512
NO_EXPORT = {0xffffff01, 0xffffff02}


def now_ms():
    return time.time_ns() // 1_000_000


def log(text):
    with open(f'{workspace}/site-router.log', 'a') as events:
        print(f'atMs={now_ms()} {text}', file=events)


def ip(*arguments, internet=False, check=True):
    command = ['nsenter', f'--net=/run/netns/{internet_ns}'] if internet else []
    done = subprocess.run([*command, 'ip', *arguments], capture_output=True, text=True)
    if check and done.returncode != 0:
        log(f'error command={" ".join(arguments)!r} failure={done.stderr.strip()!r}')
    return done


def slice_of(tag):
    return ipaddress.IPv6Network((int(aggregate.network_address) + (tag << 80), 48))


def exportable(prefix, communities):
    """What a transit provider would take from this site, or why not."""
    if NO_EXPORT & communities:
        return 'no-export'
    if prefix.version == 6:
        if prefix.prefixlen > 48:
            return 'longer than /48'
        return None if prefix in (slice_of(0), slice_of(domain + 1)) else 'not authorized for this site'
    if prefix.prefixlen > 24:
        return 'longer than /24'
    return None if prefix.is_global else 'private'


class Malformed(Exception):
    pass


def read_prefixes(data, version):
    found = []
    while data:
        bits, count = data[0], (data[0] + 7) // 8
        size = 16 if version == 6 else 4
        if bits > size * 8 or len(data) < 1 + count:
            raise Malformed('prefix')
        kind = ipaddress.IPv6Network if version == 6 else ipaddress.IPv4Network
        found.append(kind((data[1:1 + count].ljust(size, b'\0'), bits)))
        data = data[1 + count:]
    return found


def read_update(body):
    """Returns the withdrawn prefixes and {prefix: (next hop, communities)}."""
    size, = struct.unpack_from('!H', body)
    withdrawn = read_prefixes(body[2:2 + size], 4)
    offset = 2 + size
    size, = struct.unpack_from('!H', body, offset)
    attributes = body[offset + 2:offset + 2 + size]
    nlri = body[offset + 2 + size:]
    next_hop4, reached, communities, path = None, [], set(), None
    while attributes:
        flags, kind = attributes[0], attributes[1]
        if flags & 0x10:
            length, start = struct.unpack_from('!H', attributes, 2)[0], 4
        else:
            length, start = attributes[2], 3
        value, attributes = attributes[start:start + length], attributes[start + length:]
        if len(value) != length:
            raise Malformed('attribute')
        if kind == 2:
            path = value
        elif kind == 3:
            next_hop4 = ipaddress.IPv4Address(value)
        elif kind == 8:
            communities = {item[0] for item in struct.iter_unpack('!I', value)}
        elif kind == 14:
            afi, safi, hop = struct.unpack_from('!HBB', value)
            if afi != 2 or safi != 1 or hop not in (16, 32):
                raise Malformed('MP_REACH')
            reached += [(prefix, ipaddress.IPv6Address(value[4:20])) for prefix in read_prefixes(value[5 + hop:], 6)]
        elif kind == 15:
            if struct.unpack_from('!HB', value) != (2, 1):
                raise Malformed('MP_UNREACH')
            withdrawn += read_prefixes(value[3:], 6)
    reached += [(prefix, next_hop4) for prefix in read_prefixes(nlri, 4)]
    if reached and (path is None or any(hop is None for _, hop in reached)):
        raise Malformed('a route without its path or next hop')
    return withdrawn, {prefix: (hop, frozenset(communities)) for prefix, hop in reached}


class Router:
    def __init__(self):
        self.sessions = {}   # machine address: {prefix: (next hop, communities)}
        self.writers = {}
        self.local = {}      # prefix: next hops installed in this namespace
        self.exported = {}   # prefix: metric installed in the internet
        self.refused = {}
        self.numbers = {}    # next hop or prefix: nexthop object

    def number(self, key):
        return self.numbers.setdefault(key, len(self.numbers) + 1)

    def settings(self):
        try:
            with open(f'{workspace}/virtual-datacenter.site') as source:
                held = json.load(source)
        except FileNotFoundError:
            held = {}
        return bool(held.get('up', True)), int(held.get('preference', 100))

    def reconcile(self, everything=False):
        up, preference = self.settings()
        if everything:
            # A link that went down took its routes with it.
            self.exported = {}
            for family in ('-6', '-4'):
                shown = ip('-j', family, 'route', 'show', 'dev', site_link, 'proto', PROTO, internet=True)
                for route in json.loads(shown.stdout or '[]'):
                    self.exported[ipaddress.ip_network(route['dst'])] = route.get('metric', 0)
        routes, communities = {}, {}
        for held in self.sessions.values():
            for prefix, (hop, marks) in held.items():
                routes.setdefault(prefix, set()).add(hop)
                communities[prefix] = communities.get(prefix, marks) & marks
        for prefix, hops in routes.items():
            if self.local.get(prefix) == hops:
                continue
            family = f'-{prefix.version}'
            for hop in hops:
                ip(family, 'nexthop', 'replace', 'id', str(self.number(hop)), 'via', str(hop), 'dev', 'vdcbr0', 'protocol', PROTO)
            group = str(self.number(prefix))
            ip('nexthop', 'replace', 'id', group, 'group', '/'.join(str(self.number(hop)) for hop in sorted(hops)), 'protocol', PROTO)
            ip(family, 'route', 'replace', str(prefix), 'nhid', group, 'proto', PROTO)
            self.local[prefix] = set(hops)
        for prefix in [prefix for prefix in self.local if prefix not in routes]:
            ip(f'-{prefix.version}', 'route', 'del', str(prefix), 'proto', PROTO)
            del self.local[prefix]
        # One metric per site, so that the sites of a shared prefix coexist.
        metric = 1 + preference * 256 + domain
        self.refused = {}
        wanted = {}
        for prefix in routes:
            reason = exportable(prefix, communities[prefix])
            if reason is not None:
                self.refused[str(prefix)] = reason
            elif up:
                wanted[prefix] = metric
        for prefix, held in list(self.exported.items()):
            if wanted.get(prefix) != held:
                ip(f'-{prefix.version}', 'route', 'del', str(prefix), 'dev', site_link, 'metric', str(held), internet=True)
                del self.exported[prefix]
        for prefix in wanted:
            if prefix not in self.exported:
                via = f'{transit6}::2' if prefix.version == 6 else f'{transit4}.2'
                ip(f'-{prefix.version}', 'route', 'replace', str(prefix), 'via', via, 'dev', site_link, 'metric', str(metric),
                   'proto', PROTO, internet=True)
                self.exported[prefix] = metric
        self.publish()

    def publish(self):
        state = {
            'domain': domain,
            'sessions': {machine: sorted(map(str, held)) for machine, held in self.sessions.items()},
            'routes': {str(prefix): sorted(map(str, hops)) for prefix, hops in self.local.items()},
            'exported': {str(prefix): metric for prefix, metric in self.exported.items()},
            'refused': self.refused,
        }
        path = f'{workspace}/site-router.json'
        with open(f'{path}.tmp', 'w') as target:
            json.dump(state, target, sort_keys=True)
        os.replace(f'{path}.tmp', path)

    async def session(self, reader, writer):
        machine = ipaddress.ip_address(writer.get_extra_info('peername')[0].split('%')[0])
        machine = str(getattr(machine, 'ipv4_mapped', None) or machine)
        reason = 'closed'
        hold = HOLD
        keepalive = None

        async def message():
            header = await reader.readexactly(19)
            size, kind = struct.unpack_from('!HB', header, 16)
            if header[:16] != MARKER or not 19 <= size <= 4096:
                raise Malformed('header')
            return kind, await reader.readexactly(size - 19)

        def send(kind, body=b''):
            writer.write(MARKER + struct.pack('!HB', 19 + len(body), kind) + body)

        async def keep():
            while True:
                send(4)
                await asyncio.sleep(hold / 3)

        try:
            kind, body = await asyncio.wait_for(message(), HOLD)
            version, peer_as, offered = struct.unpack_from('!BHH', body)
            if kind != 1 or version != 4:
                raise Malformed('open')
            hold = min(HOLD, offered) if offered else HOLD
            capabilities = bytes([1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1])
            send(1, struct.pack('!BHH4s', 4, LOCAL_AS, HOLD, ipaddress.IPv4Address(f'{transit4}.2').packed) +
                 bytes([len(capabilities) + 2, 2, len(capabilities)]) + capabilities)
            previous = self.writers.get(machine)
            if previous is not None:
                previous.close()
            self.writers[machine] = writer
            self.sessions[machine] = {}
            log(f'session machine={machine} state=up as={peer_as} hold={hold}')
            keepalive = asyncio.create_task(keep())
            while True:
                kind, body = await asyncio.wait_for(message(), hold)
                if self.writers.get(machine) is not writer:
                    reason = 'replaced'
                    return
                if kind == 3:
                    reason = f'notification {body[:2].hex()}'
                    return
                if kind != 2:
                    continue
                withdrawn, reached = read_update(body)
                held = self.sessions[machine]
                for prefix in withdrawn:
                    if held.pop(prefix, None) is not None:
                        log(f'withdraw machine={machine} prefix={prefix}')
                for prefix, route in reached.items():
                    if held.get(prefix) != route:
                        log(f'announce machine={machine} prefix={prefix} nextHop={route[0]} communities={sorted(route[1])}')
                    held[prefix] = route
                self.reconcile()
        except asyncio.TimeoutError:
            reason = 'hold timer expired'
            send(3, bytes([4, 0]))
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except (Malformed, struct.error, IndexError) as error:
            reason = f'malformed {error}'
            send(3, bytes([3, 0]))
        finally:
            if keepalive is not None:
                keepalive.cancel()
            if self.writers.get(machine) is writer:
                del self.writers[machine]
                del self.sessions[machine]
                log(f'session machine={machine} state=down reason={reason!r}')
                self.reconcile()
            writer.close()


async def main():
    router = Router()
    for family in ('-6', '-4'):
        ip(family, 'route', 'flush', 'proto', PROTO, check=False)
    ip('nexthop', 'flush', 'protocol', PROTO, check=False)
    servers = [await asyncio.start_server(router.session, address, 179) for address in (gateway6, gateway4)]
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    loop.add_signal_handler(signal.SIGHUP, router.reconcile, True)
    router.reconcile()
    log('router state=up')
    await stop.wait()
    for server in servers:
        server.close()

asyncio.run(main())
SITEROUTER
}

# Its caller must not test its status, which would switch off errexit inside.
test_internet_locked()
{
   exec {internet_lock_fd}>>"${test_internet_lock}"
   flock -w 30 "${internet_lock_fd}"
   "$@"
}

test_internet_exists()
{
   ip netns list | grep -E "^${test_internet_ns}( |\$)" >/dev/null
}

test_internet_join_locked()
{
   local workspace="$1" control_socket_path="$2" aggregate="$3"
   local internet="ip -n ${test_internet_ns}" site index
   for command in flock ip nsenter python3 setsid tc
   do
      command -v "${command}" >/dev/null || { echo "a simulated internet requires ${command}" >&2; return 1; }
   done
   valid_workspace_control_pair "${workspace}" "${control_socket_path}" || return 2
   [[ "${aggregate}" =~ ^[23][0-9a-f]{3}(:[0-9a-f]{1,4}){0,2}::/40$ ]] || { echo "the aggregate must be a global IPv6 /40" >&2; return 2; }
   test_internet_site "$(network_fragment_from_control_socket_path "${control_socket_path}")" || return 2
   test_internet_provider "${workspace}" || { echo "the cluster has no running provider" >&2; return 1; }
   site="nsenter --net=${site_parent}"
   [[ "$(${site} ip -o link show dev vdcbr0)" =~ \ mtu\ ([0-9]+)\  && "${BASH_REMATCH[1]}" -ge "${public_ingress_mtu}" ]] ||
      { echo "a cluster joins the internet only with BGP enabled at its creation" >&2; return 1; }

   if ! test_internet_exists
   then
      # Clusters behind the shared test boundary use addresses of the same
      # range, and the host cannot send them two ways.
      [[ -z "$(ip -6 route show root "${aggregate}")" ]] || { echo "the host already has a route inside ${aggregate}" >&2; return 1; }
      ip netns add "${test_internet_ns}"
      ${internet} link set lo up
      ip netns exec "${test_internet_ns}" sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.keep_addr_on_down=1
      printf '%s\n' "${aggregate}" > "${test_internet_aggregate}"
      ip link add vdhinternet type veth peer name host netns "${test_internet_ns}"
      ip link set vdhinternet mtu "${public_ingress_mtu}" gso_max_size "${public_ingress_mtu}" gso_max_segs 1
      ip -6 addr add 2001:db8:ffff::2/64 nodad dev vdhinternet
      ip addr add 100.65.0.2/30 dev vdhinternet
      ip link set vdhinternet up
      ${internet} link set host mtu "${public_ingress_mtu}" gso_max_size "${public_ingress_mtu}" gso_max_segs 1
      ${internet} -6 addr add 2001:db8:ffff::1/64 nodad dev host
      ${internet} addr add 100.65.0.1/30 dev host
      ${internet} link set host up
      ip -6 route replace "${aggregate}" via 2001:db8:ffff::1 dev vdhinternet src 2001:db8:ffff::2
   elif [[ "$(<"${test_internet_aggregate}")" != "${aggregate}" ]]
   then
      echo "this host's simulated internet carries $(<"${test_internet_aggregate}")" >&2
      return 1
   fi

   # Joining again repairs whatever is missing.
   if ! ${internet} link show dev "${site_link}" >/dev/null 2>&1
   then
      ${internet} link add "${site_link}" type veth peer name internet netns "${site_parent}"
      ${internet} link set "${site_link}" alias "${workspace}" mtu "${public_ingress_mtu}" gso_max_size "${public_ingress_mtu}" gso_max_segs 1
   fi
   [[ "$(${internet} -o link show dev "${site_link}")" == *"alias ${workspace}"* ]] || { echo "the site link belongs to another cluster" >&2; return 1; }
   ${internet} -6 addr replace "${site_transit6}::1/64" nodad dev "${site_link}"
   ${internet} addr replace "${site_transit4}.1/30" dev "${site_link}"
   ${site} ip link set internet mtu "${public_ingress_mtu}" gso_max_size "${public_ingress_mtu}" gso_max_segs 1
   ${site} ip -6 addr replace "${site_transit6}::2/64" nodad dev internet
   ${site} ip addr replace "${site_transit4}.2/30" dev internet
   ${site} ip link set internet up
   # A flow stays on one machine while its machines stay the same. A kernel
   # built without IPv4 multipath has no IPv4 policy, and sends all IPv4 to the
   # first machine that announces it.
   ${site} sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.fib_multipath_hash_policy=1
   if ${site} test -e /proc/sys/net/ipv4/fib_multipath_hash_policy
   then
      ${site} sysctl -q -w net.ipv4.fib_multipath_hash_policy=1
   fi
   ${site} ip -6 route replace default via "${site_transit6}::1" dev internet
   ${site} ip route replace default via "${site_transit4}.1" dev internet

   # The site's own addresses, and only its own sources.
   local slice source priority="$((1000 + site_domain))"
   while ${internet} -6 rule del priority "${priority}" 2>/dev/null; do :; done
   while ${internet} rule del priority "${priority}" 2>/dev/null; do :; done
   while ${internet} -6 rule del priority "$((priority + 1000))" 2>/dev/null; do :; done
   slice="$(python3 -c 'import ipaddress, sys
aggregate = ipaddress.IPv6Network(sys.argv[1])
for tag in (0, int(sys.argv[2])): print(ipaddress.IPv6Network((int(aggregate.network_address) + (tag << 80), 48)))' "${aggregate}" "${site_fragment}")"
   for source in "${site_global6}::/64" ${slice}
   do
      ${internet} -6 rule add priority "${priority}" iif "${site_link}" from "${source}" lookup main
   done
   ${internet} -6 rule add priority "$((priority + 1000))" iif "${site_link}" blackhole
   ${internet} rule add priority "${priority}" iif "${site_link}" from 10.0.0.0/8 blackhole

   if ! site_router_process "$(cat "${workspace}/virtual-datacenter.site-router.pid" 2>/dev/null)" "${workspace}"
   then
      # It lives in the provider's cgroup, so that it cannot outlive the cluster.
      local gateway6=fd00:10
      [[ "${site_domain}" -eq 0 ]] || gateway6+=":$(printf '%x' "${site_domain}")"
      local -a router=(nsenter --net="${site_parent}" bash "$0" --site-router "${workspace}" "${site_domain}" "${gateway6}::1" "10.0.${site_domain}.1"
         "${site_transit6}" "${site_transit4}" "${site_link}" "${test_internet_ns}" "${aggregate}")
      setsid bash -c 'echo $$ > "$1"; echo $$ > "$2"; shift 2; exec "$@"' _ \
         "/sys/fs/cgroup$(cut -d: -f3 "/proc/${site_provider}/cgroup")/cgroup.procs" "${workspace}/virtual-datacenter.site-router.pid" \
         "${router[@]}" >> "${workspace}/site-router.log" 2>&1 < /dev/null {internet_lock_fd}>&- &
      for index in $(seq 1 100)
      do
         [[ ! -s "${workspace}/site-router.json" ]] || break
         sleep .1
      done
      site_router_process "$(cat "${workspace}/virtual-datacenter.site-router.pid" 2>/dev/null)" "${workspace}" && [[ -s "${workspace}/site-router.json" ]] ||
         { echo "the site router did not start: $(tail -n 3 "${workspace}/site-router.log")" >&2; return 1; }
   fi
   test_internet_apply "${workspace}"
}

# Puts the link of a site into the state its file asks for.
test_internet_apply()
{
   local workspace="$1" up=1 delay=0 loss=0 state="${1}/virtual-datacenter.site"
   if [[ -s "${state}" ]]
   then
      read -r up delay loss < <(python3 -c 'import json, sys
held = json.load(open(sys.argv[1]))
print(int(held["up"]), held["delayMs"], held["lossPermille"])' "${state}")
   fi
   local internet="ip -n ${test_internet_ns}"
   tc -n "${test_internet_ns}" qdisc del dev "${site_link}" root 2>/dev/null || true
   nsenter --net="${site_parent}" tc qdisc del dev internet root 2>/dev/null || true
   if [[ "${delay}" -gt 0 || "${loss}" -gt 0 ]]
   then
      # The delay is the round trip: half of it in each direction.
      local -a shape=(netem limit 100000 delay "$((delay * 500))us" loss "$((loss / 10)).$((loss % 10))%")
      tc -n "${test_internet_ns}" qdisc add dev "${site_link}" root "${shape[@]}"
      nsenter --net="${site_parent}" tc qdisc add dev internet root "${shape[@]}"
   fi
   if [[ "${up}" == 1 ]]
   then
      ${internet} link set "${site_link}" up
      ${internet} -6 route replace "${site_global6}::/64" via "${site_transit6}::2" dev "${site_link}"
   else
      ${internet} link set "${site_link}" down
   fi
   # A link that went down took the site's routes with it.
   site_router_signal HUP "$(<"${workspace}/virtual-datacenter.site-router.pid")" "${workspace}"
   printf 'fault-site domain=%s up=%s delayMs=%s lossPermille=%s atMs=%s monotonicMs=%s\n' "${site_domain}" "${up}" "${delay}" "${loss}" \
      "$(date +%s%3N)" "$(fault_monotonic_ms)" >> "${workspace}/fault-events.log"
}

test_internet_set_locked()
{
   local workspace="$1" control_socket_path="$2" up="$3" delay="$4" loss="$5" preference="$6" value
   valid_workspace_control_pair "${workspace}" "${control_socket_path}" || return 2
   [[ "${up}" == 0 || "${up}" == 1 ]] || return 2
   for value in "${delay}" "${loss}" "${preference}"
   do
      [[ "${value}" =~ ^(0|[1-9][0-9]{0,4})$ ]] || return 2
   done
   [[ "${loss}" -le 1000 && "${preference}" -le 1000 ]] || return 2
   test_internet_site "$(network_fragment_from_control_socket_path "${control_socket_path}")" || return 2
   test_internet_provider "${workspace}" || return 1
   site_router_process "$(cat "${workspace}/virtual-datacenter.site-router.pid" 2>/dev/null)" "${workspace}" ||
      { echo "the cluster has not joined the simulated internet" >&2; return 1; }
   atomic_site_state "${workspace}/virtual-datacenter.site" \
      "{\"up\": $([[ "${up}" == 1 ]] && echo true || echo false), \"delayMs\": ${delay}, \"lossPermille\": ${loss}, \"preference\": ${preference}}"
   test_internet_apply "${workspace}"
}

atomic_site_state()
{
   printf '%s\n' "$2" > "$1.$$.tmp" && mv -f "$1.$$.tmp" "$1"
}

# Works without the provider too, whose namespace takes the other link end with
# it. The last site to leave removes the internet.
test_internet_leave_locked()
{
   local workspace="$1" control_socket_path="$2" internet="ip -n ${test_internet_ns}" router=""
   test_internet_site "$(network_fragment_from_control_socket_path "${control_socket_path}")" || return 2
   router="$(cat "${workspace}/virtual-datacenter.site-router.pid" 2>/dev/null)" || true
   if site_router_signal TERM "${router}" "${workspace}"
   then
      for _ in $(seq 1 50)
      do
         site_router_process "${router}" "${workspace}" || break
         sleep .1
      done
      site_router_signal KILL "${router}" "${workspace}" || true
   fi
   test_internet_exists || return 0
   if [[ "$(${internet} -o link show dev "${site_link}" 2>/dev/null)" == *"alias ${workspace}"* ]]
   then
      # The link goes by itself while the kernel clears a dead provider's namespace.
      ${internet} link del "${site_link}" 2>/dev/null || ! ${internet} link show dev "${site_link}" >/dev/null 2>&1 || return 1
      while ${internet} -6 rule del priority "$((1000 + site_domain))" 2>/dev/null; do :; done
      while ${internet} -6 rule del priority "$((2000 + site_domain))" 2>/dev/null; do :; done
      while ${internet} rule del priority "$((1000 + site_domain))" 2>/dev/null; do :; done
   fi
   ! ${internet} -o link show type veth | grep -E ' site[0-9]+@' >/dev/null || return 0
   ip link del vdhinternet 2>/dev/null || true
   ip netns del "${test_internet_ns}"
   rm -f "${test_internet_aggregate}"
}

# Pure disruption: signal one container's init process inside one fake
# machine. Mothership has already validated the request and proved that the
# container belongs to that machine. This only reads the machine's cgroup and
# /proc views and sends one signal through a pidfd; it writes no Prodigy-owned
# state (no cgroup, mount, storage, link, BPF or runtime file) and repairs
# nothing. Recovery belongs to the machine's Neuron.
fault_kill_container()
{
   [[ "$#" -eq 4 && "${EUID}" -eq 0 ]] || return 2
   local workspace="$1" index="$2" uuid="$3" signal_name="$4"
   valid_workspace "${workspace}" || return 2
   [[ "${index}" =~ ^[1-9][0-9]*$ && "${uuid}" =~ ^[1-9][0-9]{0,38}$ ]] || return 2
   [[ "${signal_name}" == KILL || "${signal_name}" == TERM ]] || return 2

   local pid_path="${workspace}/virtual-datacenter.pid"
   local runtime_path="${workspace}/virtual-datacenter.runtime"
   [[ -r "${pid_path}" && -r "${runtime_path}" ]] || return 1
   local provider_pid="$(<"${pid_path}")"
   provider_process "${provider_pid}" "${workspace}" || return 1
   local runtime_identity=""
   runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
   local -a machine_pids=()
   mapfile -t machine_pids < "${runtime_path}"
   [[ "${index}" -le "${#machine_pids[@]}" ]] || return 2
   local machine_pid="${machine_pids[$((index - 1))]}"
   [[ "${machine_pid}" =~ ^[1-9][0-9]*$ && -r "/proc/${machine_pid}/stat" ]] || return 1

   local receipt=""
   receipt="$(python3 - "${index}" "${uuid}" "${signal_name}" "${machine_pid}" <<'PYKILLCONTAINER'
import os
from pathlib import Path
import select
import signal
import sys
import time

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def proc_start(pid):
    return int((Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[19])

def proc_ppid(pid):
    return int((Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[1])

def proc_cgroup(pid):
    rows = (Path("/proc") / str(pid) / "cgroup").read_text().splitlines()
    require(len(rows) == 1 and rows[0].startswith("0::"), "process cgroup is ambiguous")
    return rows[0][3:]

try:
    index, uuid, signal_name, machine_pid_text = sys.argv[1:]
    machine_pid = int(machine_pid_text)
    machine_start = proc_start(machine_pid)
    machine = Path("/proc") / str(machine_pid)
    require(proc_cgroup(machine_pid).endswith("/machine{}/prodigy-runtime".format(index)),
            "machine runtime cgroup changed")
    machine_mnt_ns = os.open(machine / "ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
    machine_cgroup_ns = os.open(machine / "ns/cgroup", os.O_RDONLY | os.O_CLOEXEC)
    # Join only the machine's mnt and cgroup namespaces to read its container
    # cgroup; this process never enters a container.
    os.setns(machine_mnt_ns, os.CLONE_NEWNS)
    os.setns(machine_cgroup_ns, os.CLONE_NEWCGROUP)
    require(proc_start(machine_pid) == machine_start and proc_cgroup(machine_pid) == "/prodigy-runtime",
            "machine identity changed before the container fault")
    leaf = Path("/sys/fs/cgroup/containers.slice/{}.slice/leaf".format(uuid))
    require(leaf.is_dir() and not leaf.is_symlink(), "container cgroup is unavailable on this machine")
    members = [int(value) for value in (leaf / "cgroup.procs").read_text().split() if value.isdigit()]
    require(len(members) > 0, "container has no live process")
    member_set = set(members)
    # The container's init is the one member whose parent lives outside the
    # container cgroup (its parent is the Neuron's launcher).
    roots = [pid for pid in members if proc_ppid(pid) not in member_set]
    require(len(roots) == 1, "container init process is ambiguous")
    target = roots[0]
    target_start = proc_start(target)
    require(proc_cgroup(target).endswith("/containers.slice/{}.slice/leaf".format(uuid)),
            "container process cgroup changed")
    pidfd = os.pidfd_open(target)
    try:
        require(proc_start(target) == target_start, "container PID identity changed before signal")
        signal.pidfd_send_signal(pidfd, signal.SIGKILL if signal_name == "KILL" else signal.SIGTERM)
        waiter = select.poll()
        waiter.register(pidfd, select.POLLIN)
        exited = bool(waiter.poll(10000))
    finally:
        os.close(pidfd)
    require(signal_name != "KILL" or exited, "container init did not exit after SIGKILL")
    print("faultKill success=1 machine={} uuid={} pid={} pidStart={} signal={} exited={} atMs={}".format(
        index, uuid, target, target_start, signal_name, int(exited), int(time.time() * 1000)))
except SystemExit:
    raise
except BaseException as error:
    print("fault-kill failed: {}".format(error), file=sys.stderr)
    raise SystemExit(1)
PYKILLCONTAINER
)" || return 1
   printf '%s\n' "${receipt}"
   printf 'fault-kill runtime=%s %s\n' "${runtime_identity}" "${receipt}" >> "${workspace}/fault-events.log"
}

case "${1:-}" in
   --recover-storage-mounts) shift; recover_storage_mounts "$@"; exit ;;
   --fault-member-storage) shift; fault_member_storage "$@"; exit ;;
   --fault-kill) shift; fault_kill_container "$@"; exit ;;
   --enter-spare) shift; enter_spare_machine "$@"; exit ;;
   --run-spare) shift; run_spare_machine "$@"; exit ;;
   --bounded-log)
      shift
      bounded_machine_log "$@"
      ;;
   --enter-machine)
      shift
      enter_machine "$@"
      ;;
   --run-machine)
      shift
      run_machine "$@"
      ;;
   --launch)
      shift
      launch_datacenter "$@"
      exit
      ;;
   --stop)
      shift
      stop_datacenter "$@"
      exit
      ;;
   --fault)
      shift
      fault_datacenter "$@"
      exit
      ;;
   --remove-machine)
      shift
      remove_datacenter_machine "$@"
      exit
      ;;
   --fault-management-endpoint)
      shift
      fault_management_endpoint "$@"
      exit
      ;;
   --arm-worker-exec-fault)
      shift
      arm_worker_exec_fault "$@"
      exit
      ;;
   --post-exec-digest-fault)
      shift
      post_exec_digest_fault "$@"
      exit
      ;;
   --configure-public-ingress-source)
      shift
      configure_public_ingress_source "$@"
      exit
      ;;
   --repair-transport)
      shift
      repair_transport "$@"
      exit
      ;;
   --site-router)
      shift
      site_router "$@"
      ;;
   --internet-join)
      shift
      [[ "$#" -eq 3 && "${EUID}" -eq 0 ]] || exit 2
      test_internet_locked test_internet_join_locked "$@"
      exit
      ;;
   --internet-set)
      shift
      [[ "$#" -eq 6 && "${EUID}" -eq 0 ]] || exit 2
      test_internet_locked test_internet_set_locked "$@"
      exit
      ;;
   --internet-leave)
      shift
      [[ "$#" -eq 2 && "${EUID}" -eq 0 ]] || exit 2
      test_internet_locked test_internet_leave_locked "$@"
      exit
      ;;
   --probe)
      shift
      probe_datacenter "$@"
      exit
      ;;
   --probe-traffic)
      shift
      probe_traffic_datacenter "$@"
      exit
      ;;
   --serve-adopt)
      # Keep adoption compatible with the 12/13 launch arguments, optional
      # BGP-underlay tail (14), and source-preserving ingress tail (15).
      [[ "$#" -eq 15 || "$#" -eq 16 || "$#" -eq 17 || "$#" -eq 18 ]] || { echo "serve-adopt requires runtime identity, operation directory, and original provider arguments" >&2; exit 2; }
      adopted_mode=1
      adopted_runtime_identity="$2"
      adopted_operation_dir="$3"
      shift 3
      ;;
   --serve)
      shift
      ;;
   *)
      echo "virtual datacenter provider requires --launch or --stop" >&2
      exit 2
      ;;
esac

if [[ "${adopted_mode}" -eq 0 && "${PRODIGY_VDC_MOUNT_NAMESPACE_READY:-0}" != "1" ]]
then
   export PRODIGY_VDC_MOUNT_NAMESPACE_READY=1
   exec unshare --mount --propagation private -- bash "$0" --serve "$@"
fi

if [[ ( "$#" -ne 12 && "$#" -ne 13 && "$#" -ne 14 && "$#" -ne 15 ) || "${EUID}" -ne 0 ]]
then
   echo "virtual datacenter provider requires workspace, machine count, brain count, MTU, fake-boundary flag, host netns inode, machine resources, storage devices, and control socket as root" >&2
   exit 2
fi

workspace="$1"
machine_count="$2"
brain_count="$3"
inter_container_mtu="$4"
fake_boundary="$5"
host_netns_inode="$6"
machine_logical_cores="$7"
machine_memory_mb="$8"
machine_storage_mb="$9"
storage_device_count="${10}"
storage_device_mb="${11}"
control_socket_path="${12}"
spare_machine_count="${13:-0}"
bgp_underlay="${14:-0}"
public_ingress_source="${15:-}"
[[ "$spare_machine_count" == 0 || "$spare_machine_count" == 1 ]]
datacenter_fragment="$(network_fragment_from_control_socket_path "${control_socket_path}")"
private_network_domain="$((datacenter_fragment - 1))"
private4_prefix="10.0.${private_network_domain}"
private4_subnet="${private4_prefix}.0/24"
private6_prefix="fd00:10"
global6_prefix="2001:db8:100"
if [[ "${private_network_domain}" -gt 0 ]]
then
   private6_prefix+=":$(printf '%x' "${private_network_domain}")"
   global6_prefix+=":$(printf '%x' "${private_network_domain}")"
fi
private6_subnet="${private6_prefix}::/64"

if ! valid_workspace_control_pair "${workspace}" "${control_socket_path}" ||
   ! [[ "${machine_count}" =~ ^[0-9]+$ ]] || [[ "${machine_count}" -lt 1 || "${machine_count}" -gt 128 ]] ||
   ! [[ "${brain_count}" =~ ^[0-9]+$ ]] || [[ "${brain_count}" -lt 1 || "${brain_count}" -gt "${machine_count}" ]] ||
   ! [[ "${inter_container_mtu}" =~ ^[0-9]+$ ]] || [[ "${inter_container_mtu}" -lt 1280 || "${inter_container_mtu}" -gt 65495 ]] ||
   [[ "${fake_boundary}" != "0" && "${fake_boundary}" != "1" ]] ||
   ! [[ "${host_netns_inode}" =~ ^[0-9]+$ ]] || [[ "${host_netns_inode}" -eq 0 ]] ||
   ! [[ "${machine_logical_cores}" =~ ^[0-9]+$ ]] || [[ "${machine_logical_cores}" -lt 1 || "${machine_logical_cores}" -gt 65535 ]] ||
   ! [[ "${machine_memory_mb}" =~ ^[0-9]+$ ]] || [[ "${machine_memory_mb}" -lt 1 || "${machine_memory_mb}" -gt 16777216 ]] ||
   ! [[ "${machine_storage_mb}" =~ ^[0-9]+$ ]] || [[ "${machine_storage_mb}" -lt 1 || "${machine_storage_mb}" -gt 1048576 ]] ||
   ! [[ "${storage_device_count}" =~ ^[0-9]+$ ]] || [[ "${storage_device_count}" -gt 16 ]] ||
   ! [[ "${storage_device_mb}" =~ ^[0-9]+$ ]] || [[ "${storage_device_mb}" -lt 1 || "${storage_device_mb}" -gt 1048576 ]] ||
   [[ "${bgp_underlay}" != "0" && "${bgp_underlay}" != "1" ]] ||
   ! [[ -z "${public_ingress_source}" || "${public_ingress_source}" =~ ^198\.18\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])(,198\.18\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4]))?$ ]] ||
   ! valid_control_socket_path "${control_socket_path}"
then
   echo "invalid virtual datacenter provider arguments" >&2
   exit 2
fi

initial_machine_count=$((machine_count - spare_machine_count))
[[ "$initial_machine_count" -ge "$brain_count" ]]
os_update_config=""
if [[ "${adopted_mode}" -eq 0 ]]
then
   os_update_config="${PRODIGY_VDC_MACHINE_OS_UPDATE:-}"
elif [[ -e "${workspace}/virtual-datacenter.os-update" ]]
then
   os_update_config="$(<"${workspace}/virtual-datacenter.os-update")"
fi
unset PRODIGY_VDC_MACHINE_OS_UPDATE
if [[ -n "${os_update_config}" ]] && ! valid_os_update_config "${os_update_config}"
then
   echo "invalid virtual datacenter machine OS update configuration" >&2
   exit 2
fi
[[ "$spare_machine_count" == 0 || ( "$storage_device_count" == 0 && "$fake_boundary" == 0 ) ]]
required=(btrfs find findmnt flock install ip mkfs.btrfs mount mountpoint mv python3 realpath rm rmdir seq setsid stat sysctl tr truncate umount unshare xargs)
[[ "$spare_machine_count" == 0 ]] || required+=(awk cp du mknod pivot_root ss touch)
# Each container flush passes through this filesystem. ext4 commits its journal
# for every one, which made a durable write several times slower than on XFS.
# XFS needs its own log, so small fixture devices keep ext4's lower overhead.
storage_filesystem=ext4
if [[ "${storage_device_count}" -ne 0 && "${storage_device_mb}" -ge 1024 ]] && command -v mkfs.xfs >/dev/null &&
   { grep -qw xfs /proc/filesystems || modprobe xfs 2>/dev/null; }
then
   storage_filesystem=xfs
fi
[[ "${storage_device_count}" -eq 0 ]] || required+=("mkfs.${storage_filesystem}")
if [[ "${fake_boundary}" == "1" ]]
then
   # ethtool disables TX checksum offload on the owned boundary edge.
   required+=(bpftool ethtool ip6tables iptables sysctl tc)
fi
for command in "${required[@]}"
do
   command -v "${command}" >/dev/null || {
      echo "virtual datacenter provider requires ${command}" >&2
      exit 2
   }
done

# A fresh provider must not reuse the guest-visible netns handle directory:
# netns names are kernel mounts and a reboot can leave stale pathname tombstones.
provider_netns_handle_root=/run/netns
fresh_provider_netns_handles || { echo "fresh provider netns handle mount is unsafe" >&2; exit 1; }

if [[ "$(stat -Lc %i /proc/self/ns/net)" != "${host_netns_inode}" ]]
then
   echo "virtual datacenter provider did not start in the declared host network namespace" >&2
   exit 2
fi

# This is deliberately after the initial mount-namespace reexec.  It closes the
# launch/arm race until the provider has published its durable identity/runtime.
workspace_startup_lock_fd=""
adopter_pre_ready_failure()
{
   local stage="$1" status="$2" temporary=""
   if [[ "${adopted_mode}" -eq 1 && -d "${adopted_operation_dir}" && ! -L "${adopted_operation_dir}" ]]
   then
      temporary="${adopted_operation_dir}/adopter-pre-ready-failure.$$.tmp"
      printf 'stage=%s status=%s\n' "${stage}" "${status}" > "${temporary}" 2>/dev/null &&
         mv -f "${temporary}" "${adopted_operation_dir}/adopter-pre-ready-failure" 2>/dev/null || true
   fi
}
pair_lock_workspace "${workspace}" workspace_startup_lock_fd || { status="$?"; adopter_pre_ready_failure "workspace-lock" "${status}"; exit "${status}"; }
if pair_workspace_reset_flagged "${workspace}"
then
   pair_unlock_workspace "${workspace_startup_lock_fd}"
   adopter_pre_ready_failure "workspace-reset" 1
   exit 1
fi

pid="$$"
runtime_identity="${pid}"
if [[ "${adopted_mode}" -eq 1 ]]
then
   [[ "${adopted_runtime_identity}" =~ ^[0-9]+$ && "${adopted_runtime_identity}" -gt 1 && -d "${adopted_operation_dir}" ]] || {
      adopter_pre_ready_failure "adopted-identity" 2; echo "invalid adopted provider identity" >&2; exit 2;
   }
   runtime_identity="${adopted_runtime_identity}"
fi
underlay_mtu=$((inter_container_mtu + 40))
# Public wormholes and a BGP-enabled cluster's underlay require
# a standard 1500-byte underlay even when their containers use the 1448-byte
# inner budget. Other private-only fixtures retain the selected inner MTU plus
# IPv6 encapsulation overhead.
if [[ ( "${fake_boundary}" == "1" || "${bgp_underlay}" == "1" ) && "${underlay_mtu}" -lt "${public_ingress_mtu}" ]]
then
   underlay_mtu="${public_ingress_mtu}"
fi
parent_ns="pvd-p-${runtime_identity}"
filesystem_root="/mnt/prodigy-vdc-${runtime_identity}"
filesystem_image="${workspace}/virtual-datacenter.btrfs"
machine_bpffs_root="${filesystem_root}/machine-bpffs"
cgroup_scope=""
cgroup_control=""
cgroup_lock=""
cgroup_root=""
provisioned_path="${workspace}/virtual-datacenter.provisioned"
members_provisioned_path="${workspace}/virtual-datacenter.members-provisioned"
seed_runtime_path="${workspace}/virtual-datacenter.seed-runtime"
ready_path="${workspace}/virtual-datacenter.ready"
runtime_path="${workspace}/virtual-datacenter.runtime"
pid_path="${workspace}/virtual-datacenter.pid"
failure_path="${workspace}/virtual-datacenter.failure"
manifest_path="${workspace}/test-cluster-manifest.json"
cleanup_receipt_path="${workspace}/virtual-datacenter.cleanup"
boundary_lock="/run/prodigy-virtual-datacenter.boundary.lock"
boundary_owned=0
boundary_bpffs="${workspace}/boundary-bpffs"
interface_suffix="$(vdc_interface_suffix "${runtime_identity}")" || exit 2
host_edge="vdh${interface_suffix}"
parent_edge="vdp${interface_suffix}"
child_names=()
machine_pids=()
machine_exit_held=()
machine_removed=()
site_gateway=1
storage_mounts=()
filesystem_size_bytes=$(( (machine_storage_mb * machine_count + 4096) * 1048576 ))
host_ipv4_forward=""
host_ipv6_forward=""
cleaned=0
adoption_committed=0
recovering_machine=0
recovery_operation_id=""
recovery_launch_started=0
recovery_failed=0
identity_path="${workspace}/virtual-datacenter.identity"

atomic_write()
{
   local path="$1"
   local temporary="${path}.${pid}.tmp"
   shift
   printf '%b' "$*" > "${temporary}"
   mv -f "${temporary}" "${path}"
}

machine_bpffs_path()
{
   local index="$1"
   [[ "${index}" =~ ^[1-9][0-9]*$ && "${index}" -le "${machine_count}" ]]
   printf '%s/machine%s\n' "${machine_bpffs_root}" "${index}"
}

valid_machine_bpffs()
{
   local index="$1"
   local path=""
   path="$(machine_bpffs_path "${index}")" || return 1
   [[ "${path}" == "${machine_bpffs_root}/machine${index}" && -d "${path}" && ! -L "${path}" ]] || return 1
   mountpoint -q "${path}" || return 1
   [[ "$(findmnt -n -o FSTYPE -T "${path}")" == "bpf" ]]
}

vdc_owned_resources_absent()
{
   local child_ns="" storage_mount="" index="" machine_bpffs="" current=""
   [[ ! -e "/run/netns/${parent_ns}" && ! -L "/run/netns/${parent_ns}" ]] || return 1
   for child_ns in "${child_names[@]}"
   do
      [[ ! -e "/run/netns/${child_ns}" && ! -L "/run/netns/${child_ns}" ]] || return 1
   done
   for storage_mount in "${storage_mounts[@]}"
   do
      mountpoint -q "${storage_mount}" && return 1
   done
   for index in $(seq "${machine_count}" -1 1)
   do
      machine_bpffs="$(machine_bpffs_path "${index}")" || return 1
      mountpoint -q "${machine_bpffs}" && return 1
   done
   mountpoint -q "${filesystem_root}" && return 1
   [[ ! -e "${filesystem_root}" && ! -L "${filesystem_root}" &&
      ! -e "${filesystem_image}" && ! -L "${filesystem_image}" ]] || return 1
   compgen -G "${workspace}/machine*.storage*.ext4" >/dev/null && return 1
   compgen -G "${workspace}/machine*.storage*.xfs" >/dev/null && return 1
   [[ ! -e "${control_socket_path}" && ! -L "${control_socket_path}" &&
      ! -e "${control_socket_path%/*}" && ! -L "${control_socket_path%/*}" ]] || return 1

   if [[ "${boundary_owned}" == 1 ]]
   then
      ip link show dev "${host_edge}" >/dev/null 2>&1 && return 1
      mountpoint -q "${boundary_bpffs}" && return 1
      [[ ! -e "${boundary_bpffs}" && ! -L "${boundary_bpffs}" ]] || return 1
      iptables -C FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT >/dev/null 2>&1 && return 1
      iptables -C FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 && return 1
      iptables -t nat -C POSTROUTING ! -s 172.31.0.0/30 -d 198.18.0.0/16 -o "${host_edge}" -j SNAT --to-source 172.31.0.1 >/dev/null 2>&1 && return 1
      iptables -t nat -S POSTROUTING | grep -F -- "prodigy-public-ingress-${runtime_identity}" >/dev/null && return 1
      iptables -t nat -C POSTROUTING -s 172.31.0.2/32 ! -o "${host_edge}" -j MASQUERADE >/dev/null 2>&1 && return 1
      ip6tables -C FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT >/dev/null 2>&1 && return 1
      ip6tables -C FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 && return 1
      vdc_ipv6_masquerade_absent || return 1
      ip -o route show exact 198.18.0.0/16 2>/dev/null | grep -F "via 172.31.0.2 dev ${host_edge}" >/dev/null && return 1
      ip -o -6 route show exact 2602:fac0:0:12ab:34cd::/88 2>/dev/null | grep -F "via fd00:31::2 dev ${host_edge}" >/dev/null && return 1
      ip -6 rule show priority 32700 2>/dev/null | grep -F "to 2602:fac0:0:12ab:34cd::/88 lookup main" >/dev/null && return 1
      ip -o route show exact "${private4_subnet}" 2>/dev/null | grep -F "via 172.31.0.2 dev ${host_edge}" >/dev/null && return 1
      if [[ -n "${host_ipv4_forward}" ]]
      then
         current="$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" || return 1
         [[ "${current}" == "${host_ipv4_forward}" ]] || return 1
      fi
      if [[ -n "${host_ipv6_forward}" ]]
      then
         current="$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null)" || return 1
         [[ "${current}" == "${host_ipv6_forward}" ]] || return 1
      fi
   fi
}

vdc_ipv6_masquerade_absent()
{
   local source
   for source in 2602:fac0:0:12ab:34cd::/88 fd00:31::2/128
   do
      if ip6tables -t nat -C POSTROUTING -s "${source}" -j MASQUERADE >/dev/null 2>&1
      then
         return 1
      else
         [[ "$?" == 1 ]] || return 1
      fi
   done
}

cleanup()
{
   local status="$?"
   if [[ "${cleaned}" -eq 1 ]]
   then
      return
   fi
   cleaned=1
   # Drop only the handlers that would re-enter. Stop sends TERM to this whole
   # process group and may send it again; with default dispositions a second
   # signal would end this shell mid-teardown and strand what it had not yet
   # released. Ignore them until cleanup has finished.
   trap - ERR EXIT
   trap '' HUP INT TERM
   # Before C++ commits the matching operation receipt, this process has only
   # observed retained resources. Leaving must return sole ownership to the
   # frozen original supervisor without touching its roots, cgroups, or links.
   if [[ "${adopted_mode}" -eq 1 && "${adoption_committed}" -eq 0 ]]
   then
      exit "${status}"
   fi
   set +e

   # In adopted mode these pids came from the runtime file; in either mode a
   # machine may have exited and its pid been reused. Signal only proven ones.
   local machine_index=0
   for machine_pid in "${machine_pids[@]}"
   do
      machine_index=$((machine_index + 1))
      provider_machine_process "${machine_pid}" "${machine_index}" || continue
      kill -TERM -- "-${machine_pid}" >/dev/null 2>&1 || true
      kill -TERM "${machine_pid}" >/dev/null 2>&1 || true
   done
   sleep 0.2
   machine_index=0
   for machine_pid in "${machine_pids[@]}"
   do
      machine_index=$((machine_index + 1))
      if provider_machine_process "${machine_pid}" "${machine_index}"
      then
         kill -KILL -- "-${machine_pid}" >/dev/null 2>&1 || true
         kill -KILL "${machine_pid}" >/dev/null 2>&1 || true
      fi
      [[ ! "${machine_pid}" =~ ^[1-9][0-9]*$ ]] || wait "${machine_pid}" >/dev/null 2>&1 || true
   done

   if [[ "${boundary_owned}" == 1 ]]
   then
      if [[ -s "${workspace}/virtual-datacenter.public-ingress-source" ]]; then
         public_ingress_policy "${workspace}" "${runtime_identity}" "" "" "" "" cleanup
      fi
      iptables -D FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT >/dev/null 2>&1 || true
      iptables -D FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 || true
      iptables -t nat -D POSTROUTING ! -s 172.31.0.0/30 -d 198.18.0.0/16 -o "${host_edge}" -j SNAT --to-source 172.31.0.1 >/dev/null 2>&1 || true
      iptables -t nat -D POSTROUTING -s 172.31.0.2/32 ! -o "${host_edge}" -j MASQUERADE >/dev/null 2>&1 || true
      ip route del 198.18.0.0/16 via 172.31.0.2 dev "${host_edge}" >/dev/null 2>&1 || true
      ip -6 route del 2602:fac0:0:12ab:34cd::/88 via fd00:31::2 dev "${host_edge}" >/dev/null 2>&1 || true
      ip -6 rule del priority 32700 to 2602:fac0:0:12ab:34cd::/88 lookup main >/dev/null 2>&1 || true
      ip route del "${private4_subnet}" via 172.31.0.2 dev "${host_edge}" >/dev/null 2>&1 || true
      ip6tables -D FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT >/dev/null 2>&1 || true
      ip6tables -D FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 || true
      ip6tables -t nat -D POSTROUTING -s 2602:fac0:0:12ab:34cd::/88 -j MASQUERADE >/dev/null 2>&1 || true
      ip6tables -t nat -D POSTROUTING -s fd00:31::2/128 -j MASQUERADE >/dev/null 2>&1 || true
      [[ -z "${host_ipv4_forward}" ]] || sysctl -q -w "net.ipv4.ip_forward=${host_ipv4_forward}" >/dev/null 2>&1 || true
      [[ -z "${host_ipv6_forward}" ]] || sysctl -q -w "net.ipv6.conf.all.forwarding=${host_ipv6_forward}" >/dev/null 2>&1 || true
      local owned_host_edge="" owned_parent_edge=""
      if vdc_resolve_owned_boundary "${runtime_identity}" owned_host_edge owned_parent_edge
      then
         ip link del "${owned_host_edge}" >/dev/null 2>&1 || true
      fi
      mountpoint -q "${boundary_bpffs}" && umount "${boundary_bpffs}" >/dev/null 2>&1 || true
      rm -rf "${boundary_bpffs}" >/dev/null 2>&1 || true
   fi

   for child_ns in "${child_names[@]}"
   do
      ip netns pids "${child_ns}" 2>/dev/null | xargs -r kill -KILL >/dev/null 2>&1 || true
      ip netns del "${child_ns}" >/dev/null 2>&1 || true
   done
   ip netns pids "${parent_ns}" 2>/dev/null | xargs -r kill -KILL >/dev/null 2>&1 || true
   ip netns del "${parent_ns}" >/dev/null 2>&1 || true

   for storage_mount in "${storage_mounts[@]}"
   do
      mountpoint -q "${storage_mount}" && umount "${storage_mount}" >/dev/null 2>&1 || true
   done
   for index in $(seq "${machine_count}" -1 1)
   do
      machine_bpffs="$(machine_bpffs_path "${index}")" || continue
      mountpoint -q "${machine_bpffs}" && umount "${machine_bpffs}" >/dev/null 2>&1 || true
   done
   mountpoint -q "${filesystem_root}" && umount "${filesystem_root}" >/dev/null 2>&1 || true
   rm -rf "${filesystem_root}" >/dev/null 2>&1 || true
   rm -f "${filesystem_image}" "${workspace}"/machine*.storage*.ext4 "${workspace}"/machine*.storage*.xfs >/dev/null 2>&1 || true

   [[ -z "${cgroup_control}" || ! -w "${cgroup_control}/cgroup.procs" ]] || printf '%s\n' "${pid}" > "${cgroup_control}/cgroup.procs" 2>/dev/null || true
   if [[ -n "${cgroup_root}" ]]; then
      [[ ! -e "${cgroup_root}/cgroup.kill" ]] || printf '1\n' > "${cgroup_root}/cgroup.kill" 2>/dev/null || true
      find "${cgroup_root}" -depth -type d -exec rmdir {} \; >/dev/null 2>&1 || true
   fi
   [[ -z "${cgroup_scope}" ]] || restore_cgroup_scope_if_idle
   rm -f "${ready_path}" "${seed_runtime_path}" "${runtime_path}" >/dev/null 2>&1 || true
   rm -f -- "${control_socket_path}" >/dev/null 2>&1 || true
   rmdir -- "${control_socket_path%/*}" >/dev/null 2>&1 || true
   if vdc_owned_resources_absent && { [[ "${boundary_owned}" == 0 ]] || { rm -f -- "${boundary_lock}/owner" && rmdir -- "${boundary_lock}"; }; }
   then
      atomic_write "${cleanup_receipt_path}" "$(vdc_cleanup_receipt_text "${runtime_identity}")\n" || exit 1
   else
      atomic_write "${cleanup_receipt_path}" \
         "version=1\nruntimeIdentity=${runtime_identity}\ncleanup=failed\n" || true
      exit 1
   fi
   exit "${status}"
}

failed()
{
   local status="$1"
   local line="$2"
   atomic_write "${failure_path}" "provider failed status=${status} line=${line}\n"
   adopter_pre_ready_failure "provider-runtime-line-${line}" "${status}"
   exit "${status}"
}

trap 'failed "$?" "$LINENO"' ERR
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 129' HUP
trap 'exit 143' TERM

if [[ "${adopted_mode}" -eq 0 ]]
then
# Publish this provider before it creates anything. A stop that arrives while
# bootstrap stalls finds and releases what was already created only through
# the PID and runtime identity.
atomic_write "${pid_path}" "${pid}\n"
atomic_write "${identity_path}" "${runtime_identity}\n"
if [[ "${fake_boundary}" == 1 ]]; then
   # A second provider shares the host's synthetic prefixes. Reject it before
   # creating a VDC. Only the provider that acquired the boundary can clean it.
   mkdir -- "${boundary_lock}" || {
      echo "public test boundary is already owned or unavailable ($(vdc_boundary_owner_summary "${boundary_lock}"))" >&2
      failed 1 "$LINENO"
   }
   # These two shared rules have no interface identity. Never add a duplicate
   # or let the EXIT handler remove a previous deployment's rule.
   if ! vdc_ipv6_masquerade_absent; then
      rmdir -- "${boundary_lock}"
      echo "public test boundary IPv6 masquerade rules remain or could not be checked" >&2
      failed 1 "$LINENO"
   fi
   boundary_owned=1
   printf 'runtimeIdentity=%s\nworkspace=%s\n' "${runtime_identity}" "${workspace}" > "${boundary_lock}/owner"
fi
mkdir -p "${workspace}/boot" "${workspace}/transport-tls" "${filesystem_root}"
install -d -m 0700 "${control_socket_path%/*}"
rm -f "${provisioned_path}" "${members_provisioned_path}" "${seed_runtime_path}" "${ready_path}" "${runtime_path}" "${failure_path}" "${manifest_path}" "${cleanup_receipt_path}" "${control_socket_path}"
if [[ "$spare_machine_count" == 1 ]]; then
   for _ in $(seq 1 100); do
      [[ ! -r "$workspace/spare-bootstrap/ready" ]] || break
      sleep .1
   done
   [[ -r "$workspace/spare-bootstrap/ready" ]]
fi
machine_memory_bytes=$(( machine_memory_mb * 1048576 ))
machine_storage_bytes=$(( machine_storage_mb * 1048576 ))
truncate -s "${filesystem_size_bytes}" "${filesystem_image}"
mkfs.btrfs -f "${filesystem_image}" >/dev/null
mount -o loop "${filesystem_image}" "${filesystem_root}"
mkdir -p "${filesystem_root}/machines" "${machine_bpffs_root}"
btrfs quota enable -s "${filesystem_root}"
rm -f "${workspace}/virtual-datacenter.os-update"
if [[ -n "${os_update_config}" ]]
then
   printf '%s\n' "${os_update_config}" > "${workspace}/virtual-datacenter.os-update.${pid}.tmp"
   mv -f "${workspace}/virtual-datacenter.os-update.${pid}.tmp" "${workspace}/virtual-datacenter.os-update"
fi

resolve_cgroup_scope
cgroup_root="${cgroup_scope}/prodigy-vdc-${runtime_identity}"
# Record the cgroup before delegating the scope or creating it.
atomic_write "${workspace}/virtual-datacenter.cgroup" "${cgroup_root}\n"
prepare_cgroup_scope
[[ "${cgroup_root}" == "${cgroup_scope}/prodigy-vdc-${runtime_identity}" ]]
mkdir -p "${cgroup_root}/provider"
for controller in cpuset cpu memory pids
do
   printf '+%s\n' "${controller}" > "${cgroup_root}/cgroup.subtree_control"
done
for index in $(seq 1 "${machine_count}")
do
   mkdir -p "${cgroup_root}/machine${index}" "${workspace}/machines/${index}/root"
   btrfs subvolume create "${filesystem_root}/machines/${index}" >/dev/null
   btrfs qgroup limit "${machine_storage_bytes}" "${filesystem_root}/machines/${index}"
   machine_bpffs="$(machine_bpffs_path "${index}")"
   mkdir -m 0700 "${machine_bpffs}"
   mount -t bpf bpf "${machine_bpffs}"
   valid_machine_bpffs "${index}"
   storage_root="${filesystem_root}/storage/${index}"
   mkdir -p "${storage_root}"
   for device in $(seq 1 "${storage_device_count}")
   do
      storage_mount="${storage_root}/${device}"
      storage_image="${workspace}/machine${index}.storage${device}.${storage_filesystem}"
      mkdir "${storage_mount}"
      truncate -s "$((storage_device_mb * 1048576))" "${storage_image}"
      if [[ "${storage_filesystem}" == xfs ]]
      then
         mkfs.xfs -q -f "${storage_image}"
         mount_xfs_storage_image "${storage_image}" "${storage_mount}"
      else
         mkfs.ext4 -F "${storage_image}" >/dev/null
         mount -o loop "${storage_image}" "${storage_mount}"
      fi
      storage_mounts+=("${storage_mount}")
   done
   printf '%s %s\n' "$((machine_logical_cores * 100000))" 100000 > "${cgroup_root}/machine${index}/cpu.max"
   printf '%s\n' "${machine_memory_bytes}" > "${cgroup_root}/machine${index}/memory.max"
   printf '%s\n' 32768 > "${cgroup_root}/machine${index}/pids.max"
   if [[ -n "${os_update_config}" && "$index" -le "$initial_machine_count" ]]
   then
      read -r os_id os_version _ <<< "${os_update_config}"
      install -d -m 0755 "${workspace}/machines/${index}/os-update"
      printf 'ID=%s\nVERSION_ID=%s\n' "${os_id}" "${os_version}" > "${workspace}/machines/${index}/os-update/os-release"
   fi
   if [[ "$spare_machine_count" == 1 ]]; then
      mkdir -p "${workspace}/machines/${index}/var/log/prodigy"
      if [[ "$index" -le "$brain_count" ]]; then
         install -d -m 0700 "${workspace}/machines/${index}/var/lib/prodigy/ssh"
         install -m 0600 "${workspace}/spare-bootstrap/client-private" "${workspace}/machines/${index}/var/lib/prodigy/ssh/bootstrap_ed25519"
         install -m 0644 "${workspace}/spare-bootstrap/client-public" "${workspace}/machines/${index}/var/lib/prodigy/ssh/bootstrap_ed25519.pub"
      elif [[ "$index" -gt "$initial_machine_count" ]]; then
         prepare_spare_root "$index"
      fi
   fi
done
printf '%s\n' "${pid}" > "${cgroup_root}/provider/cgroup.procs"

ip netns add "${parent_ns}"
ip netns exec "${parent_ns}" ip link set lo up
if [[ "$(ip netns exec "${parent_ns}" stat -Lc %i /proc/self/ns/net)" == "${host_netns_inode}" ]]
then
   echo "virtual datacenter parent namespace matches host" >&2
   exit 1
fi

ip netns exec "${parent_ns}" ip link add vdcbr0 type bridge
# Pin the generated address before any machine can cache this gateway. Linux
# otherwise chooses a member port's MAC again when a later transit joins.
bridge_mac="$(ip -n "${parent_ns}" -j link show vdcbr0 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')"
[[ "$bridge_mac" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]]
ip -n "${parent_ns}" link set vdcbr0 address "$bridge_mac"
ip netns exec "${parent_ns}" ip link set dev vdcbr0 type bridge mcast_snooping 0
ip netns exec "${parent_ns}" ip link set vdcbr0 mtu "${underlay_mtu}" gso_max_size "${underlay_mtu}" gso_max_segs 1 gro_max_size "${underlay_mtu}" gso_ipv4_max_size "${underlay_mtu}" gro_ipv4_max_size "${underlay_mtu}"
ip netns exec "${parent_ns}" ip addr add "${private4_prefix}.1/24" dev vdcbr0
ip netns exec "${parent_ns}" ip -6 addr add "${private6_prefix}::1/64" nodad dev vdcbr0
if [[ "${fake_boundary}" == "1" ]]
then
   ip netns exec "${parent_ns}" ip -6 addr add 2602:fac0:0:12ab:ffff::1/64 nodad dev vdcbr0
else
   ip netns exec "${parent_ns}" ip -6 addr add "${global6_prefix}::1/64" nodad dev vdcbr0
fi
ip netns exec "${parent_ns}" ip link set vdcbr0 up
# The VDC parent is the owned IPv6 router for its children. Nothing may
# toggle this shared namespace setting or try to restore it during cleanup.
ip netns exec "${parent_ns}" sysctl -q -w net.ipv6.conf.all.forwarding=1

for index in $(seq 1 "${machine_count}")
do
   child_ns="pvd-m${index}-${pid}"
   parent_if="vp${index}"
   child_if="vc${index}"
   host_octet=$((9 + index))
   child_names+=("${child_ns}")
   ip netns add "${child_ns}"
   ip netns exec "${child_ns}" ip link set lo up
   # Machine provisioning: a fake machine's host-network workloads bind low
   # ports and open many client connections, as on a provisioned production
   # host. Both sysctls are per network namespace. net.core.rmem_max and
   # wmem_max are not (Linux 7.x exposes them read-only outside init_net), so
   # a fake machine inherits the host's socket buffer ceilings and the
   # provider never writes them.
   ip netns exec "${child_ns}" sysctl -q -w net.ipv4.ip_unprivileged_port_start=0
   ip netns exec "${child_ns}" sysctl -q -w net.ipv4.ip_local_port_range="1024 65535"
   ip netns exec "${parent_ns}" ip link add "${parent_if}" type veth peer name "${child_if}"
   ip netns exec "${parent_ns}" ip link set "${parent_if}" mtu "${underlay_mtu}" gso_max_size "${underlay_mtu}" gso_max_segs 1 gro_max_size "${underlay_mtu}" gso_ipv4_max_size "${underlay_mtu}" gro_ipv4_max_size "${underlay_mtu}"
   ip netns exec "${parent_ns}" ip link set "${parent_if}" master vdcbr0
   ip netns exec "${parent_ns}" ip link set "${parent_if}" up
   ip netns exec "${parent_ns}" ip link set "${child_if}" netns "${child_ns}"
   ip netns exec "${child_ns}" ip link set "${child_if}" name bond0
   ip netns exec "${child_ns}" ip link set bond0 mtu "${underlay_mtu}" gso_max_size "${underlay_mtu}" gso_max_segs 1 gro_max_size "${underlay_mtu}" gso_ipv4_max_size "${underlay_mtu}" gro_ipv4_max_size "${underlay_mtu}"
   ip netns exec "${child_ns}" ip link set bond0 up
   ip netns exec "${child_ns}" ip addr add "${private4_prefix}.${host_octet}/24" dev bond0
   ip netns exec "${child_ns}" ip -6 addr add "${private6_prefix}::$(printf '%x' "${host_octet}")/64" nodad dev bond0
   if [[ "${fake_boundary}" == "1" ]]
   then
      ip netns exec "${child_ns}" ip -6 addr add "2602:fac0:0:12ab:34cd::$(printf '%x' "${host_octet}")/64" nodad dev bond0
      # Registered routable addresses come from this range. A real site's
      # routers carry them; they are never on-link at a machine. Send them to
      # the VDC router like any other off-site destination, so a machine's
      # own stack reaches a routable address through the Switchboard path the
      # router feeds instead of soliciting a neighbor nobody answers.
      ip netns exec "${child_ns}" ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via "${private6_prefix}::1" dev bond0
   else
      ip netns exec "${child_ns}" ip -6 addr add "${global6_prefix}::$(printf '%x' "${host_octet}")/64" nodad dev bond0
   fi
   ip netns exec "${child_ns}" ip route replace default via "${private4_prefix}.1" dev bond0
   ip netns exec "${child_ns}" ip -6 route replace default via "${private6_prefix}::1" dev bond0
done

atomic_write "${ready_path}" "parentNamespace=${parent_ns} machineCount=${machine_count} nBrains=${brain_count} logicalCores=${machine_logical_cores} memoryMB=${machine_memory_mb} storageMB=${machine_storage_mb} storageDeviceCount=${storage_device_count} storageDeviceMB=${storage_device_mb}\n"
while [[ ! -r "${provisioned_path}" ]]
do
   sleep 0.05
done
[[ -s "${provisioned_path}" ]]

if [[ "${fake_boundary}" == "1" ]]
then
   boundary_object="${workspace}/machines/1/root/prodigy/fake_ipv4_boundary_nat.ebpf.o"
   [[ -r "${boundary_object}" ]]
   mkdir -p "${boundary_bpffs}"
   mount -t bpf bpf "${boundary_bpffs}"
   mkdir -p "${boundary_bpffs}/programs"
   bpftool prog loadall "${boundary_object}" "${boundary_bpffs}/programs"
   [[ -r "${boundary_bpffs}/programs/fake_nat_eg" && -r "${boundary_bpffs}/programs/fake_nat_in" ]]

   ip link add "${host_edge}" type veth peer name "${parent_edge}"
   ip link set "${parent_edge}" netns "${parent_ns}"
   ip link set "${host_edge}" mtu "${underlay_mtu}" gso_max_size "${underlay_mtu}" gso_max_segs 1 gro_max_size "${underlay_mtu}" gso_ipv4_max_size "${underlay_mtu}" gro_ipv4_max_size "${underlay_mtu}"
   ip netns exec "${parent_ns}" ip link set "${parent_edge}" mtu "${underlay_mtu}" gso_max_size "${underlay_mtu}" gso_max_segs 1 gro_max_size "${underlay_mtu}" gso_ipv4_max_size "${underlay_mtu}" gro_ipv4_max_size "${underlay_mtu}"
   ip addr add 172.31.0.1/30 dev "${host_edge}"
   ip -6 addr add fd00:31::1/126 dev "${host_edge}"
   ip link set "${host_edge}" up
   ip route replace "${private4_subnet}" via 172.31.0.2 dev "${host_edge}"
   # This synthetic 1500-byte public boundary belongs only to deploymentMode=test; production clusters never execute this provider.
   ip route replace 198.18.0.0/16 via 172.31.0.2 dev "${host_edge}" mtu "${public_ingress_mtu}"
   # The synthetic public IPv6 /88 is reachable from the host only through
   # this boundary, so Mothership can dial a cluster's public endpoints (for
   # example its management endpoint) the way an outside client would.
   ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via fd00:31::2 dev "${host_edge}"
   # A host may steer global IPv6 into a policy table (a VPN, for example)
   # ahead of main; this synthetic range must never leave the host that way.
   ip -6 rule del priority 32700 to 2602:fac0:0:12ab:34cd::/88 lookup main >/dev/null 2>&1 || true
   ip -6 rule add priority 32700 to 2602:fac0:0:12ab:34cd::/88 lookup main
   ip netns exec "${parent_ns}" ip link set "${parent_edge}" up
   disable_owned_boundary_host_tx_checksum "${runtime_identity}" "${parent_ns}"
   ip netns exec "${parent_ns}" ip addr add 172.31.0.2/30 dev "${parent_edge}"
   ip netns exec "${parent_ns}" ip -6 addr add fd00:31::2/126 dev "${parent_edge}"
   ip netns exec "${parent_ns}" ip route replace default via 172.31.0.1 dev "${parent_edge}"
   ip netns exec "${parent_ns}" ip -6 route replace default via fd00:31::1 dev "${parent_edge}"
   ip netns exec "${parent_ns}" ip route replace 198.18.0.0/16 via "${private4_prefix}.10" dev vdcbr0 src "${private4_prefix}.1" mtu "${public_ingress_mtu}"
   # Development host-public IPv4 leases encode the selected machine in the
   # low address byte.  Reply-flow state is learned by that machine's egress
   # program and is intentionally not replicated, so return traffic must go
   # back through the same machine rather than through the Brain catch-all.
   # Keep the /16 route for other synthetic routable-prefix traffic, while
   # installing more-specific routes for every machine-owned host-public IP.
   for index in $(seq 1 "${machine_count}")
   do
      host_octet=$((9 + index))
      ip netns exec "${parent_ns}" ip route replace \
         "198.18.0.${host_octet}/32" via "${private4_prefix}.${host_octet}" dev vdcbr0 \
         src "${private4_prefix}.1" mtu "${public_ingress_mtu}"
   done
   ip netns exec "${parent_ns}" ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via "${private6_prefix}::a" dev vdcbr0
   # Each machine's own public address stays a direct route, so the /88 above
   # carries only registered routable addresses to the cluster's Switchboard.
   for index in $(seq 1 "${machine_count}")
   do
      host_octet=$((9 + index))
      ip netns exec "${parent_ns}" ip -6 route replace \
         "2602:fac0:0:12ab:34cd::$(printf '%x' "${host_octet}")/128" via "${private6_prefix}::$(printf '%x' "${host_octet}")" dev vdcbr0
   done
   ip netns exec "${parent_ns}" sysctl -q -w net.ipv4.ip_forward=1
   ip netns exec "${parent_ns}" sysctl -q -w net.ipv6.conf.all.forwarding=1
   ip netns exec "${parent_ns}" ip6tables -t nat -A POSTROUTING -s 2602:fac0:0:12ab:34cd::/88 -o "${parent_edge}" -j SNAT --to-source fd00:31::2
   # Outbound IPv4 from a machine's own stack (ACME issuance, DNS cleanup)
   # leaves the site like the host-public sources the boundary NAT already
   # translates. Its ports stay above that NAT's 20000-60999 bindings, so a
   # reply can never match one of them at the parent edge.
   for protocol in tcp udp
   do
      ip netns exec "${parent_ns}" iptables -t nat -A POSTROUTING -s "${private4_subnet}" -o "${parent_edge}" -p "${protocol}" -j SNAT --to-source 172.31.0.2:61000-65535
   done
   ip netns exec "${parent_ns}" iptables -t nat -A POSTROUTING -s "${private4_subnet}" -o "${parent_edge}" -p icmp -j SNAT --to-source 172.31.0.2

   host_ipv4_forward="$(sysctl -n net.ipv4.ip_forward)"
   host_ipv6_forward="$(sysctl -n net.ipv6.conf.all.forwarding)"
   atomic_write "${workspace}/virtual-datacenter.forwarding" "${host_ipv4_forward} ${host_ipv6_forward}\n"
   sysctl -q -w net.ipv4.ip_forward=1
   sysctl -q -w net.ipv6.conf.all.forwarding=1
   iptables -t nat -A POSTROUTING ! -s 172.31.0.0/30 -d 198.18.0.0/16 -o "${host_edge}" -j SNAT --to-source 172.31.0.1

   iptables -t nat -A POSTROUTING -s 172.31.0.2/32 ! -o "${host_edge}" -j MASQUERADE
   iptables -A FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT
   iptables -A FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
   ip6tables -t nat -A POSTROUTING -s 2602:fac0:0:12ab:34cd::/88 -j MASQUERADE
   ip6tables -t nat -A POSTROUTING -s fd00:31::2/128 -j MASQUERADE
   ip6tables -A FORWARD -i "${host_edge}" ! -o "${host_edge}" -j ACCEPT
   ip6tables -A FORWARD ! -i "${host_edge}" -o "${host_edge}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
   ip netns exec "${parent_ns}" tc qdisc replace dev "${parent_edge}" clsact
   ip netns exec "${parent_ns}" tc filter replace dev "${parent_edge}" egress bpf da pinned "${boundary_bpffs}/programs/fake_nat_eg"
   ip netns exec "${parent_ns}" tc filter replace dev "${parent_edge}" ingress bpf da pinned "${boundary_bpffs}/programs/fake_nat_in"
   [[ -z "${public_ingress_source}" ]] || public_ingress_policy "${workspace}" "${runtime_identity}" "" "${public_ingress_source}"
fi
fi

start_machine()
{
   local index="$1"
   local child_ns="${child_names[$((index - 1))]}"
   local machine_root="${workspace}/machines/${index}"
   local containers_root="${filesystem_root}/machines/${index}"
   local storage_root="${filesystem_root}/storage/${index}"
   local machine_cgroup="${cgroup_root}/machine${index}"
   local boot_path="${workspace}/boot/${index}.json"
   local transport_tls_path="${workspace}/transport-tls/${index}.json"
   local log_path="${workspace}/machine${index}.log"
   local fake_ingress=""
   local machine_bpffs="$(machine_bpffs_path "${index}")"
   if [[ "$index" -gt "$initial_machine_count" ]]; then
      valid_machine_bpffs "$index"
      setsid bash "$0" --enter-spare "$machine_cgroup" "$containers_root/.machine-os" "$containers_root/runtime-containers" "$child_ns" "$machine_bpffs" "$machine_root/var/log/prodigy" "$host_netns_inode" \
         > >(bash "$0" --bounded-log "$log_path" 2 67108864 4194304) 2>&1 &
      machine_pids[$((index - 1))]="$!"
      for _ in $(seq 1 300); do
         if [[ -n "$(ip netns exec "$child_ns" ss -H -lnt '( sport = :22 )')" ]]; then return 0; fi
         if ! kill -0 "${machine_pids[$((index - 1))]}" 2>/dev/null; then
            local status=0
            wait "${machine_pids[$((index - 1))]}" || status=$?
            printf 'MOTHERSHIP_SPARE_OS_EXIT machine=%s status=%s\n' "$index" "$status" >&2
            return 1
         fi
         sleep .1
      done
      return 1
   fi
   [[ "${fake_boundary}" != "1" ]] || fake_ingress="/root/prodigy/host.ingress.router.dev.ebpf.o"
   [[ -x "${machine_root}/root/prodigy/prodigy" && -r "${boot_path}" && -r "${transport_tls_path}" ]]
   valid_machine_bpffs "${index}"

   local -a enter_arguments=( "${machine_cgroup}" )
   if [[ "${index}" -eq "${recovering_machine}" && -n "${PRODIGY_VDC_RECOVERY_CGROUP_FD:-}" ]]
   then
      enter_arguments+=( "${PRODIGY_VDC_RECOVERY_CGROUP_FD}" )
   fi
   enter_arguments+=( "${workspace}" "${machine_root}" "${containers_root}" "${storage_root}" "${storage_device_count}" "${child_ns}" "${boot_path}" "${transport_tls_path}" "${host_netns_inode}" "${brain_count}" "${fake_ingress}" "${machine_bpffs}" "${index}" )
   local entry=--enter-machine
   if [[ -n "${2:-}" && -d "/run/netns/.restart-${child_ns}-$2" ]]
   then
      entry=--run-machine
      enter_arguments=( "${enter_arguments[@]:1}" "$2" "${machine_cgroup}" )
   fi
   setsid bash "$0" "${entry}" "${enter_arguments[@]}" \
      > >(bash "$0" --bounded-log "${log_path}" 2 67108864 4194304) 2>&1 &
   machine_pids[$((index - 1))]="$!"
}

reset_machine_cgroup()
{
   local index="$1"
   local machine_cgroup="${cgroup_root}/machine${index}"
   [[ "${index}" =~ ^[0-9]+$ && "${index}" -ge 1 && "${index}" -le "${machine_count}" ]]
   [[ "${machine_cgroup}" == "${cgroup_root}"/machine* && -w "${machine_cgroup}/cgroup.kill" ]]

   printf '1\n' > "${machine_cgroup}/cgroup.kill"
   local child=""
   for _ in $(seq 1 100)
   do
      find "${machine_cgroup}" -mindepth 1 -depth -type d -exec rmdir {} \; >/dev/null 2>&1 || true
      child="$(find "${machine_cgroup}" -mindepth 1 -maxdepth 1 -type d -print -quit)"
      if [[ -z "${child}" && ! -s "${machine_cgroup}/cgroup.procs" ]]
      then
         local enabled=" $(<"${machine_cgroup}/cgroup.subtree_control") "
         local controller=""
         for controller in cpuset cpu memory pids
         do
            [[ "${enabled}" != *" ${controller} "* ]] || printf -- '-%s\n' "${controller}" > "${machine_cgroup}/cgroup.subtree_control"
         done
         return 0
      fi
      sleep 0.02
   done
   return 1
}

# A replacement runtime can only re-adopt live application processes through
# the authenticated recovery handoff. An ordinary fresh runtime has neither
# that checkpoint nor the retained container control context.
# Returns 0 for retained processes, 1 only for a populated=0 cgroup, and 2
# when the kernel's authoritative cgroup event state cannot be read safely.
machine_application_container_state()
{
   local index="$1"
   local events_path="${cgroup_root}/machine${index}/cgroup.events"
   local key="" value="" extra="" populated=""
   [[ "${index}" =~ ^[0-9]+$ && "${index}" -ge 1 && "${index}" -le "${machine_count}" ]] || return 2
   [[ -r "${events_path}" ]] || return 2
   while read -r key value extra
   do
      [[ "${key}" == "populated" ]] || continue
      [[ -z "${populated}" && "${value}" =~ ^[01]$ && -z "${extra}" ]] || return 2
      populated="${value}"
   done < "${events_path}"
   [[ -n "${populated}" ]] || return 2
   if [[ "${populated}" == "1" ]]
   then
      return 0
   fi
   return 1
}

machine_exit_is_held()
{
   local index="$1"
   [[ "${machine_exit_held[$((index - 1))]:-0}" -ne 0 &&
      ! -e "${workspace}/fault-machine-${index}" &&
      ! -e "${workspace}/fault-machine-reset-${index}" ]]
}

# A fake machine's OS update command reboots it by writing its request path.
# The provider turns that into the same whole-machine reset ticket a crash
# fault uses: the supervisor resets the machine cgroup and starts it again.
reboot_machine_for_os_update()
{
   local index="$1"
   local machine_pid="$2"
   local marker="${workspace}/fault-machine-reset-${index}"
   rm -f "${workspace}/machines/${index}/os-update/reboot-request"
   # A pending fault or reset already owns this machine's teardown.
   [[ ! -e "${workspace}/fault-machine-${index}" && ! -e "${marker}" ]] || return 0
   provider_machine_process "${machine_pid}" "${index}" || return 0
   printf '%s\n' "${machine_pid}" > "${marker}.${pid}.tmp"
   mv -f "${marker}.${pid}.tmp" "${marker}"
   printf 'MOTHERSHIP_RUNTIME_OS_UPDATE_REBOOT epoch=%(%s)T machine=%s pid=%s\n' \
      -1 "${index}" "${machine_pid}" >>"${workspace}/machine-exits.log" || true
   kill -KILL -- "-${machine_pid}" >/dev/null 2>&1 || true
   kill -KILL "${machine_pid}" >/dev/null 2>&1 || true
}

hold_unexpected_runtime_exit()
{
   local index="$1"
   local machine_pid="$2"
   local reason="$3"
   machine_exit_held[$((index - 1))]=1
   printf 'MOTHERSHIP_RUNTIME_EXIT_HOLD epoch=%(%s)T machine=%s pid=%s reason=%s\n' \
      -1 "${index}" "${machine_pid}" "${reason}" >>"${workspace}/machine-exits.log" || true
}

handle_machine_exit()
{
   local index="$1"
   local machine_pid="$2"
   local application_state=0
   local reset_marker="${workspace}/fault-machine-reset-${index}"
   local reset_pid="" reset_extra=""
   # A current marker keeps the explicit fault in progress until its own
   # deadline. A reset marker is durable authorization to finish its
   # deliberate whole-machine teardown.
   expire_timed_machine_fault "${index}" || return 0
   if [[ -e "${reset_marker}" ]]
   then
      if read -r reset_pid reset_extra < "${reset_marker}" &&
         [[ "${reset_pid}" =~ ^[0-9]+$ && -z "${reset_extra}" && "${reset_pid}" == "${machine_pid}" ]]
      then
         reset_machine_cgroup "${index}"
         start_machine "${index}" "${machine_pid}"
         publish_runtime
         rm -f "${reset_marker}"
         machine_exit_held[$((index - 1))]=0
         return 0
      fi
      # A delayed fault may outlive the failed runtime it targeted. It cannot
      # authorize tearing down a later runtime or its retained applications.
      printf 'MOTHERSHIP_RUNTIME_FAULT_RESET_STALE epoch=%(%s)T machine=%s observedPid=%s ticketPid=%s\n' \
         -1 "${index}" "${machine_pid}" "${reset_pid}" >>"${workspace}/machine-exits.log" || true
      rm -f "${reset_marker}"
   fi
   if machine_application_container_state "${index}"
   then
      application_state=0
   else
      application_state=$?
   fi
   if [[ "${application_state}" -eq 0 ]]
   then
      hold_unexpected_runtime_exit "${index}" "${machine_pid}" "retained-machine-cgroup-populated"
      return 0
   fi
   if [[ "${application_state}" -ne 1 ]]
   then
      hold_unexpected_runtime_exit "${index}" "${machine_pid}" "machine-cgroup-state-unavailable"
      return 0
   fi
   reset_machine_cgroup "${index}"
   start_machine "${index}"
   publish_runtime
}

start_initial_runtime()
{
   # Mothership publishes canonical seed material first.  Followers are not
   # allowed to create an unowned identity while the seed is being configured.
   start_machine 1
   printf '%s\n' "${machine_pids[0]}" > "${seed_runtime_path}.${pid}.tmp"
   mv -f "${seed_runtime_path}.${pid}.tmp" "${seed_runtime_path}"
   if [[ "${machine_count}" -gt 1 ]]
   then
      while [[ ! -r "${members_provisioned_path}" ]]
      do
         sleep 0.05
      done
      [[ "$(<"${members_provisioned_path}")" == "members" ]] || return 1
      for index in $(seq 2 "${machine_count}")
      do
         start_machine "${index}"
         sleep 0.25
      done
   fi
}

if [[ "${adopted_mode}" -eq 0 ]]
then
   start_initial_runtime
else
   # Retained cgroup membership and the runtime receipt are the adoption source
   # of truth: application processes may have been reparented after worker exit.
   old_provider_pid="$(<"${pid_path}")"
   [[ "${old_provider_pid}" =~ ^[0-9]+$ && -r "/proc/${old_provider_pid}/cgroup" ]] || failed 1 "$LINENO"
   old_provider_cgroup="$(cut -d: -f3 "/proc/${old_provider_pid}/cgroup")"
   [[ "${old_provider_cgroup}" == */prodigy-vdc-${runtime_identity}/provider ]] || failed 1 "$LINENO"
   cgroup_root="/sys/fs/cgroup${old_provider_cgroup%/provider}"
   cgroup_scope="${cgroup_root%/prodigy-vdc-${runtime_identity}}"
   cgroup_control="${cgroup_scope}/prodigy-vdc-control"
   cgroup_lock="/run/prodigy-vdc-cgroup-$(stat -Lc %i "${cgroup_scope}").lock"
   [[ -d "${filesystem_root}" && -r "${runtime_path}" && -d "${cgroup_root}" && -d "${cgroup_scope}" && -w "${cgroup_root}/provider/cgroup.procs" ]] || failed 1 "$LINENO"
   if [[ ! -d "${cgroup_control}" ]]
   then
      restore_retained_cgroup_control_if_absent "${cgroup_scope}" "${cgroup_root}" "${runtime_identity}" || failed 1 "$LINENO"
   fi
   [[ -d "${cgroup_control}" && ! -L "${cgroup_control}" ]] || failed 1 "$LINENO"
   mapfile -t machine_pids < "${runtime_path}"
   [[ "${#machine_pids[@]}" -eq "${machine_count}" ]] || failed 1 "$LINENO"
   for machine_pid in "${machine_pids[@]}"
   do
      [[ "${machine_pid}" =~ ^[1-9][0-9]*$ ]] && (( machine_pid > 1 )) || failed 1 "$LINENO"
   done
   if [[ -r "${workspace}/virtual-datacenter.forwarding" ]]
   then
      read -r host_ipv4_forward host_ipv6_forward < "${workspace}/virtual-datacenter.forwarding"
      [[ "${host_ipv4_forward}" =~ ^[01]$ && "${host_ipv6_forward}" =~ ^[01]$ ]] || failed 1 "$LINENO"
   else
      # Legacy providers have no observable baseline; cleanup deliberately leaves it unchanged.
      host_ipv4_forward=""; host_ipv6_forward=""
   fi
   for index in $(seq 1 "${machine_count}")
   do
      child_names+=("pvd-m${index}-${runtime_identity}")
      [[ -d "${cgroup_root}/machine${index}" && -d "${filesystem_root}/machines/${index}" ]] || failed 1 "$LINENO"
      # The adoption process enters the original provider mount namespace. A
      # machine's bpffs is a host resource in that namespace, never a worker
      # process resource; do not publish an adopter that would create new maps.
      valid_machine_bpffs "${index}" || failed 1 "$LINENO"
      for device in $(seq 1 "${storage_device_count}")
      do
         storage_mounts+=("${filesystem_root}/storage/${index}/${device}")
      done
   done
fi

if [[ "${adopted_mode}" -eq 1 ]]
then
   selected_path="${adopted_operation_dir}/selected-machine"
   [[ -r "${selected_path}" ]] || failed 1 "$LINENO"
   recovering_machine="$(<"${selected_path}")"
   [[ "${recovering_machine}" =~ ^[1-9][0-9]*$ && "${recovering_machine}" -le "${machine_count}" ]] || failed 1 "$LINENO"
   if [[ "${fake_boundary}" == 1 ]]; then
      [[ -d "${boundary_lock}" && ! -L "${boundary_lock}" ]] &&
         vdc_resolve_owned_boundary "${runtime_identity}" inherited_host_edge inherited_parent_edge || failed 1 "$LINENO"
      boundary_owned=1
   fi
   # Ready is written before PID/manifest publication and before any worker or
   # root mutation. C++ binds all four values to its durable operation record.
   start_time="$(awk '{print $22}' /proc/$$/stat)"
   mount_namespace="$(stat -Lc %i /proc/$$/ns/mnt)"
   ready_path_for_operation="${adopted_operation_dir}/ready"
   ready_temporary="${ready_path_for_operation}.${pid}.tmp"
   printf "%s %s %s %s\n" "${pid}" "${start_time}" "${mount_namespace}" "${runtime_identity}" > "${ready_temporary}"
   mv -f "${ready_temporary}" "${ready_path_for_operation}"
   commit_path="${adopted_operation_dir}/commit"
   operation_id="${adopted_operation_dir##*/}"
   recovery_operation_id="${operation_id}"
   while [[ ! -r "${commit_path}" || "$(<"${commit_path}")" != "${operation_id}" ]]
   do
      sleep 0.05
   done
   # The committed adopter becomes the real provider process in the retained
   # provider cgroup. This is intentionally after the precommit receipt.
   printf "%s\n" "${pid}" > "${cgroup_root}/provider/cgroup.procs"
   atomic_write "${pid_path}" "${pid}\n"
   atomic_write "${identity_path}" "${runtime_identity}\n"
atomic_write "${workspace}/virtual-datacenter.cgroup" "${cgroup_root}\n"
   adoption_committed=1
fi

publish_runtime()
{
   local index host_octet role public6 separator="" machines=0 brains=0
   # A removed machine keeps its line in the runtime file, as pid 0, so every
   # other machine keeps its index. The manifest lists only what is left.
   for index in $(seq 1 "${machine_count}")
   do
      [[ "${machine_removed[$((index - 1))]:-0}" -eq 0 ]] || continue
      machines=$((machines + 1))
      [[ "${index}" -gt "${brain_count}" ]] || brains=$((brains + 1))
   done
{
   printf '{"workspaceRoot":"%s","manifestPath":"%s","controlSocketPath":"%s","parentNamespace":"%s","parentPid":%s,"datacenterFragment":%s,"privateIPv4Subnet":"%s","privateIPv6Subnet":"%s","machineCount":%s,"brainCount":%s,"machineLogicalCores":%s,"machineMemoryMB":%s,"machineStorageMB":%s,"storageDeviceCount":%s,"storageDeviceMB":%s,"interContainerMTU":%s,"machineRemoval":1,"leaderIndex":0,"leaderNamespace":"","nodes":[' \
      "${workspace}" "${manifest_path}" "${control_socket_path}" "${parent_ns}" "${pid}" "${datacenter_fragment}" "${private4_subnet}" "${private6_subnet}" "${machines}" "${brains}" "${machine_logical_cores}" "${machine_memory_mb}" "${machine_storage_mb}" "${storage_device_count}" "${storage_device_mb}" "${inter_container_mtu}"
   for index in $(seq 1 "${machine_count}")
   do
      [[ "${machine_removed[$((index - 1))]:-0}" -eq 0 ]] || continue
      printf '%s' "${separator}"
      separator=','
      host_octet=$((9 + index))
      role="neuron"
      [[ "${index}" -gt "${brain_count}" ]] || role="brain"
      if [[ "${fake_boundary}" == "1" ]]
      then
         public6="2602:fac0:0:12ab:34cd::$(printf '%x' "${host_octet}")"
      else
         public6="${global6_prefix}::$(printf '%x' "${host_octet}")"
      fi
      printf '{"index":%s,"role":"%s","namespace":"%s","pid":%s,"stdoutLog":"%s/machine%s.log","ipv4":"%s.%s","private6":"%s::%x","public6":"%s"}' \
         "${index}" "${role}" "${child_names[$((index - 1))]}" "${machine_pids[$((index - 1))]}" "${workspace}" "${index}" "${private4_prefix}" "${host_octet}" "${private6_prefix}" "${host_octet}" "${public6}"
   done
   printf ']}\n'
} > "${manifest_path}.${pid}.tmp"
mv -f "${manifest_path}.${pid}.tmp" "${manifest_path}"
printf '%s\n' "${machine_pids[@]}" > "${runtime_path}.${pid}.tmp"
mv -f "${runtime_path}.${pid}.tmp" "${runtime_path}"
}

recovery_hold()
{
   recovery_failed=1
   printf "%s\n" "$1" > "${adopted_operation_dir}/failure.${pid}.tmp" 2>/dev/null || true
   mv -f "${adopted_operation_dir}/failure.${pid}.tmp" "${adopted_operation_dir}/failure" 2>/dev/null || true
}

release_machine_mount()
{
   local path="$1"
   for _ in $(seq 1 50)
   do
      mountpoint -q "${path}" || return 0
      umount "${path}" >/dev/null 2>&1 || sleep 0.1
   done
   ! mountpoint -q "${path}"
}

# The site's shared prefixes enter the cluster through one machine. Give them
# to another one, a Brain if there is any, before that machine goes.
move_site_gateway_from()
{
   local index="$1" next=0 candidate="" router4="" router6=""
   [[ "${fake_boundary}" == "1" && "${index}" -eq "${site_gateway}" ]] || return 0
   for candidate in $(seq 1 "${machine_count}")
   do
      [[ "${candidate}" -ne "${index}" && "${machine_removed[$((candidate - 1))]:-0}" -eq 0 ]] || continue
      next="${candidate}"
      break
   done
   [[ "${next}" -ne 0 ]] || return 1
   # Its default routes name the router that it has now, also after a renumber.
   router4="$(ip -n "${child_names[$((next - 1))]}" -4 route show default)" || return 1
   router6="$(ip -n "${child_names[$((next - 1))]}" -6 route show default)" || return 1
   [[ "${router4}" =~ via\ ([0-9.]+)\.1\  ]] || return 1
   router4="${BASH_REMATCH[1]}"
   [[ "${router6}" =~ via\ ([0-9a-f:]+)::1\  ]] || return 1
   router6="${BASH_REMATCH[1]}"
   ip netns exec "${parent_ns}" ip route replace 198.18.0.0/16 via "${router4}.$((9 + next))" dev vdcbr0 src "${router4}.1" mtu "${public_ingress_mtu}" || return 1
   ip netns exec "${parent_ns}" ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via "${router6}::$(printf '%x' "$((9 + next))")" dev vdcbr0 || return 1
   site_gateway="${next}"
}

machine_identity_matches()
{
   python3 -I - "${workspace}/transport-tls/$1.json" "$2" <<'PYIDENTITY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as record:
    recorded = json.load(record)["uuid"]
raise SystemExit(0 if int(recorded, 16) == int(sys.argv[2], 16) != 0 else 1)
PYIDENTITY
}

# Ends one fake machine for good: its processes, network, disks and identity.
# Only the slot whose own record holds the UUID is touched. The callers run
# this inside a condition, so every step reports its own failure, and every
# step can run again: a removal that failed half way is finished by the next
# request.
remove_machine()
{
   local index="$1" uuid="$2"
   local child_ns="${child_names[$((index - 1))]}"
   local machine_pid="${machine_pids[$((index - 1))]}"
   local machine_cgroup="${cgroup_root}/machine${index}"
   local machine_volume="${filesystem_root}/machines/${index}"
   local host_octet=$((9 + index)) device="" extension="" path="" volumes=""
   removal_step="identity"
   machine_identity_matches "${index}" "${uuid}" || return 1
   removal_step="routes"
   move_site_gateway_from "${index}" || return 1
   # From here on the supervisor never starts this machine again.
   machine_removed[$((index - 1))]=1
   removal_step="processes"
   if provider_machine_process "${machine_pid}" "${index}"
   then
      kill -KILL -- "-${machine_pid}" >/dev/null 2>&1 || true
      kill -KILL "${machine_pid}" >/dev/null 2>&1 || true
   fi
   if [[ -d "${machine_cgroup}" ]]
   then
      reset_machine_cgroup "${index}" || return 1
      rmdir "${machine_cgroup}" || return 1
   fi
   [[ ! "${machine_pid}" =~ ^[1-9][0-9]*$ ]] || wait "${machine_pid}" >/dev/null 2>&1 || true
   machine_pids[$((index - 1))]=0
   removal_step="network"
   for path in /run/netns/.restart-"${child_ns}"-*
   do
      [[ -d "${path}" ]] || continue
      umount -l "${path}/mnt" "${path}/cgroup" >/dev/null 2>&1 || true
      rm -f "${path:?}/mnt" "${path:?}/cgroup" || return 1
      umount -l "${path}" >/dev/null 2>&1 || true
      rmdir "${path}" || return 1
   done
   if [[ "${fake_boundary}" == "1" ]]
   then
      ip netns exec "${parent_ns}" ip route del "198.18.0.${host_octet}/32" >/dev/null 2>&1 || true
      for path in "" 0:1:
      do
         ip netns exec "${parent_ns}" ip -6 route del "2602:fac0:0:12ab:34cd:${path:-:}$(printf '%x' "${host_octet}")/128" >/dev/null 2>&1 || true
      done
   fi
   if ip netns exec "${parent_ns}" ip link show dev "vp${index}" >/dev/null 2>&1
   then
      ip netns exec "${parent_ns}" ip link del "vp${index}" || return 1
   fi
   if [[ -e "/run/netns/${child_ns}" ]]
   then
      ip netns del "${child_ns}" || return 1
   fi
   removal_step="storage"
   for device in $(seq 1 "${storage_device_count}")
   do
      release_machine_mount "${filesystem_root}/storage/${index}/${device}" || return 1
      for extension in ext4 xfs
      do
         rm -f "${workspace:?}/machine${index:?}.storage${device}.${extension}" || return 1
      done
   done
   path="$(machine_bpffs_path "${index}")" || return 1
   release_machine_mount "${path}" || return 1
   if [[ -d "${machine_volume}" ]]
   then
      # Containers live in subvolumes of the machine's own; the inner ones go first.
      volumes="$(btrfs subvolume list "${filesystem_root}")" || return 1
      volumes="$(sed 's/^.* path //' <<< "${volumes}" | LC_ALL=C sort -r)" || return 1
      while IFS= read -r path
      do
         [[ "${path}" == "machines/${index}/"* ]] || continue
         btrfs subvolume delete "${filesystem_root:?}/${path:?}" >/dev/null || return 1
      done <<< "${volumes}"
      btrfs subvolume delete "${machine_volume:?}" >/dev/null || return 1
   fi
   removal_step="workspace"
   rm -rf -- "${workspace:?}/machines/${index:?}" || return 1
   rm -f -- "${workspace:?}/fault-machine-${index:?}" "${workspace:?}/fault-machine-reset-${index:?}" \
      "${workspace:?}/worker-exec-fault-${index:?}" "${workspace:?}/post-exec-digest-fault-${index:?}" || return 1
   publish_runtime || return 1
   removal_step="receipt"
   printf 'MOTHERSHIP_RUNTIME_REMOVED epoch=%(%s)T machine=%s pid=%s\n' \
      -1 "${index}" "${machine_pid}" >>"${workspace}/machine-exits.log" || true
   # The receipt takes over from the identity record, so the UUID always names
   # this slot in one of them.
   printf '%s\n' "${uuid}" > "${workspace}/removed-machine-${index}.${pid}.tmp" || return 1
   mv -f "${workspace}/removed-machine-${index}.${pid}.tmp" "${workspace}/removed-machine-${index}" || return 1
   rm -f -- "${workspace:?}/boot/${index:?}.json" "${workspace:?}/transport-tls/${index:?}.json" || return 1
}

serve_machine_removal()
{
   local index="$1" uuid="" extra="" reason=""
   local request="${workspace}/remove-machine-${index}"
   local refusal="${workspace}/remove-machine-failure-${index}"
   [[ -e "${request}" ]] || return 0
   removal_step=""
   if ! read -r uuid extra < "${request}" || [[ ! "${uuid}" =~ ^0x[0-9a-f]{1,32}$ || -n "${extra}" ]]
   then
      reason="invalid request"
   elif [[ -e "${workspace}/removed-machine-${index}" ]]
   then
      [[ "$(<"${workspace}/removed-machine-${index}")" == "${uuid}" ]] || reason="another machine held this slot"
   elif [[ "${index}" -eq "${recovering_machine}" ]]
   then
      reason="the machine is being recovered"
   elif ! remove_machine "${index}" "${uuid}"
   then
      reason="failed at ${removal_step}"
   fi
   if [[ -n "${reason}" ]]
   then
      printf '%s\n' "${reason}" > "${refusal}.${pid}.tmp"
      mv -f "${refusal}.${pid}.tmp" "${refusal}"
   fi
   rm -f -- "${request:?}"
}

publish_runtime
pair_unlock_workspace "${workspace_startup_lock_fd}"
workspace_startup_lock_fd=""

while true
do
   for index in $(seq 1 "${machine_count}")
   do
      serve_machine_removal "${index}" || true
      [[ "${machine_removed[$((index - 1))]:-0}" -eq 0 ]] || continue
      machine_pid="${machine_pids[$((index - 1))]}"
      if [[ "${index}" -eq "${recovering_machine}" ]]
      then
         # A selected recovery is C++-owned. Never cgroup-kill it or let the
         # ordinary supervisor race the staged root swap.
         if [[ -r "${adopted_operation_dir}/complete" && "$(<"${adopted_operation_dir}/complete")" == "${recovery_operation_id}" ]]
         then
            recovering_machine=0
         elif [[ "${recovery_launch_started}" -eq 0 && -r "${adopted_operation_dir}/launch" && "$(<"${adopted_operation_dir}/launch")" == "${recovery_operation_id}" ]] && ! kill -0 "${machine_pid}" >/dev/null 2>&1
         then
            wait "${machine_pid}" >/dev/null 2>&1 || true
            recovery_launch_started=1
            if ! start_machine "${index}"
            then
               recovery_hold "selected-worker-start-failed"
               continue
            fi
            if ! publish_runtime
            then
               recovery_hold "selected-worker-publish-failed"
               continue
            fi
            replacement_pid="${machine_pids[$((index - 1))]}"
            expected_netns="$(stat -Lc %i "/var/run/netns/${child_names[$((index - 1))]}" 2>/dev/null || true)"
            replacement_start=""
            replacement_netns=""
            for _ in $(seq 1 100)
            do
               if [[ -r "/proc/${replacement_pid}/stat" && -e "/proc/${replacement_pid}/ns/net" ]]
               then
                  replacement_start="$(awk '{print $22}' "/proc/${replacement_pid}/stat" 2>/dev/null || true)"
                  replacement_netns="$(stat -Lc %i "/proc/${replacement_pid}/ns/net" 2>/dev/null || true)"
                  [[ -n "${replacement_start}" && -n "${expected_netns}" && "${replacement_netns}" == "${expected_netns}" ]] && break
               fi
               sleep 0.05
            done
            if [[ -z "${replacement_start}" || -z "${expected_netns}" || "${replacement_netns}" != "${expected_netns}" ]]
            then
               recovery_hold "selected-worker-not-ready"
               continue
            fi
            replacement_path="${adopted_operation_dir}/replaced"
            if ! printf "%s %s %s\n" "${replacement_pid}" "${replacement_start}" "${replacement_netns}" > "${replacement_path}.${pid}.tmp" || ! mv -f "${replacement_path}.${pid}.tmp" "${replacement_path}"
            then
               recovery_hold "selected-worker-receipt-failed"
            fi
         fi
         continue
      fi
      if [[ -n "${os_update_config}" && "${index}" -le "${initial_machine_count}" &&
            -e "${workspace}/machines/${index}/os-update/reboot-request" ]]
      then
         reboot_machine_for_os_update "${index}" "${machine_pid}"
      fi
      if ! kill -0 "${machine_pid}" >/dev/null 2>&1
      then
         machine_exit_is_held "${index}" && continue
         machine_wait_status=0
         wait "${machine_pid}" >/dev/null 2>&1 || machine_wait_status=$?
         # Retain the supervisor observation before resetting the machine cgroup.
         # An adopted non-child can return 127; this is a wait status, not a
         # claim about that process's exit code.
         printf 'MOTHERSHIP_RUNTIME_EXIT epoch=%(%s)T machine=%s pid=%s waitStatus=%s\n' \
            -1 "${index}" "${machine_pid}" "${machine_wait_status}" >>"${workspace}/machine-exits.log" || true
         handle_machine_exit "${index}" "${machine_pid}"
      fi
   done
   sleep 0.1
done
