#!/usr/bin/env bash
set -Eeuo pipefail
readonly public_ingress_mtu=1500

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
run_machine()
{
   [[ "$#" -eq 13 ]]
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

   [[ "${machine_bpffs}" == /mnt/prodigy-vdc-*/machine-bpffs/machine* && -d "${machine_bpffs}" && ! -L "${machine_bpffs}" ]]
   mountpoint -q "${machine_bpffs}"
   [[ "$(findmnt -n -o FSTYPE -T "${machine_bpffs}")" == "bpf" ]]

   mkdir -p /mnt/prodigy-vdc-workspace /containers /root /sys/fs/cgroup /sys/fs/bpf /var/log/prodigy \
      "${machine_root}/var/log/prodigy" "${machine_root}/var/lib"
   mount --bind "${workspace}" /mnt/prodigy-vdc-workspace
   mount --bind "${machine_root}/var/log/prodigy" /var/log/prodigy
   # Runtime journals, credentials, and lifecycle receipts are machine-owned
   # even when the fixture has no SSH bootstrap directory. Bind them while
   # the workspace can still be reached through the guest's /root.
   mount --bind "${machine_root}/var/lib" /var/lib
   [[ "${machine_root}/var/lib" -ef /var/lib ]]
   mount --bind "${machine_root}/root" /root
   mount --bind "${containers_root}" /containers
   mkdir -p "${workspace}" /containers/store
   mount --bind /mnt/prodigy-vdc-workspace "${workspace}"

   local storage_mounts=""
   local device=""
   for device in $(seq 1 "${storage_device_count}")
   do
      local target="/mnt/prodigy-storage/${device}"
      mkdir -p "${target}"
      mount --bind "${storage_root}/${device}" "${target}"
      [[ -z "${storage_mounts}" ]] || storage_mounts+=":"
      storage_mounts+="${target}"
   done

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
   if [[ -n "${fake_ingress}" ]]
   then
      environment+=(
         "PRODIGY_DEV_FAKE_IPV4_MODE=1"
         "PRODIGY_HOST_INGRESS_EBPF=${fake_ingress}"
         "PRODIGY_HOST_EGRESS_EBPF=/root/prodigy/host.egress.router.ebpf.o"
      )
   fi
   exec ip netns exec "${child_ns}" env "${environment[@]}" bash -c '
      set -euo pipefail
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
   ' _ /root/prodigy/prodigy --isolated --netdev=bond0 "--boot-json-path=${boot_path}" "--transport-tls-json-path=${transport_tls_path}"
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
   [[ "${mode}" == "link" || "${mode}" == "crash" || "${mode}" == "flap" ]] || return 2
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

   local marker="" fault_pid=""
   for index in "${parsed[@]}"
   do
      marker="${workspace}/fault-machine-${index}"
      fault_pid="${machine_pids[$((index - 1))]}"
      [[ "${fault_pid}" =~ ^[0-9]+$ ]] || return 1
      # Bind a timed whole-machine fault to the exact runtime it killed. The
      # atomic marker becomes the reset ticket only after the requested delay.
      printf '%s\n' "${fault_pid}" > "${marker}.$$.tmp"
      mv -f "${marker}.$$.tmp" "${marker}"
      kill -KILL -- "-${fault_pid}" >/dev/null 2>&1 || true
      kill -KILL "${fault_pid}" >/dev/null 2>&1 || true
      printf 'fault-crash runtime=%s machine=%s atMs=%s monotonicMs=%s\n' "${runtime_identity}" "${index}" "$(date +%s%3N)" "$(fault_monotonic_ms)" >> "${workspace}/fault-events.log"
   done
   [[ "${duration_ms}" -ne 0 ]] || return 0
   sleep_milliseconds "${duration_ms}"
   for index in "${parsed[@]}"
   do
      # Preserve the explicit whole-machine-fault authorization until the
      # supervisor resets the dead machine cgroup and starts its replacement.
      mv -f "${workspace}/fault-machine-${index}" "${workspace}/fault-machine-reset-${index}"
   done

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
old_routes, new_routes = bindings(previous_routes), bindings(selected_routes)
interrupted_addresses, interrupted = addresses(interrupted_source), bindings(interrupted_routes)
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
route_attributes = []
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
    network = ipaddress.IPv4Network((source, 24), strict=False)
    require(source == network.network_address + 1 and
            ipaddress.IPv4Address(fallback[0]['gateway']) == network.network_address + 10,
            'ingress fallback subnet differs')
    mtu = route_mtu(fallback[0])
    require(mtu == int(expected_mtu), 'ingress fallback route MTU differs')
    route_attributes = ['dev', 'vdcbr0', 'src', str(source), 'mtu', str(mtu)]
    for gateway in set(old_routes.values()) | set(new_routes.values()) | set(interrupted.values()):
        require(10 <= int(ipaddress.IPv4Address(gateway)) - int(network.network_address) <= 254,
                'ingress next hop is outside the owned VDC')
    for gateway in set(new_routes.values()):
        index = int(ipaddress.IPv4Address(gateway)) - int(network.network_address) - 9
        child = 'pvd-m' + str(index) + '-' + runtime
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
            row.get('prefsrc') == str(source) and route_mtu(row) == mtu and
            'gateway' in row and not row.get('multipath') and row.get('metric', 0) == 0,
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
            'via', desired, *route_attributes)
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
   flock -n "${lock_fd}" || return 1
   { declare -p public_ingress_mtu; declare -f vdc_interface_suffix vdc_boundary_pair_owned vdc_resolve_owned_boundary public_ingress_policy; printf '\npublic_ingress_policy "$@"\n'; } |
      timeout --foreground 25s nsenter -t "${provider_pid}" -m -- bash -s -- "${workspace}" "${runtime}" "${previous}" "${selected}" "${previous_bindings}" "${selected_bindings}" "${6:-}"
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
   { declare -f disable_owned_boundary_host_tx_checksum; cat <<'VDC_REPAIR'; } | timeout --foreground 30s nsenter -t "${provider_pid}" -m -- bash -s -- "${workspace}" "${pass_elf}" "${expected_sha}" "${runtime}" "${provider_pid}"
set -Eeuo pipefail
workspace="$1"; pass_elf="$2"; expected_sha="$3"; runtime="$4"; provider_pid="$5"
[[ "$(stat -Lc %i /proc/self/ns/mnt)" == "$(stat -Lc %i "/proc/${provider_pid}/ns/mnt")" ]]
[[ "$(sha256sum "${pass_elf}" | awk '{print $1}')" == "${expected_sha}" ]]
parent="pvd-p-${runtime}"; bpffs="${workspace}/boundary-bpffs"
[[ -d /run/netns && ! -L /run/netns && -e "/run/netns/${parent}" && ! -L "/run/netns/${parent}" ]]
[[ -d "${bpffs}" && ! -L "${bpffs}" && "$(findmnt -n -o FSTYPE -T "${bpffs}")" == bpf ]]
[[ "$(ip netns exec "${parent}" stat -Lc %i /proc/self/ns/net)" == "$(stat -Lc %i "/run/netns/${parent}")" ]]
[[ "$(stat -Lc %i "/run/netns/${parent}")" != "$(stat -Lc %i "/proc/${provider_pid}/ns/net")" ]]
mapfile -t pids < "${workspace}/virtual-datacenter.runtime"
[[ "${#pids[@]}" -gt 0 ]]
for i in "${!pids[@]}"; do
  index=$((i + 1)); pid="${pids[$i]}"
  [[ "${pid}" =~ ^[1-9][0-9]*$ && -e "/proc/${pid}/ns/net" && -e "/run/netns/pvd-m${index}-${runtime}" ]]
  [[ "$(stat -Lc %i "/proc/${pid}/ns/net")" == "$(stat -Lc %i "/run/netns/pvd-m${index}-${runtime}")" ]]
  ip netns exec "${parent}" ip link show "vp${index}" >/dev/null
done
python3 - "${workspace}/test-cluster-manifest.json" "${workspace}" "${parent}" "${provider_pid}" "${pids[@]}" <<'PY'
import json,sys
m=json.load(open(sys.argv[1])); workspace,parent,provider_pid,pids=sys.argv[2],sys.argv[3],int(sys.argv[4]),sys.argv[5:]
assert m['workspaceRoot']==workspace and m['parentNamespace']==parent and m['parentPid']==provider_pid and len(m['nodes'])==len(pids)
for index,pid in enumerate(pids, 1):
    node=next(n for n in m['nodes'] if n['index']==index)
    assert node['pid']==int(pid) and node['namespace']==f'pvd-m{index}-{parent[6:]}'
PY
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
for i in "${!pids[@]}"; do
  dev="vp$((i + 1))"
  attached="$(xdp_program_id "${dev}")"
  [[ "${attached}" == 0 || "${attached}" == "${program_id}" ]]
done
disable_owned_boundary_host_tx_checksum "${runtime}" "${parent}"
for i in "${!pids[@]}"; do
  dev="vp$((i + 1))"
  attached="$(xdp_program_id "${dev}")"
  if [[ "${attached}" == 0 ]]; then
    # No force/replace flag: an intervening or pre-existing XDP owner fails closed.
    ip netns exec "${parent}" ip link set dev "${dev}" xdpdrv pinned "${pin}"
  fi
  [[ "$(xdp_program_id "${dev}")" == "${program_id}" ]]
done
printf 'version=1 runtimeIdentity=%s parentNamespace=%s programID=%s programSHA256=%s parentVethCount=%s\n' "${runtime}" "${parent}" "${program_id}" "${expected_sha}" "${#pids[@]}" > "${workspace}/transport-peer-pass.receipt.$$.tmp"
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
      exec 3<>"/dev/tcp/$1/$2"
      printf "%s\n" "$3" >&3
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

# Pair endpoints live in their own supervisor's mount namespace. The two VDC
# parent namespace handles are bound there; neither VDC owns the shared router.
pair_parse()
{
   [[ "$#" -ge 14 && "${EUID}" == 0 ]] || return 2
   pair_args=("${@:1:14}")
   pair_dir="$1"; pair_id="$2"; pair_source_uuid="$3"; pair_target_uuid="$4"
   pair_source_workspace="$5"; pair_source_runtime="$6"; pair_source_index="$7"; pair_source_ip="$8"
   pair_target_workspace="$9"; pair_target_runtime="${10}"; pair_target_index="${11}"; pair_target_ip="${12}"
   pair_vip="${13}"; pair_port="${14}"
   for identity in "$pair_id" "$pair_source_uuid" "$pair_target_uuid"; do
      [[ "$identity" =~ ^0x[0-9a-f]{2,32}$ && $(( ${#identity} % 2 )) == 0 && "${identity:2:2}" != 00 ]] || return 2
   done
   [[ "$pair_dir" == "/mnt/prodigy-vdc-pairs/$pair_id" && ! -L "$pair_dir" &&
      "$pair_source_uuid" != "$pair_target_uuid" && "$pair_source_runtime" != "$pair_target_runtime" &&
      "$pair_source_workspace" != "$pair_target_workspace" ]] || return 2
   valid_workspace "$pair_source_workspace" && valid_workspace "$pair_target_workspace" || return 2
   python3 - "$pair_source_runtime" "$pair_target_runtime" "$pair_source_index" "$pair_target_index" \
      "$pair_source_ip" "$pair_target_ip" "$pair_vip" "$pair_port" <<'PAIR_VALIDATE'
import ipaddress,sys
sr,tr,si,ti,source,target,vip,port=sys.argv[1:]
assert all(str(int(x))==x for x in (sr,tr,si,ti,port))
assert int(sr)>1 and int(tr)>1 and 1<=int(si)<=128 and 1<=int(ti)<=128 and 1<=int(port)<=65535
assert ipaddress.IPv4Address(source) in ipaddress.IPv4Network('10.0.0.0/8')
assert ipaddress.IPv4Address(target) in ipaddress.IPv4Network('10.0.0.0/8')
assert ipaddress.IPv4Address(vip) in ipaddress.IPv4Network('198.18.0.0/15')
PAIR_VALIDATE
}

pair_descriptor() { printf '%s\n' "${pair_args[@]}"; }

pair_write()
{
   local path="$1" value="$2" temporary="$1.$BASHPID.tmp"
   (umask 077; printf '%s\n' "$value" > "$temporary")
   sync -f "$temporary"
   mv -f -- "$temporary" "$path"
   sync -f "${path%/*}"
}

# Prospective guest-reset fences are strictly test-provider cleanup receipts.  A
# different kernel boot ID proves the old guest's kernel resources vanished; it
# never authorizes deletion against a new guest.
pair_descriptor_sha256()
{
   command -v sha256sum >/dev/null || return 1
   pair_descriptor | sha256sum | awk '{print $1}'
}

pair_guest_reset_identity_valid()
{
   local boot="$1" guest="$2"
   [[ "$boot" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
      "$boot" != 00000000-0000-0000-0000-000000000000 &&
      "$guest" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]]
}

pair_guest_reset_identity()
{
   local boot guest
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" == apple-container && -r /proc/sys/kernel/random/boot_id ]] || return 1
   boot="$(</proc/sys/kernel/random/boot_id)"
   guest="${PRODIGY_DEV_APPLE_CONTAINER_ID:-}"
   pair_guest_reset_identity_valid "$boot" "$guest" || return 1
   printf '%s\t%s\n' "$boot" "$guest"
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

pair_workspace_persisted_identity()
{
   local workspace="$1" runtime="$2" index="$3" address="$4"
   pair_regular_root_receipt "$workspace/virtual-datacenter.identity" &&
      pair_regular_root_receipt "$workspace/test-cluster-manifest.json" &&
      [[ "$(<"$workspace/virtual-datacenter.identity")" == "$runtime" ]] || return 1
   python3 - "$workspace/test-cluster-manifest.json" "$runtime" "$index" "$address" <<'PAIR_RESET_MANIFEST'
import json,sys
path,runtime,index,address=sys.argv[1:]
m=json.load(open(path, encoding='utf-8'))
assert m['parentNamespace']=='pvd-p-'+runtime
node=next(n for n in m['nodes'] if n['index']==int(index))
assert node['ipv4']==address and node['namespace']=='pvd-m'+index+'-'+runtime
PAIR_RESET_MANIFEST
}

pair_workspace_provider_dead()
{
   local workspace="$1" provider_pid=""
   [[ -r "$workspace/virtual-datacenter.pid" && ! -L "$workspace/virtual-datacenter.pid" ]] || return 1
   provider_pid="$(<"$workspace/virtual-datacenter.pid")"
   [[ "$provider_pid" =~ ^[0-9]+$ && "$provider_pid" -gt 1 ]] || return 1
   ! provider_process "$provider_pid" "$workspace"
}

pair_fence_text()
{
   local boot="$1" guest="$2" digest
   digest="$(pair_descriptor_sha256)" || return 1
   [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
   printf 'version=1\noperationID=%s\ndescriptorSHA256=%s\nbootID=%s\nguestID=%s\nsourceWorkspace=%s\nsourceRuntime=%s\ntargetWorkspace=%s\ntargetRuntime=%s\n' \
      "$pair_id" "$digest" "$boot" "$guest" "$pair_source_workspace" "$pair_source_runtime" "$pair_target_workspace" "$pair_target_runtime"
}

pair_fence_exact()
{
   local boot="$1" guest="$2" expected path
   expected="$(pair_fence_text "$boot" "$guest")" || return 1
   for path in "$pair_dir/guest-reset.fence" \
               "$(pair_workspace_fence_path "$pair_source_workspace")" \
               "$(pair_workspace_fence_path "$pair_target_workspace")"; do
      pair_receipt_exact "$path" "$expected" || return 1
   done
}

pair_fence_removed_exact()
{
   local boot="$1" guest="$2" expected workspace path
   expected="$(pair_fence_text "$boot" "$guest")" || return 1
   pair_receipt_exact "$pair_dir/guest-reset.fence" "$expected" || return 1
   for workspace in "$pair_source_workspace" "$pair_target_workspace"; do
      path="$(pair_workspace_fence_path "$workspace")"
      if [[ -e "$path" || -L "$path" ]]; then
         pair_receipt_exact "$path" "$expected" || return 1
      else
         # After phase=removed, one peer workspace may already have been
         # deleted by its receipt-gated stop.  An extant workspace may not
         # silently lose or replace its fence.
         [[ ! -e "$workspace" && ! -L "$workspace" ]] || return 1
      fi
   done
}

pair_workspace_reset_flagged()
{
   local path
   path="$(pair_workspace_fence_path "$1")"
   # Presence itself is a one-way startup/cleanup block.  Validation belongs
   # to arm/remove/stop and a malformed marker must never look absent.
   [[ -e "$path" || -L "$path" ]]
}

pair_arm_guest_reset()
{
   local identity boot guest expected source_fd="" target_fd="" first second
   [[ -f "$pair_dir/descriptor" && ! -L "$pair_dir/descriptor" && "$(pair_descriptor)" == "$(<"$pair_dir/descriptor")" ]] || return 1
   [[ -f "$pair_dir/phase" && ! -L "$pair_dir/phase" ]] || return 1
   [[ "$(<"$pair_dir/phase")" == prepared || "$(<"$pair_dir/phase")" == reset-required ]] || return 1
   identity="$(pair_guest_reset_identity)" || return 1
   IFS=$'\t' read -r boot guest <<<"$identity"
   [[ -n "$boot" && -n "$guest" ]] || return 1
   if [[ "$pair_source_workspace" < "$pair_target_workspace" ]]; then first="$pair_source_workspace"; second="$pair_target_workspace"; else first="$pair_target_workspace"; second="$pair_source_workspace"; fi
   pair_lock_workspace "$first" source_fd || return 1
   pair_lock_workspace "$second" target_fd || { pair_unlock_workspace "$source_fd"; return 1; }
   pair_owner_dead || { pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"; return 1; }
   pair_workspace_provider_dead "$pair_source_workspace" && pair_workspace_provider_dead "$pair_target_workspace" &&
      pair_workspace_persisted_identity "$pair_source_workspace" "$pair_source_runtime" "$pair_source_index" "$pair_source_ip" &&
      pair_workspace_persisted_identity "$pair_target_workspace" "$pair_target_runtime" "$pair_target_index" "$pair_target_ip" || {
      pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"; return 1; }
   expected="$(pair_fence_text "$boot" "$guest")" || { pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"; return 1; }
   # A partial same-boot arm is completed idempotently. Any different content,
   # including a boot change before commit, remains non-authoritative.
   for path in "$pair_dir/guest-reset.fence" \
               "$(pair_workspace_fence_path "$pair_source_workspace")" \
               "$(pair_workspace_fence_path "$pair_target_workspace")"; do
      if [[ -e "$path" || -L "$path" ]]; then
         if ! pair_receipt_exact "$path" "$expected"; then
            pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"; return 1
         fi
      else
         pair_write "$path" "$expected"
      fi
   done
   pair_fence_exact "$boot" "$guest" || { pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"; return 1; }
   pair_write "$pair_dir/phase" reset-required
   pair_fence_exact "$boot" "$guest" && [[ "$(<"$pair_dir/phase")" == reset-required ]] || {
      pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"; return 1; }
   pair_unlock_workspace "$target_fd"; pair_unlock_workspace "$source_fd"
   printf 'PAIR_GUEST_RESET operationID=%s descriptorSHA256=%s bootID=%s guestID=%s\n' \
      "$pair_id" "$(pair_descriptor_sha256)" "$boot" "$guest"
}

pair_guest_reset_absence_proven()
{
   local identity boot guest fenced_boot fenced_guest expected
   [[ -f "$pair_dir/phase" && "$(<"$pair_dir/phase")" == reset-required ]] || return 1
   pair_owner_dead || return 1
   identity="$(pair_guest_reset_identity)" || return 1
   IFS=$'\t' read -r boot guest <<<"$identity"
   [[ -n "$boot" && -n "$guest" ]] || return 1
   [[ -r "$pair_dir/guest-reset.fence" && ! -L "$pair_dir/guest-reset.fence" ]] || return 1
   fenced_boot="$(sed -n 's/^bootID=//p' "$pair_dir/guest-reset.fence")"
   fenced_guest="$(sed -n 's/^guestID=//p' "$pair_dir/guest-reset.fence")"
   [[ "$fenced_boot" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
      "$fenced_boot" != 00000000-0000-0000-0000-000000000000 &&
      "$fenced_guest" == "$guest" && "$boot" != "$fenced_boot" ]] || return 1
   pair_fence_exact "$fenced_boot" "$guest" || return 1
   pair_workspace_provider_dead "$pair_source_workspace" && pair_workspace_provider_dead "$pair_target_workspace" || return 1
   expected="$(pair_fence_text "$fenced_boot" "$guest")" || return 1
   local absence_text="${expected}"$'\n'"currentBootID=${boot}"
   pair_write "$pair_dir/guest-reset-absence" "$absence_text"
   pair_receipt_exact "$pair_dir/guest-reset-absence" "$absence_text" || return 1
   pair_reset_armed_boot="$fenced_boot"
   pair_reset_completed_boot="$boot"
   pair_reset_guest="$guest"
   pair_reset_descriptor_sha256="$(pair_descriptor_sha256)" || return 1
}

pair_guest_reset_completion_line()
{
   # Either create a receipt immediately after the first changed boot or replay
   # its retained completed boot after later reboots.  A later boot cannot
   # rewrite the operation-bound completion observation.
   local identity current guest armed expected absence_text completed phase
   phase="$(<"$pair_dir/phase")"
   if [[ "$phase" == reset-required ]]; then
      pair_guest_reset_absence_proven || return 1
   elif [[ "$phase" != removed ]]; then
      return 1
   fi
   identity="$(pair_guest_reset_identity)" || return 1
   IFS=$'\t' read -r current guest <<<"$identity"
   armed="$(sed -n 's/^bootID=//p' "$pair_dir/guest-reset.fence")"
   expected="$(pair_fence_text "$armed" "$guest")" || return 1
   if [[ "$phase" == reset-required ]]; then
      pair_fence_exact "$armed" "$guest" || return 1
   else
      pair_fence_removed_exact "$armed" "$guest" || return 1
   fi
   pair_regular_root_receipt "$pair_dir/guest-reset-absence" || return 1
   absence_text="$(<"$pair_dir/guest-reset-absence")"
   completed="$(sed -n 's/^currentBootID=//p' "$pair_dir/guest-reset-absence")"
   [[ "$armed" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
      "$armed" != 00000000-0000-0000-0000-000000000000 &&
      "$completed" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
      "$completed" != 00000000-0000-0000-0000-000000000000 &&
      "$completed" != "$armed" && "$current" != "$armed" &&
      "$absence_text" == "${expected}"$'\n'"currentBootID=${completed}" ]] || return 1
   pair_receipt_exact "$pair_dir/guest-reset-absence" "$absence_text" || return 1
   pair_reset_armed_boot="$armed"
   pair_reset_completed_boot="$completed"
   pair_reset_guest="$guest"
   pair_reset_descriptor_sha256="$(pair_descriptor_sha256)" || return 1
   printf 'PAIR_GUEST_RESET_COMPLETE operationID=%s descriptorSHA256=%s bootID=%s guestID=%s completedBootID=%s\n' \
      "$pair_id" "$pair_reset_descriptor_sha256" "$pair_reset_armed_boot" "$pair_reset_guest" "$pair_reset_completed_boot"
}

workspace_has_mountpoint_beneath()
{
   local workspace="$1" target inventory
   inventory="$(findmnt -rn -o TARGET)" || return 2
   while IFS= read -r target; do
      [[ "$target" == "$workspace" || "$target" == "$workspace/"* ]] && return 0
   done <<<"$inventory"
   return 1
}

workspace_reset_tombstone_cleanup()
{
   local workspace socket manifest
   workspace="$1"; socket="$2"; manifest="$workspace/test-cluster-manifest.json"
   # This is filesystem-only cleanup after a changed-boot receipt.  Python uses
   # dirfds/O_NOFOLLOW and refuses a live or ambiguous Unix socket pathname.
   pair_regular_root_receipt "$manifest" || return 1
   python3 - "$workspace" "$manifest" "$socket" <<'PAIR_RESET_TOMBSTONE'
import errno,json,os,pathlib,stat,sys
workspace,manifest_path,socket_path=sys.argv[1:]
manifest=json.loads(pathlib.Path(manifest_path).read_text(encoding='utf-8'))
assert manifest.get('workspaceRoot') == workspace
assert manifest.get('controlSocketPath') == socket_path
parent,name=os.path.split(socket_path)
assert name == 'mothership.sock' and parent and os.path.dirname(parent)

def safely_vanished(pid, error):
    if error.errno not in (errno.ENOENT, errno.ESRCH): return False
    proc=f'/proc/{pid}'
    try:
        stat_line=pathlib.Path(proc+'/stat').read_text(encoding='ascii').rstrip('\n')
    except OSError:
        return not os.path.exists(proc)
    try:
        state=stat_line.rsplit(') ',1)[1].split()[0]
    except (IndexError, ValueError):
        return False
    return state in ('Z','X','x') and not os.path.exists(proc+'/ns/net')

def no_live_socket():
    # Each active process namespace must be readable and structurally valid;
    # only a confirmed vanished/zombie process may disappear during scanning.
    for entry in os.scandir('/proc'):
        if not entry.name.isdigit(): continue
        path=f'/proc/{entry.name}/net/unix'
        try:
            with open(path, encoding='ascii', errors='strict') as f:
                header=f.readline()
                if not header.startswith('Num       RefCount Protocol Flags    Type St Inode'):
                    raise RuntimeError('malformed /proc net/unix header')
                for line in f:
                    fields=line.rstrip('\n').split()
                    if len(fields) >= 8 and fields[-1] == socket_path:
                        return False
        except OSError as error:
            if safely_vanished(entry.name, error): continue
            raise
    return True

def root_private_directory(st):
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700

def root_socket(st):
    return stat.S_ISSOCK(st.st_mode) and st.st_uid == 0 and not (stat.S_IMODE(st.st_mode) & 0o022)

try:
    grand=os.path.dirname(parent); dirname=os.path.basename(parent)
    grandfd=os.open(grand, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
except FileNotFoundError:
    raise SystemExit(0) # parent directory already absent: idempotent retry.
try:
    try:
        dirfd=os.open(dirname, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW, dir_fd=grandfd)
    except FileNotFoundError:
        raise SystemExit(0)
    try:
        before_dir=os.fstat(dirfd)
        assert root_private_directory(before_dir)
        entries=os.listdir(dirfd)
        if name in entries:
            assert entries == [name]
            before_socket=os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            assert root_socket(before_socket)
        else:
            assert entries == []
            before_socket=None
        assert no_live_socket()
        # Recheck both identities after the last live-socket observation.
        assert os.fstat(dirfd).st_dev == before_dir.st_dev and os.fstat(dirfd).st_ino == before_dir.st_ino
        if before_socket is not None:
            now=os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            assert now.st_dev == before_socket.st_dev and now.st_ino == before_socket.st_ino and root_socket(now)
            assert no_live_socket()
            os.unlink(name, dir_fd=dirfd)
        assert os.listdir(dirfd) == []
        parent_now=os.stat(dirname, dir_fd=grandfd, follow_symlinks=False)
        assert parent_now.st_dev == before_dir.st_dev and parent_now.st_ino == before_dir.st_ino and root_private_directory(parent_now)
        os.rmdir(dirname, dir_fd=grandfd)
    finally:
        os.close(dirfd)
finally:
    os.close(grandfd)
PAIR_RESET_TOMBSTONE
}

workspace_reset_only_cleanup()
{
   local workspace="$1" socket="$2" mount_status
   workspace_guest_reset_stop_safe "$workspace" || return 1
   # A reset receipt proves old kernel objects absent. This branch never names
   # retained PID/cgroup/netlink/mount targets; it may remove only a verified
   # stale filesystem socket tombstone through workspace_reset_tombstone_cleanup.
   if workspace_has_mountpoint_beneath "$workspace"; then
      return 1
   else
      mount_status=$?
      [[ "$mount_status" == 1 ]] || return 1
   fi
   workspace_reset_tombstone_cleanup "$workspace" "$socket" || return 1
   [[ -d "$workspace" && ! -L "$workspace" ]] || return 1
   rm -rf -- "$workspace"
}


workspace_guest_reset_stop_safe()
{
   local workspace="$1" path operation pair_path fence_boot guest current absence identity current_guest fence_text absence_text completed
   local -a descriptor_args=()
   path="$(pair_workspace_fence_path "$workspace")"
   pair_regular_root_receipt "$path" || return 1
   operation="$(sed -n 's/^operationID=//p' "$path")"
   fence_boot="$(sed -n 's/^bootID=//p' "$path")"
   guest="$(sed -n 's/^guestID=//p' "$path")"
   [[ "$operation" =~ ^0x[0-9a-f]{2,32}$ && "$fence_boot" =~ ^[0-9a-f-]{36}$ ]] || return 1
   pair_path="/mnt/prodigy-vdc-pairs/${operation}"
   [[ -d "$pair_path" && ! -L "$pair_path" && -r "$pair_path/phase" && "$(<"$pair_path/phase")" == removed &&
      -f "$pair_path/descriptor" && ! -L "$pair_path/descriptor" ]] || return 1
   mapfile -t descriptor_args < "$pair_path/descriptor"
   [[ "${#descriptor_args[@]}" == 14 ]] || return 1
   pair_parse "${descriptor_args[@]}" || return 1
   [[ "$pair_dir" == "$pair_path" && "$(pair_descriptor)" == "$(<"$pair_path/descriptor")" ]] || return 1
   [[ "$workspace" == "$pair_source_workspace" || "$workspace" == "$pair_target_workspace" ]] || return 1
   identity="$(pair_guest_reset_identity)" || return 1
   IFS=$'\t' read -r current current_guest <<<"$identity"
   [[ "$current_guest" == "$guest" && "$current" != "$fence_boot" ]] || return 1
   pair_fence_removed_exact "$fence_boot" "$guest" || return 1
   # The current workspace marker must be the exact bound copy selected by
   # this parsed descriptor; only an absent already-deleted peer is permitted.
   # descriptor, never merely a receipt with the same operation text.
   fence_text="$(pair_fence_text "$fence_boot" "$guest")" || return 1
   pair_receipt_exact "$path" "$fence_text" || return 1
   absence="$pair_path/guest-reset-absence"
   pair_regular_root_receipt "$absence" || return 1
   absence_text="$(<"$absence")"
   completed="$(sed -n 's/^currentBootID=//p' "$absence")"
   [[ "$completed" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
      "$completed" != 00000000-0000-0000-0000-000000000000 && "$completed" != "$fence_boot" &&
      "$absence_text" == "${fence_text}"$'\n'"currentBootID=${completed}" ]] || return 1
   pair_receipt_exact "$absence" "$absence_text"
}

pair_owner_live()
{
   [[ -f "$pair_dir/owner" && ! -L "$pair_dir/owner" ]] || return 1
   read -r pair_pid pair_start pair_mount < "$pair_dir/owner"
   [[ "$pair_pid" =~ ^[1-9][0-9]*$ && "$pair_pid" -gt 1 && -r "/proc/$pair_pid/stat" ]] || return 1
   local current
   current="$(awk '{sub(/^.*\) /, ""); print $20}' "/proc/$pair_pid/stat")"
   [[ "$current" == "$pair_start" && "$(stat -Lc %i "/proc/$pair_pid/ns/mnt")" == "$pair_mount" ]]
}

pair_owner_dead()
{
   local owner_pid owner_start owner_mount extra current
   [[ -e "$pair_dir/owner" ]] || return 0
   pair_regular_root_receipt "$pair_dir/owner" || return 1
   read -r owner_pid owner_start owner_mount extra < "$pair_dir/owner"
   [[ -z "$extra" && "$owner_pid" =~ ^[1-9][0-9]*$ && "$owner_pid" -gt 1 &&
      "$owner_start" =~ ^[0-9]+$ && "$owner_mount" =~ ^[0-9]+$ ]] || return 1
   [[ -r "/proc/$owner_pid/stat" && -e "/proc/$owner_pid/ns/mnt" ]] || return 0
   current="$(awk '{sub(/^.*\) /, ""); print $20}' "/proc/$owner_pid/stat")" || return 1
   [[ "$current" != "$owner_start" || "$(stat -Lc %i "/proc/$owner_pid/ns/mnt")" != "$owner_mount" ]]
}

pair_parent_identity()
{
   local workspace="$1" runtime="$2" index="$3" address="$4" provider_pid
   provider_pid="$(<"$workspace/virtual-datacenter.pid")"
   provider_process "$provider_pid" "$workspace" || return 1
   [[ "$(runtime_identity_for_workspace "$workspace" "$provider_pid")" == "$runtime" ]] || return 1
   python3 - "$workspace/test-cluster-manifest.json" "$runtime" "$index" "$address" <<'PAIR_PARENT' || return 1
import json,sys
path,runtime,index,address=sys.argv[1:]
m=json.load(open(path)); node=next(n for n in m['nodes'] if n['index']==int(index))
assert m['parentNamespace']=='pvd-p-'+runtime and node['ipv4']==address
assert node['namespace']=='pvd-m'+index+'-'+runtime
assert all(n['public6'].startswith('2001:db8:100:') for n in m['nodes'])
PAIR_PARENT
   printf '%s\n' "$provider_pid"
}

pair_rules()
{
   local mark="$1" current
   [[ "$mark" == 1 || "$mark" == 2 ]] || return 2
   # The map is the only selector. Replacing its element is one kernel
   # transaction; an already marked SYN retry retains its original owner.
   if ip netns exec pair-router nft list table inet prodigy_pair >/dev/null 2>&1; then
      current="$(pair_selected)"
      [[ "$current" != 2 || "$mark" == 2 ]] || return 1
      # nft batches both commands in one transaction; there is no exposed
      # interval with an empty map. Element replacement has no `replace` verb.
      printf 'delete element inet prodigy_pair owner { 0 }\nadd element inet prodigy_pair owner { 0 : %s }\n' "$mark" |
         ip netns exec pair-router nft -f -
      return
   fi
   ip netns exec pair-router nft -f - <<EOF_PAIR_NFT
table inet prodigy_pair {
 map owner { type mark : mark; elements = { 0 : $mark }; }
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  iifname "client0" ip daddr $pair_vip tcp dport $pair_port ct mark 0 ct state new ct mark set ct mark map @owner
  meta mark set ct mark
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  iifname "client0" oifname "source0" ip daddr $pair_vip tcp dport $pair_port ct mark 1 accept
  iifname "client0" oifname "target0" ip daddr $pair_vip tcp dport $pair_port ct mark 2 accept
  iifname "source0" oifname "client0" ip saddr $pair_vip tcp sport $pair_port ct mark 1 ct state established,related accept
  iifname "target0" oifname "client0" ip saddr $pair_vip tcp sport $pair_port ct mark 2 ct state established,related accept
 }
}
EOF_PAIR_NFT
}

pair_selected()
{
   ip netns exec pair-router nft -j list map inet prodigy_pair owner | python3 -c '
import json,sys
maps=[x["map"] for x in json.load(sys.stdin)["nftables"] if "map" in x]
assert len(maps)==1
entry=maps[0]["elem"]
def mark(value):
 assert isinstance(value,(int,str)) and not isinstance(value,bool)
 return int(value,0) if isinstance(value,str) else value
assert len(entry)==1 and len(entry[0])==2 and mark(entry[0][0])==0 and mark(entry[0][1]) in (1,2)
print(mark(entry[0][1]))'
}

pair_query()
{
   local selected counts
   selected="$(pair_selected)" || return 1
   # Conntrack's proc view is scoped to this namespace. Parsing failures and
   # unavailable accounting are errors, never evidence of zero source flows.
   counts="$(ip netns exec pair-router python3 - "$pair_vip" "$pair_port" <<'PAIR_COUNT'
import sys
vip,port=sys.argv[1:]; counts={1:0,2:0}
with open('/proc/net/nf_conntrack') as f:
 for line in f:
  fields=line.split(); original={}; mark=None
  for field in fields:
   if '=' not in field: continue
   key,value=field.split('=',1)
   if key=='mark': mark=int(value,0)
   elif key not in original: original[key]=value
  if original.get('src')=='172.30.240.2' and original.get('dst')==vip and original.get('dport')==port:
   assert 'tcp' in fields and mark in counts
   counts[mark]+=1
print(counts[1],counts[2])
PAIR_COUNT
)"
   local source target
   read -r source target <<< "$counts"
   printf 'PAIR_BOUNDARY operationID=%s sourceClusterUUID=%s targetClusterUUID=%s sourceRuntimeIdentity=%s targetRuntimeIdentity=%s sourceMachineIndex=%s targetMachineIndex=%s selected=%s drainCapability=1 sourceFlows=%s targetFlows=%s\n' \
      "$pair_id" "$pair_source_uuid" "$pair_target_uuid" "$pair_source_runtime" "$pair_target_runtime" \
      "$pair_source_index" "$pair_target_index" "$selected" "$source" "$target"
   [[ "${1:-query}" != drain || ( "$selected" == 2 && "$source" == 0 ) ]]
}

pair_link_identity()
{
   ip -n "$1" -j link show "$2" | python3 -c '
import json,sys
links=json.load(sys.stdin); assert len(links)==1
link=links[0]
assert link["ifindex"]>0 and link["link_index"]>0 and link["address"]
print(json.dumps([link["ifindex"],link["link_index"],link["address"]],separators=(",",":")))'
}

pair_link_owned()
{
   local side="$1" link="$2"
   if [[ -f "$pair_dir/$side-link" ]]; then
      [[ "$(pair_link_identity "pair-$side" "$link")" == "$(<"$pair_dir/$side-link")" ]]
      return
   fi
   # The peer MAC is journaled before creation. A crash between the move and
   # identity receipt cannot strand an unidentifiable link. This fallback is
   # valid only before any parent route effects were authorized.
   [[ -f "$pair_dir/$side-link-intent" && ! -f "$pair_dir/$side-route-intent" &&
      -z "$(ip -n "pair-$side" route show exact "$pair_vip/32")" &&
      -z "$(ip -n "pair-$side" route show exact 172.30.240.0/30)" ]] || return 1
   ip -n "pair-$side" -d -j link show "$link" | python3 -c '
import json,sys
links=json.load(sys.stdin); assert len(links)==1
assert links[0]["linkinfo"]["info_kind"]=="veth" and links[0]["address"]==sys.argv[1]
' "$(<"$pair_dir/$side-link-intent")"
}

# Return 0 only if a successful namespace inventory contains this exact link,
# 1 only if that successful inventory omits it, and 2 for any command or JSON
# error. A nonzero `ip link show <name>` alone is not evidence of teardown.
pair_link_presence()
{
   local namespace="$1" link="$2" inventory
   inventory="$(ip -n "$namespace" -j link show)" || return 2
   python3 -c '
import json,sys
try:
 links=json.loads(sys.stdin.read())
 assert isinstance(links,list)
 names=[]
 for item in links:
  assert isinstance(item,dict) and isinstance(item.get("ifname"),str) and item["ifname"]
  names.append(item["ifname"])
 assert len(names)==len(set(names))
except Exception:
 raise SystemExit(2)
raise SystemExit(0 if sys.argv[1] in names else 1)
' "$link" <<<"$inventory"
}

# A router namespace can be torn down asynchronously after its owner is
# SIGKILLed.  Its veth peer may therefore disappear between the first lookup
# and the identity read below.  Absence is safe; any link which still exists
# must prove the journaled identity before this owner deletes it.
pair_remove_owned_link()
{
   local side="$1" link="$2" presence
   if pair_link_presence "pair-$side" "$link"; then
      :
   else
      presence=$?
      [[ "$presence" == 1 ]] && return 0
      return 1
   fi
   if pair_link_owned "$side" "$link"; then
      if ip -n "pair-$side" link del "$link"; then return 0; fi
      # Do not turn a concurrent kernel peer teardown into a leaked boundary.
      if pair_link_presence "pair-$side" "$link"; then return 1; else
         presence=$?
         [[ "$presence" == 1 ]] && return 0
         return 1
      fi
   fi
   # A failed identity read is acceptable only when a *successful* inventory
   # immediately proves the link vanished. A lookup error remains fail-closed.
   if pair_link_presence "pair-$side" "$link"; then return 1; else
      presence=$?
      [[ "$presence" == 1 ]] && return 0
      return 1
   fi
}

pair_require_no_clients()
{
   # A probe may outlive the supervisor. Do not claim cleanup while a process
   # still owns either endpoint namespace. Inodes are recorded before exposure.
   python3 - "$pair_dir" <<'PAIR_NO_CLIENTS'
import errno,pathlib,sys
root=pathlib.Path(sys.argv[1]); inodes=set()
for name in ('router-network','client-network'):
 p=root/name
 if p.exists(): inodes.add(int(p.read_text().strip()))
for p in pathlib.Path('/proc').glob('[0-9]*/ns/net'):
 try: inode=p.stat().st_ino
 except OSError as e:
  if e.errno in (errno.ENOENT,errno.ESRCH): continue
  raise
 if inode in inodes: raise SystemExit('pair boundary still has an active client or router process')
PAIR_NO_CLIENTS
}

pair_cleanup_inside()
{
   pair_require_no_clients || return 1
   local status=0 side route_ip route_dev expected
   for side in source target; do
      route_ip="$pair_source_ip"; route_dev=pairSource0
      [[ "$side" == source ]] || { route_ip="$pair_target_ip"; route_dev=pairTarget0; }
      if [[ -e "/run/netns/pair-$side" ]]; then
         # Routes were added, never replaced; only this exact nexthop belongs
         # to the endpoint. Foreign changes are retained and reported.
         expected="$(ip -n "pair-$side" -o route show exact "$pair_vip/32")"
         if [[ -f "$pair_dir/$side-route-intent" && -n "$expected" ]]; then
            [[ "$expected" == "$pair_vip via $route_ip dev vdcbr0"* ]] || { status=1; continue; }
            ip -n "pair-$side" route del "$pair_vip/32" via "$route_ip" dev vdcbr0 || status=1
         fi
         if [[ -f "$pair_dir/$side-route-intent" && -f "$pair_dir/$side-forwarding" ]]; then
            ip netns exec "pair-$side" sysctl -q -w "net.ipv4.ip_forward=$(<"$pair_dir/$side-forwarding")" || status=1
         fi
      fi
   done
   # Deleting our router namespace drops its peer links and their connected
   # return routes; the retained parent namespace bindings then release.
   for name in pair-client pair-router; do
      if [[ -e "/run/netns/$name" ]]; then ip netns del "$name" || status=1; fi
   done
   for side in source target; do
      if [[ -e "/run/netns/pair-$side" ]]; then
         route_dev=pairSource0
         [[ "$side" == source ]] || route_dev=pairTarget0
         if ! pair_remove_owned_link "$side" "$route_dev"; then
            echo "pair boundary refuses changed $side peer link" >&2
            status=1
         fi
         umount "/run/netns/pair-$side" || status=1
      fi
   done
   [[ "$status" == 0 ]] && pair_write "$pair_dir/phase" removed
   return "$status"
}

pair_recover_remove()
{
   pair_parse "$@"
   [[ "$(pair_descriptor)" == "$(<"$pair_dir/descriptor")" ]]
   # A reset-required pair can only be closed after a new guest boot proves
   # its old kernel resources absent.  Do not bind or mutate stale namespaces.
   if [[ "$(<"$pair_dir/phase")" == reset-required ]]; then
      pair_guest_reset_completion_line >/dev/null || return 1
      pair_write "$pair_dir/phase" removed
      pair_guest_reset_completion_line
      return
   fi
   # Never race a still-live owner, including one which is still preparing.
   if pair_owner_live; then return 1; fi
   pair_require_no_clients
   mount --make-rprivate /
   mount -t tmpfs -o mode=0700,nosuid,nodev tmpfs /run/netns
   local side workspace runtime index address provider_pid
   for side in source target; do
      # No journaled parent binding means no effects were issued in that parent.
      [[ -f "$pair_dir/$side-namespace" ]] || continue
      workspace="$pair_source_workspace"; runtime="$pair_source_runtime"; index="$pair_source_index"; address="$pair_source_ip"
      [[ "$side" == source ]] || { workspace="$pair_target_workspace"; runtime="$pair_target_runtime"; index="$pair_target_index"; address="$pair_target_ip"; }
      provider_pid="$(pair_parent_identity "$workspace" "$runtime" "$index" "$address")"
      touch "/run/netns/pair-$side"
      mount --bind "/proc/$provider_pid/root/run/netns/pvd-p-$runtime" "/run/netns/pair-$side"
      [[ "$(stat -Lc %i "/run/netns/pair-$side")" == "$(<"$pair_dir/$side-namespace")" ]]
   done
   pair_cleanup_inside
}

pair_serve()
{
   pair_parse "$@"
   [[ "$(pair_descriptor)" == "$(<"$pair_dir/descriptor")" ]]
   mount --make-rprivate /
   pair_write "$pair_dir/owner" "$$ $(awk '{sub(/^.*\) /, ""); print $20}' /proc/$$/stat) $(stat -Lc %i /proc/$$/ns/mnt)"
   # Private netns handles cannot disappear when the invoking CLI exits.
   mount -t tmpfs -o mode=0700,nosuid,nodev tmpfs /run/netns
   trap 'pair_cleanup_inside || true' EXIT
   trap 'exit 0' TERM INT HUP
   local side workspace runtime index address provider_pid namespace_source
   for side in source target; do
      workspace="$pair_source_workspace"; runtime="$pair_source_runtime"; index="$pair_source_index"; address="$pair_source_ip"
      [[ "$side" == source ]] || { workspace="$pair_target_workspace"; runtime="$pair_target_runtime"; index="$pair_target_index"; address="$pair_target_ip"; }
      provider_pid="$(pair_parent_identity "$workspace" "$runtime" "$index" "$address")"
      namespace_source="/proc/$provider_pid/root/run/netns/pvd-p-$runtime"
      [[ -e "$namespace_source" ]]
      touch "/run/netns/pair-$side"
      mount --bind "$namespace_source" "/run/netns/pair-$side"
      pair_write "$pair_dir/$side-namespace" "$(stat -Lc %i "/run/netns/pair-$side")"
      # Refuse preexisting routes/interfaces before changing the parent.
      [[ -z "$(ip -n "pair-$side" route show exact "$pair_vip/32")" ]]
      [[ -z "$(ip -n "pair-$side" route show exact 172.30.240.0/30)" ]]
      local parent_link=pairSource0
      [[ "$side" == source ]] || parent_link=pairTarget0
      if ip -n "pair-$side" link show "$parent_link" >/dev/null 2>&1; then return 1; fi
      pair_write "$pair_dir/$side-forwarding" "$(ip netns exec "pair-$side" sysctl -n net.ipv4.ip_forward)"
      pair_write "$pair_dir/$side-link-intent" "$(python3 - "$pair_id" "$side" <<'PAIR_MAC'
import hashlib,sys
mac=b'\x02'+hashlib.sha256((sys.argv[1]+':'+sys.argv[2]).encode()).digest()[:5]
print(':'.join(f'{b:02x}' for b in mac))
PAIR_MAC
)"
   done
   ip netns add pair-router
   ip netns add pair-client
   pair_write "$pair_dir/router-network" "$(stat -Lc %i /run/netns/pair-router)"
   pair_write "$pair_dir/client-network" "$(stat -Lc %i /run/netns/pair-client)"
   ip -n pair-router link add client0 type veth peer name client-peer
   ip -n pair-router link set client-peer netns pair-client
   ip -n pair-client link set client-peer name client0
   ip -n pair-router link add source0 type veth peer name pairSource0 address "$(<"$pair_dir/source-link-intent")"
   ip -n pair-router link set pairSource0 netns pair-source
   pair_write "$pair_dir/source-link" "$(pair_link_identity pair-source pairSource0)"
   ip -n pair-router link add target0 type veth peer name pairTarget0 address "$(<"$pair_dir/target-link-intent")"
   ip -n pair-router link set pairTarget0 netns pair-target
   pair_write "$pair_dir/target-link" "$(pair_link_identity pair-target pairTarget0)"
   ip -n pair-client addr add 172.30.240.2/30 dev client0
   ip -n pair-client link set client0 up
   ip -n pair-client route add "$pair_vip/32" via 172.30.240.1 dev client0
   ip -n pair-router addr add 172.30.240.1/30 dev client0
   ip -n pair-router addr add 169.254.240.1/30 dev source0
   ip -n pair-router addr add 169.254.240.5/30 dev target0
   for link in client0 source0 target0; do ip -n pair-router link set "$link" up; done
   ip netns exec pair-router sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
   ip -n pair-router route add "$pair_vip/32" via 169.254.240.2 dev source0 table 101
   ip -n pair-router route add "$pair_vip/32" via 169.254.240.6 dev target0 table 102
   ip -n pair-router rule add priority 10001 to "$pair_vip/32" fwmark 1 lookup 101
   ip -n pair-router rule add priority 10002 to "$pair_vip/32" fwmark 2 lookup 102
   ip -n pair-source addr add 169.254.240.2/30 dev pairSource0
   ip -n pair-target addr add 169.254.240.6/30 dev pairTarget0
   for side in source target; do
      local link=pairSource0 gateway=169.254.240.1 selected_ip="$pair_source_ip"
      [[ "$side" == source ]] || { link=pairTarget0; gateway=169.254.240.5; selected_ip="$pair_target_ip"; }
      ip -n "pair-$side" link set "$link" up
      ip -n "pair-$side" route add 172.30.240.0/30 via "$gateway" dev "$link"
      pair_write "$pair_dir/$side-route-intent" "$pair_vip $selected_ip"
      ip -n "pair-$side" route add "$pair_vip/32" via "$selected_ip" dev vdcbr0
      ip netns exec "pair-$side" sysctl -q -w net.ipv4.ip_forward=1
   done
   pair_rules 1
   pair_write "$pair_dir/phase" prepared
   while [[ ! -e "$pair_dir/stop" ]]; do sleep 0.2; done
}

pair_action()
{
   local action="$1"; shift
   pair_parse "$@"
   # Admission is durable before provider creation. An absent operation
   # directory proves that no provider effect for this identity was issued.
   if [[ "$action" == remove && ! -e "$pair_dir" ]]; then return; fi
   [[ -r "$pair_dir/descriptor" && "$(pair_descriptor)" == "$(<"$pair_dir/descriptor")" ]]
   if [[ "$action" == armGuestReset ]]; then
      pair_arm_guest_reset
      return
   fi
   if [[ "$action" == remove && -f "$pair_dir/phase" && "$(<"$pair_dir/phase")" == removed ]]; then
      if [[ -e "$pair_dir/guest-reset-absence" || -L "$pair_dir/guest-reset-absence" ]]; then
         pair_guest_reset_completion_line
      else
         return 0
      fi
      return
   fi
   if [[ "$(<"$pair_dir/phase")" == reset-required ]]; then
      # No query, selection, probe, or crash can turn a reset fence into a
      # live pair.  A changed boot closes without entering a namespace or
      # touching any retained link/cgroup/socket identity.
      [[ "$action" == remove ]] || return 1
      pair_guest_reset_completion_line >/dev/null || return 1
      pair_write "$pair_dir/phase" removed
      pair_guest_reset_completion_line
      return
   fi
   if ! pair_owner_live; then
      [[ "$action" == remove ]] || return 1
      exec unshare --mount --propagation private -- bash "$0" --pair-recover-remove "$@"
   fi
   if [[ "$action" == remove ]]; then
      pair_require_no_clients
      pair_write "$pair_dir/stop" requested
      for _ in $(seq 1 100); do
         [[ "$(<"$pair_dir/phase")" != removed ]] || return 0
         sleep 0.1
      done
      return 1
   fi
   [[ "$(<"$pair_dir/phase")" == prepared ]]
   if [[ "$action" == crashOwner ]]; then
      python3 - "$pair_pid" "$pair_start" "$pair_mount" <<'PAIR_CRASH'
import os,pathlib,signal,sys
pid,start,mount=map(int,sys.argv[1:])
fd=os.pidfd_open(pid)
try:
 assert int(pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(') ',1)[1].split()[19])==start
 assert pathlib.Path(f'/proc/{pid}/ns/mnt').stat().st_ino==mount
 signal.pidfd_send_signal(fd,signal.SIGKILL)
finally: os.close(fd)
PAIR_CRASH
      for _ in $(seq 1 100); do
         if ! pair_owner_live; then return 0; fi
         sleep 0.1
      done
      return 1
   fi
   exec nsenter -t "$pair_pid" -m -- bash "$0" --pair-inside "$action" "$@"
}

pair_inside()
{
   local action="$1"; shift
   pair_parse "$@"
   pair_owner_live
   [[ "$(stat -Lc %i /proc/self/ns/mnt)" == "$pair_mount" && "$(pair_descriptor)" == "$(<"$pair_dir/descriptor")" ]]
   case "$action" in
      query|drain) pair_query "$action" ;;
      selectTarget) pair_rules 2; pair_query ;;
      probe)
         [[ "$#" == 17 ]]
         ip netns exec pair-client timeout 60 python3 - "$pair_vip" "$pair_port" "${15}" "${16}" "${17}" <<'PAIR_PROBE'
import json,socket,sys,time
vip,port,expected,count,interval=sys.argv[1:]; count=int(count); interval=int(interval)
assert 1<=count<=1024 and 0<=interval<=60000 and (count-1)*interval<=50000
start=time.monotonic_ns()
with socket.create_connection((vip,int(port)),timeout=3) as s:
 s.settimeout(3); stream=s.makefile('rb')
 for seq in range(count):
  sent=time.monotonic_ns(); s.sendall(('identity:'+str(seq)+'\n').encode())
  reply=stream.readline(4097).decode().rstrip('\n')
  ok=reply.startswith('deploymentID='+expected+' containerUUID=') and reply.endswith(' request='+str(seq))
  print('PAIR_BOUNDARY_REQUEST '+json.dumps(dict(sequence=seq,reply=reply,ok=ok,sentNs=sent,receivedNs=time.monotonic_ns())),flush=True)
  assert ok
  if seq+1<count: time.sleep(interval/1000)
print('PAIR_BOUNDARY_CONNECTION '+json.dumps(dict(startNs=start,endNs=time.monotonic_ns(),requests=count)),flush=True)
PAIR_PROBE
         ;;
      *) return 2 ;;
   esac
}


# Pair-control transit is deliberately separate from the existing pair
# application boundary above.  Typed Mothership code selects and authorizes the
# two immutable rosters; this provider only binds those saved arguments to the
# two currently-live VDC parent namespaces.
pair_control_parse()
{
   [[ ( "$#" -eq 12 || "$#" -eq 14 || "$#" -eq 15 || "$#" -eq 18 || "$#" -eq 19 || "$#" -eq 25 ) && "${EUID}" -eq 0 ]] || return 2
   pair_control_args=("${@:1:12}")
   pair_control_service_args=()
   pair_control_masque_args=()
   pair_control_fault_delay_ms=""; pair_control_fault_duration_ms=""; pair_control_fault_direction=both
   pair_control_fault_kind=drop; pair_control_fault_latency_ms=0; pair_control_fault_percentage_bps=0; pair_control_fault_seed=0
   if [[ "$#" -eq 25 ]]; then pair_control_service_args=("${@:13:13}"); fi
   if [[ "$#" -eq 18 ]]; then pair_control_masque_args=("${@:13:6}"); fi
   if [[ "$#" -eq 14 || "$#" -eq 15 ]]; then
      pair_control_fault_delay_ms="${13}"; pair_control_fault_duration_ms="${14}"
      [[ "$#" -eq 15 ]] && pair_control_fault_direction="${15}"
   fi
   if [[ "$#" -eq 19 ]]; then
      pair_control_fault_kind="${13}"; pair_control_fault_delay_ms="${14}"; pair_control_fault_duration_ms="${15}"
      pair_control_fault_latency_ms="${16}"; pair_control_fault_percentage_bps="${17}"; pair_control_fault_seed="${18}"; pair_control_fault_direction="${19}"
      pair_control_netem_validate || return 2
   fi
   pair_control_id="$1"; pair_control_first_uuid="$2"; pair_control_second_uuid="$3"
   pair_control_first_workspace="$4"; pair_control_second_workspace="$5"
   pair_control_first_runtime="$6"; pair_control_second_runtime="$7"
   pair_control_first_subnet="$8"; pair_control_second_subnet="$9"
   pair_control_first_endpoints="${10}"; pair_control_second_endpoints="${11}"; pair_control_port="${12}"
   local identity
   for identity in "$pair_control_id" "$pair_control_first_uuid" "$pair_control_second_uuid"; do
      [[ "$identity" =~ ^0x[0-9a-f]{2,32}$ && $(( ${#identity} % 2 )) == 0 && "${identity:2:2}" != 00 ]] || return 2
   done
   [[ "$pair_control_first_uuid" != "$pair_control_second_uuid" &&
      "$pair_control_first_workspace" != "$pair_control_second_workspace" &&
      "$pair_control_first_runtime" != "$pair_control_second_runtime" ]] || return 2
   valid_workspace "$pair_control_first_workspace" && valid_workspace "$pair_control_second_workspace" || return 2
   if ! python3 - "$pair_control_first_runtime" "$pair_control_second_runtime" \
      "$pair_control_first_subnet" "$pair_control_second_subnet" \
      "$pair_control_first_endpoints" "$pair_control_second_endpoints" "$pair_control_port" <<'PAIR_CONTROL_PARSE'
import ipaddress,sys
first_runtime,second_runtime,first_subnet,second_subnet,first_csv,second_csv,port=sys.argv[1:]
assert all(str(int(x))==x and 1<int(x)<=2**64-1 for x in (first_runtime,second_runtime))
assert str(int(port))==port and int(port)==315
first_network=ipaddress.IPv6Network(first_subnet,strict=True)
second_network=ipaddress.IPv6Network(second_subnet,strict=True)
assert first_network.prefixlen==64 and second_network.prefixlen==64 and first_network!=second_network
assert first_network.with_prefixlen==first_subnet and second_network.with_prefixlen==second_subnet
def roster(value,network):
    items=value.split(',')
    assert 1<=len(items)<=16 and all(items)
    addresses=[ipaddress.IPv6Address(x) for x in items]
    assert [x.compressed for x in addresses]==items
    assert all(x in network and x!=network.network_address for x in addresses)
    assert len(set(addresses))==len(addresses) and addresses==sorted(addresses)
roster(first_csv,first_network); roster(second_csv,second_network)
PAIR_CONTROL_PARSE
   then
      return 2
   fi
   if [[ "$#" -eq 14 || "$#" -eq 15 ]]; then
      if ! python3 - "$pair_control_fault_delay_ms" "$pair_control_fault_duration_ms" "$pair_control_fault_direction" <<'PAIR_CONTROL_FAULT_PARSE'
import sys
delay,duration,direction=sys.argv[1:]
assert all(value.isdecimal() and str(int(value))==value for value in (delay,duration))
assert 0<=int(delay)<=30000 and 1<=int(duration)<=60000
assert direction in ('both','first-to-second','second-to-first')
PAIR_CONTROL_FAULT_PARSE
      then
         return 2
      fi
   fi
   pair_control_dir="/mnt/prodigy-vdc-pair-control/$pair_control_id"
   [[ ! -L "$pair_control_dir" ]] || return 2
   if [[ ${#pair_control_service_args[@]} -ne 0 ]]; then
      pair_control_parse_service_args "${pair_control_service_args[@]}" || return 2
      pair_control_service_side || return 2
   fi
   if [[ ${#pair_control_masque_args[@]} -ne 0 ]]; then
      pair_control_parse_masque_args "${pair_control_masque_args[@]}" || return 2
      pair_control_masque_side || return 2
   fi
}

# One authenticated MASQUE connector-to-listener UDP tuple.  This is an
# underlay exception selected by Mothership from the durable gateway authority,
# never a public/subnet forwarding rule.
pair_control_parse_masque_args()
{
   [[ "$#" -eq 6 ]] || return 2
   pair_control_masque_source_machine="$1"; pair_control_masque_destination_machine="$2"
   pair_control_masque_source_private6="$3"; pair_control_masque_destination_private6="$4"
   pair_control_masque_destination_public6="$5"; pair_control_masque_udp_port="$6"
   python3 - "$pair_control_masque_source_machine" "$pair_control_masque_destination_machine" \
      "$pair_control_masque_source_private6" "$pair_control_masque_destination_private6" \
      "$pair_control_masque_destination_public6" "$pair_control_masque_udp_port" <<'PAIR_CONTROL_MASQUE_PARSE'
import ipaddress,re,sys
source_machine,destination_machine,source_private,destination_private,destination_public,port=sys.argv[1:]
ident=re.compile(r'^0x[0-9a-f]{2,32}$')
assert all(ident.fullmatch(v) and len(v[2:])%2==0 and int(v,16)!=0 for v in (source_machine,destination_machine))
assert source_machine != destination_machine
assert str(int(port))==port and 1<=int(port)<=65535
for value in (source_private,destination_private,destination_public):
 address=ipaddress.IPv6Address(value)
 assert address.compressed==value and not (address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local)
assert len({source_private,destination_private,destination_public})==3
PAIR_CONTROL_MASQUE_PARSE
}

# Service tuple arguments are supplied only by the typed Mothership owner.
# They are still parsed independently here because the provider must never
# route an arbitrary address merely because it appears after a valid boundary.
pair_control_parse_service_args()
{
   [[ "$#" -eq 13 ]] || return 2
   pair_control_service_source_uuid="$1"; pair_control_service_destination_uuid="$2"
   pair_control_service_source_deployment="$3"; pair_control_service_destination_deployment="$4"
   pair_control_service_source_permission="$5"; pair_control_service_destination_permission="$6"
   pair_control_service_slot="$7"; pair_control_service_source_address="$8"; pair_control_service_source_port="$9"
   pair_control_service_destination_address="${10}"; pair_control_service_destination_port="${11}"
   pair_control_service_source_ingress_private6="${12}"; pair_control_service_destination_ingress_private6="${13}"
   python3 - "$pair_control_first_uuid" "$pair_control_second_uuid" \
      "$pair_control_service_source_uuid" "$pair_control_service_destination_uuid" \
      "$pair_control_service_source_deployment" "$pair_control_service_destination_deployment" \
      "$pair_control_service_source_permission" "$pair_control_service_destination_permission" \
      "$pair_control_service_slot" "$pair_control_service_source_address" "$pair_control_service_source_port" \
      "$pair_control_service_destination_address" "$pair_control_service_destination_port" \
      "$pair_control_service_source_ingress_private6" "$pair_control_service_destination_ingress_private6" <<'PAIR_CONTROL_SERVICE_PARSE'
import ipaddress,re,sys
first,second,source,destination,source_deployment,destination_deployment,source_permission,destination_permission,slot,source_address,source_port,destination_address,destination_port,source_ingress,destination_ingress=sys.argv[1:]
ident=re.compile(r'^0x[0-9a-f]{2,32}$')
assert all(ident.fullmatch(v) and len(v[2:])%2==0 and int(v,16)!=0 for v in (first,second,source,destination,source_permission,destination_permission))
assert {source,destination}=={first,second} and source!=destination
assert all(str(int(v))==v and int(v)>0 for v in (source_deployment,destination_deployment,source_port,destination_port))
assert str(int(slot))==slot and 0<=int(slot)<1024
for text in (source_address,destination_address,source_ingress,destination_ingress):
    value=ipaddress.IPv6Address(text)
    assert value.compressed==text and not (value.is_unspecified or value.is_multicast or value.is_loopback or value.is_link_local)
assert source_ingress != destination_ingress
PAIR_CONTROL_SERVICE_PARSE
}

pair_control_service_descriptor()
{
   printf '%s\n' "${pair_control_service_args[@]}"
}

pair_control_masque_descriptor()
{
   printf '%s\n' "${pair_control_masque_args[@]}"
}

pair_control_descriptor() { printf '%s\n' "${pair_control_args[@]}"; }

pair_control_digest()
{
   command -v sha256sum >/dev/null || return 1
   pair_control_descriptor | sha256sum | awk '{print $1}'
}

pair_control_tag()
{
   local digest
   digest="$(pair_control_digest)" || return 1
   [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
   printf '%s\n' "${digest:0:10}"
}


pair_control_link_mac()
{
   local side="$1"
   python3 - "$(pair_control_digest)" "$side" <<'PAIR_CONTROL_MAC'
import hashlib,sys
mac=b'\x02'+hashlib.sha256((sys.argv[1]+':'+sys.argv[2]).encode()).digest()[:5]
print(':'.join(f'{byte:02x}' for byte in mac))
PAIR_CONTROL_MAC
}


# The manifest remains the provider's signed-by-ownership description of its
# own VDC.  The pair UUID is intentionally not inferred here: it is an
# authority-level relationship checked by the typed caller before it invokes us.
pair_control_parent_identity()
{
   local workspace="$1" runtime="$2" subnet="$3" endpoints="$4" provider_pid
   pair_regular_root_receipt "$workspace/virtual-datacenter.pid" &&
      pair_regular_root_receipt "$workspace/virtual-datacenter.identity" &&
      pair_regular_root_receipt "$workspace/test-cluster-manifest.json" || return 1
   provider_pid="$(<"$workspace/virtual-datacenter.pid")"
   provider_process "$provider_pid" "$workspace" || return 1
   [[ "$(runtime_identity_for_workspace "$workspace" "$provider_pid")" == "$runtime" ]] || return 1
   if ! python3 - "$workspace/test-cluster-manifest.json" "$workspace" "$runtime" "$subnet" "$endpoints" <<'PAIR_CONTROL_PARENT'
import ipaddress,json,sys
path,workspace,runtime,subnet,csv=sys.argv[1:]
m=json.load(open(path,encoding='utf-8'))
assert m['workspaceRoot']==workspace
assert m['parentNamespace']=='pvd-p-'+runtime
assert m['privateIPv6Subnet']==subnet
network=ipaddress.IPv6Network(subnet,strict=True)
manifest=[]
for node in m['nodes']:
    address=ipaddress.IPv6Address(node['private6'])
    assert address in network and address.compressed==node['private6']
    manifest.append(address)
assert len(manifest)==len(set(manifest))
requested=[ipaddress.IPv6Address(value) for value in csv.split(',')]
assert all(address in manifest for address in requested)
PAIR_CONTROL_PARENT
   then
      return 1
   fi
   printf '%s\n' "$provider_pid"
}

pair_control_lock_both()
{
   local first second
   if [[ "$pair_control_first_workspace" < "$pair_control_second_workspace" ]]; then
      first="$pair_control_first_workspace"; second="$pair_control_second_workspace"
   else
      first="$pair_control_second_workspace"; second="$pair_control_first_workspace"
   fi
   pair_lock_workspace "$first" pair_control_first_lock || return 1
   pair_lock_workspace "$second" pair_control_second_lock || {
      pair_unlock_workspace "$pair_control_first_lock"; return 1; }
}

pair_control_unlock_both()
{
   pair_unlock_workspace "$pair_control_second_lock" || return 1
   pair_unlock_workspace "$pair_control_first_lock"
}

pair_control_owner_live()
{
   local pair_dir="$pair_control_dir" pair_pid pair_start pair_mount
   pair_owner_live || return 1
   pair_control_pid="$pair_pid"; pair_control_start="$pair_start"; pair_control_mount="$pair_mount"
}

pair_control_owner_dead()
{
   local pair_dir="$pair_control_dir"
   pair_owner_dead
}

pair_control_link_owned()
{
   local side="$1" link="$2" receipt intent
   receipt="$pair_control_dir/$side-link"; intent="$pair_control_dir/$side-link-intent"
   if [[ -f "$receipt" && ! -L "$receipt" ]]; then
      [[ "$(pair_link_identity "pc-$side" "$link")" == "$(<"$receipt")" ]]
      return
   fi
   # An owner can die after the veth move but before recording its ifindex.
   # The prewritten, descriptor-bound peer MAC identifies only this incomplete
   # link, and only before a route made it externally reachable.
   [[ -f "$intent" && ! -L "$intent" && ! -f "$pair_control_dir/$side-route" ]] || return 1
   ip -n "pc-$side" -d -j link show "$link" | python3 -c '
import json,sys
links=json.load(sys.stdin); assert len(links)==1
link=links[0]
assert link["linkinfo"]["info_kind"]=="veth" and link["address"]==sys.argv[1]
' "$(<"$intent")"
}

pair_control_remove_owned_link()
{
   local side="$1" link="$2" present
   if pair_link_presence "pc-$side" "$link"; then :; else
      present=$?; [[ "$present" == 1 ]] && return 0; return 1
   fi
   if pair_control_link_owned "$side" "$link"; then :; else
      # The owned peer can disappear after the successful inventory above but
      # before its identity read. Treat only a fresh successful absence as
      # completion; a surviving replacement or an inventory error remains
      # fail-closed.
      if pair_link_presence "pc-$side" "$link"; then return 1; else
         present=$?
         [[ "$present" == 1 ]] && return 0
         return 1
      fi
   fi
   ip -n "pc-$side" link del "$link" || {
      if pair_link_presence "pc-$side" "$link"; then return 1; else
         present=$?; [[ "$present" == 1 ]] && return 0; return 1
      fi
   }
}

pair_control_addresses()
{
   local digest
   digest="$(pair_control_digest)" || return 1
   python3 - "$digest" "$pair_control_first_subnet" "$pair_control_second_subnet" <<'PAIR_CONTROL_ADDRESSES'
import ipaddress,sys
digest,first,second=sys.argv[1:]
assert len(digest)==64
# The operation digest supplies stable, high host bits in each existing VDC
# prefix.  The manifest validator rejects collisions with every current node.
def endpoint(prefix,offset):
    network=ipaddress.IPv6Network(prefix,strict=True)
    host=(int(digest[offset:offset+16],16) | (1<<63))
    host &= (1<<64)-1
    assert host not in (0,1)
    return ipaddress.IPv6Address(int(network.network_address)|host)
first_address=endpoint(first,0); second_address=endpoint(second,16)
assert first_address not in ipaddress.IPv6Network(second) and second_address not in ipaddress.IPv6Network(first)
print(f'{first_address}/64 {first_address} {second_address}/64 {second_address}')
PAIR_CONTROL_ADDRESSES
}

pair_control_cleanup_inside()
{
   local status=0 side other_subnet gateway link expected route netem_abandoned=0
   if [[ -e "$pair_control_dir/netem-active" || -L "$pair_control_dir/netem-active" ]]; then
      pair_control_netem_load_active || return 1
      if [[ -e "/run/netns/${pair_control_router_ns:-}" ]]; then
         # Refuse further topology teardown on foreign/changed qdisc state.
         pair_control_netem_restore || return 1
      else
         [[ -e /run/netns/pc-first && -e /run/netns/pc-second ]] || return 1
         netem_abandoned=1
      fi
   fi
   for side in first second; do
      [[ -e "/run/netns/pc-$side" ]] || continue
      if [[ "$side" == first ]]; then other_subnet="$pair_control_second_subnet"; gateway="${pair_control_first_router:-}"; link="${pair_control_first_link:-}"; else other_subnet="$pair_control_first_subnet"; gateway="${pair_control_second_router:-}"; link="${pair_control_second_link:-}"; fi
      if [[ -e "$pair_control_dir/$side-route-intent" || -e "$pair_control_dir/$side-route" ]]; then
         [[ -f "$pair_control_dir/$side-route-intent" && ! -L "$pair_control_dir/$side-route-intent" && -n "$gateway" ]] || { status=1; continue; }
         expected="$(<"$pair_control_dir/$side-route-intent")"
         [[ "$expected" == "$other_subnet via $gateway dev vdcbr0" ]] || { status=1; continue; }
         if [[ -e "$pair_control_dir/$side-route" ]]; then
            [[ -f "$pair_control_dir/$side-route" && ! -L "$pair_control_dir/$side-route" && "$(<"$pair_control_dir/$side-route")" == "$expected" ]] || { status=1; continue; }
         fi
         route="$(ip -n "pc-$side" -o -6 route show exact "$other_subnet")" || { status=1; continue; }
         # A crash may occur after intent persistence and before route add.
         # Empty output is a completed no-op; any other route must exactly
         # match this operation's immutable intent before deletion.
         if [[ -n "$route" ]]; then
            [[ "$route" == "$expected" || "$route" == "$expected "* ]] || { status=1; continue; }
            ip -n "pc-$side" -6 route del "$other_subnet" via "$gateway" dev vdcbr0 || status=1
         fi
      fi
   done
   pair_control_cleanup_service_one_inside()
   {
      local slot="$1" loaded name
      if pair_control_load_service_descriptor "$slot"; then
         loaded=0
      else
         loaded=$?
      fi
      [[ "$loaded" == 0 ]] || return "$loaded"
      pair_control_service_side || return 1
      name="$(pair_control_service_name service-source-route "$slot")" || return 1
      pair_control_remove_service_route "pc-$pair_control_service_source_side" "$name" \
         "${pair_control_service_destination_address}/128" "$pair_control_service_source_router" vdcbr0 || return 1
      name="$(pair_control_service_name service-destination-route "$slot")" || return 1
      pair_control_remove_service_route "pc-$pair_control_service_destination_side" "$name" \
         "${pair_control_service_source_address}/128" "$pair_control_service_destination_router" vdcbr0 || return 1
      name="$(pair_control_service_name service-source-local-route "$slot")" || return 1
      pair_control_remove_service_route "pc-$pair_control_service_source_side" "$name" \
         "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" vdcbr0 || return 1
      name="$(pair_control_service_name service-destination-local-route "$slot")" || return 1
      pair_control_remove_service_route "pc-$pair_control_service_destination_side" "$name" \
         "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" vdcbr0 || return 1
      name="$(pair_control_service_name service-router-source-route "$slot")" || return 1
      pair_control_remove_service_route "$pair_control_router_ns" "$name" \
         "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" "${pair_control_service_source_side}0" || return 1
      name="$(pair_control_service_name service-router-destination-route "$slot")" || return 1
      pair_control_remove_service_route "$pair_control_router_ns" "$name" \
         "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" "${pair_control_service_destination_side}0"
   }
   local service_cleanup service_slot
   for service_slot in $(pair_control_service_slots); do
      if pair_control_cleanup_service_one_inside "$service_slot"; then service_cleanup=0; else service_cleanup=$?; fi
      [[ "$service_cleanup" == 0 || "$service_cleanup" == 3 ]] || status=1
   done
   local masque_cleanup
   if pair_control_load_masque_descriptor; then
      # Do not dismantle the carrier if the selected machine namespace can no
      # longer be proved to be the journaled owner.  Leaving its exact route
      # and the private carrier intact is safer than creating a half-cleaned
      # path that could be mistaken for a fresh admission.
      if pair_control_masque_bind_source_machine; then
         pair_control_remove_masque_machine_route "$pair_control_masque_source_namespace" masque-source-machine-route \
            "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" bond0 "$pair_control_masque_source_public6" || masque_cleanup=1
         [[ "${masque_cleanup:-0}" != 1 ]] && pair_control_remove_service_route "pc-$pair_control_masque_source_side" masque-source-route \
            "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" vdcbr0 || masque_cleanup=1
         if [[ "${masque_cleanup:-0}" == 0 ]]; then
            if [[ -e "/run/netns/$pair_control_router_ns" ]]; then
               [[ -f "$pair_control_dir/router-namespace" && ! -L "$pair_control_dir/router-namespace" &&
                  "$(stat -Lc %i "/run/netns/$pair_control_router_ns")" == "$(<"$pair_control_dir/router-namespace")" ]] &&
                  pair_control_remove_masque_snat &&
                  pair_control_remove_service_route "$pair_control_router_ns" masque-router-destination-route \
                     "${pair_control_masque_destination_public6}/128" "$pair_control_masque_destination_private6" "${pair_control_masque_destination_side}0" || masque_cleanup=1
               [[ "${masque_cleanup:-0}" != 1 ]] && pair_control_remove_service_route "$pair_control_router_ns" masque-router-source-public-route \
                  "${pair_control_masque_source_public6}/128" "$pair_control_masque_source_private6" "${pair_control_masque_source_side}0" || masque_cleanup=1
            else
               # Recovery binds both surviving VDC parents into a fresh mount
               # namespace. The dead supervisor's private router is gone.
               pair_control_owner_dead || masque_cleanup=1
            fi
         fi
      else
         masque_cleanup=1
      fi
      if [[ "${masque_cleanup:-0}" == 0 && -n "${pair_control_masque_source_namespace:-}" && -e "/run/netns/$pair_control_masque_source_namespace" ]]; then
         umount "/run/netns/$pair_control_masque_source_namespace" || masque_cleanup=1
      fi
      [[ "${masque_cleanup:-0}" == 0 ]] || status=1
   else
      masque_cleanup=$?
      [[ "$masque_cleanup" == 3 ]] || status=1
   fi
   # The router is owned only by this supervisor's private mount namespace.
   if [[ -n "${pair_control_router_ns:-}" && -e "/run/netns/$pair_control_router_ns" ]]; then
      [[ -f "$pair_control_dir/router-namespace" && "$(stat -Lc %i "/run/netns/$pair_control_router_ns")" == "$(<"$pair_control_dir/router-namespace")" ]] || status=1
      [[ "$status" != 0 ]] || ip netns del "$pair_control_router_ns" || status=1
   fi
   for side in first second; do
      [[ -e "/run/netns/pc-$side" ]] || continue
      link="${pair_control_first_link:-}"; [[ "$side" == first ]] || link="${pair_control_second_link:-}"
      [[ -n "$link" ]] && pair_control_remove_owned_link "$side" "$link" || status=1
      if [[ "$netem_abandoned" == 1 ]]; then
         if pair_link_presence "pc-$side" "$link"; then status=1; else [[ "$?" == 1 ]] || status=1; fi
      fi
      umount "/run/netns/pc-$side" || status=1
   done
   if [[ "$netem_abandoned" == 1 ]]; then
      # A dead supervisor's private router mount may no longer exist. Its
      # egress qdiscs cannot outlive deletion of both owned veth peers. Never
      # claim absence merely because a fresh mount namespace has no netns file.
      [[ "$status" == 0 ]] || return 1
      pair_control_netem_forget_removed_links || return 1
   fi
   [[ "$status" == 0 ]] && pair_write "$pair_control_dir/phase" removed
   return "$status"
}

pair_control_bind_parents()
{
   local side workspace runtime subnet endpoints provider_pid source inode
   for side in first second; do
      workspace="$pair_control_first_workspace"; runtime="$pair_control_first_runtime"; subnet="$pair_control_first_subnet"; endpoints="$pair_control_first_endpoints"
      [[ "$side" == first ]] || { workspace="$pair_control_second_workspace"; runtime="$pair_control_second_runtime"; subnet="$pair_control_second_subnet"; endpoints="$pair_control_second_endpoints"; }
      provider_pid="$(pair_control_parent_identity "$workspace" "$runtime" "$subnet" "$endpoints")" || return 1
      source="/proc/$provider_pid/root/run/netns/pvd-p-$runtime"
      [[ -e "$source" ]] || return 1
      touch "/run/netns/pc-$side"
      mount --bind "$source" "/run/netns/pc-$side" || return 1
      inode="$(stat -Lc %i "/run/netns/pc-$side")" || return 1
      if [[ -e "$pair_control_dir/$side-namespace" ]]; then
         [[ "$(<"$pair_control_dir/$side-namespace")" == "$inode" ]] || return 1
      else
         pair_write "$pair_control_dir/$side-namespace" "$inode"
      fi
   done
}

# A supervisor's retained bind mount is useful for in-owner cleanup, but it is
# not proof that the VDC currently selected by the descriptor is still live.
# Query therefore rebinds identity to the live provider and checks the exact
# saved namespace inode before reporting a usable carrier.
pair_control_current_parent_bound()
{
   local side="$1" workspace runtime subnet endpoints provider_pid source saved current
   workspace="$pair_control_first_workspace"; runtime="$pair_control_first_runtime"; subnet="$pair_control_first_subnet"; endpoints="$pair_control_first_endpoints"
   [[ "$side" == first ]] || { workspace="$pair_control_second_workspace"; runtime="$pair_control_second_runtime"; subnet="$pair_control_second_subnet"; endpoints="$pair_control_second_endpoints"; }
   provider_pid="$(pair_control_parent_identity "$workspace" "$runtime" "$subnet" "$endpoints")" || return 1
   source="/proc/$provider_pid/root/run/netns/pvd-p-$runtime"
   [[ -e "$source" && -f "$pair_control_dir/$side-namespace" && ! -L "$pair_control_dir/$side-namespace" ]] || return 1
   saved="$(<"$pair_control_dir/$side-namespace")"
   current="$(stat -Lc %i "$source")" || return 1
   [[ "$saved" == "$current" && "$(stat -Lc %i "/run/netns/pc-$side")" == "$saved" ]]
}

pair_control_bridge_mac()
{
   ip -n "pc-$1" -d -j link show vdcbr0 | python3 -c '
import json,re,sys
rows=json.load(sys.stdin)
assert len(rows)==1 and rows[0]["linkinfo"]["info_kind"]=="bridge"
mac=rows[0]["address"]
assert re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}",mac) and int(mac[:2],16)&1==0
print(mac)
'
}

pair_control_link_mtu()
{
   ip -n "$1" -j link show "$2" | python3 -c '
import json,sys
rows=json.load(sys.stdin)
assert len(rows)==1 and isinstance(rows[0]["mtu"],int) and 1280<=rows[0]["mtu"]<=65535
print(rows[0]["mtu"])
'
}

# Keep the two legacy filenames usable; additional immutable tuples have
# bounded numbered slots. Every slot is independently authorized by Mothership.
pair_control_service_slots()
{
   printf '%s\n' base opposite
   local i
   for ((i=2;i<64;i++)); do printf 'flow-%s\n' "$i"; done
}

pair_control_service_suffix()
{
   case "$1" in
      base) ;;
      opposite) printf '%s' '-opposite' ;;
      flow-*) [[ "${1#flow-}" =~ ^([2-9]|[1-5][0-9]|6[0-3])$ ]] || return 2; printf -- '-%s' "$1" ;;
      *) return 2 ;;
   esac
}

pair_control_service_path()
{
   local name="$1" slot="$2" suffix
   suffix="$(pair_control_service_suffix "$slot")" || return 2
   printf '%s/%s%s\n' "$pair_control_dir" "$name" "$suffix"
}

pair_control_service_name()
{
   local name="$1" slot="$2" suffix
   suffix="$(pair_control_service_suffix "$slot")" || return 2
   printf '%s%s\n' "$name" "$suffix"
}

pair_control_load_service_descriptor()
{
   local slot="${1:-base}" path
   path="$(pair_control_service_path service-descriptor "$slot")" || return 2
   pair_control_service_args=()
   # Only a genuinely absent slot is optional. Malformed state fails closed.
   [[ -e "$path" || -L "$path" ]] || return 3
   [[ -f "$path" && ! -L "$path" ]] || return 2
   mapfile -t pair_control_service_args < "$path" || return 2
   [[ ${#pair_control_service_args[@]} -eq 13 ]] || return 2
   pair_control_parse_service_args "${pair_control_service_args[@]}" || return 2
}

pair_control_select_service_slot()
{
   local requested slot free_slot="" loaded
   requested="$(pair_control_service_descriptor)" || return 1
   for slot in $(pair_control_service_slots); do
      if pair_control_load_service_descriptor "$slot"; then
         if [[ "$(pair_control_service_descriptor)" == "$requested" ]]; then
            pair_control_service_transit_slot="$slot"
            return 0
         fi
      else
         loaded=$?
         [[ "$loaded" == 3 ]] || return 1
         [[ -n "$free_slot" ]] || free_slot="$slot"
      fi
   done
   [[ -n "$free_slot" ]] || return 1
   pair_control_service_transit_slot="$free_slot"
   pair_control_service_args=()
   mapfile -t pair_control_service_args <<< "$requested"
   pair_control_parse_service_args "${pair_control_service_args[@]}"
}

pair_control_service_side()
{
   # Parsing also calls this before entering the provider mount namespace.
   # Derive the same descriptor-owned router addresses without ambient state.
   local addresses first_router second_router
   addresses="$(pair_control_addresses)" || return 1
   read -r _ first_router _ second_router <<< "$addresses" || return 1
   if [[ "$pair_control_service_source_uuid" == "$pair_control_first_uuid" ]]; then
      pair_control_service_source_side=first; pair_control_service_destination_side=second
      pair_control_service_source_router="$first_router"; pair_control_service_destination_router="$second_router"
      pair_control_service_source_workspace="$pair_control_first_workspace"; pair_control_service_destination_workspace="$pair_control_second_workspace"
   else
      pair_control_service_source_side=second; pair_control_service_destination_side=first
      pair_control_service_source_router="$second_router"; pair_control_service_destination_router="$first_router"
      pair_control_service_source_workspace="$pair_control_second_workspace"; pair_control_service_destination_workspace="$pair_control_first_workspace"
   fi
   python3 - "$pair_control_service_source_workspace/test-cluster-manifest.json" \
      "$pair_control_service_destination_workspace/test-cluster-manifest.json" \
      "$pair_control_service_source_ingress_private6" "$pair_control_service_destination_ingress_private6" <<'PAIR_CONTROL_SERVICE_INGRESSES'
import ipaddress,json,sys
source_manifest,destination_manifest,source,destination=sys.argv[1:]
source=ipaddress.IPv6Address(source)
destination=ipaddress.IPv6Address(destination)
assert source != destination
for path,address in ((source_manifest,source),(destination_manifest,destination)):
    values={ipaddress.IPv6Address(node['private6']) for node in json.load(open(path,encoding='utf-8'))['nodes']}
    assert address in values
PAIR_CONTROL_SERVICE_INGRESSES
}

pair_control_masque_side()
{
   local addresses first_router second_router
   addresses="$(pair_control_addresses)" || return 1
   read -r _ first_router _ second_router <<< "$addresses" || return 1
   if [[ "$pair_control_masque_source_machine" == "$pair_control_masque_destination_machine" ]]; then return 1; fi
   # The typed caller does identity-to-side binding.  The provider independently
   # proves only that the exact two private addresses and listener public tuple
   # remain in the two current manifests.
   if [[ "$pair_control_masque_source_private6" == "$pair_control_masque_destination_private6" ]]; then return 1; fi
   local side_index=""
   side_index="$(python3 - "$pair_control_first_workspace/test-cluster-manifest.json" "$pair_control_second_workspace/test-cluster-manifest.json" \
       "$pair_control_masque_source_private6" "$pair_control_masque_destination_private6" "$pair_control_masque_destination_public6" <<'PAIR_CONTROL_MASQUE_SIDES'
import ipaddress,json,sys
first,second,source,destination,public=sys.argv[1:]
source=ipaddress.IPv6Address(source); destination=ipaddress.IPv6Address(destination); public=ipaddress.IPv6Address(public)
first_nodes=json.load(open(first,encoding='utf-8'))['nodes']; second_nodes=json.load(open(second,encoding='utf-8'))['nodes']
def find(nodes,address,key): return [node for node in nodes if ipaddress.IPv6Address(node[key])==address]
source_first=find(first_nodes,source,'private6'); source_second=find(second_nodes,source,'private6')
destination_first=find(first_nodes,destination,'private6'); destination_second=find(second_nodes,destination,'private6')
assert len(source_first)+len(source_second)==1 and len(destination_first)+len(destination_second)==1
assert bool(source_first) != bool(destination_first)
destination_nodes=second_nodes if source_first else first_nodes
assert len([node for node in destination_nodes if ipaddress.IPv6Address(node['private6'])==destination and ipaddress.IPv6Address(node['public6'])==public])==1
source_nodes=(first_nodes if source_first else second_nodes)
node=(source_first if source_first else source_second)[0]
assert isinstance(node.get('index'),int) and 1<=node['index']<=128
source_public=ipaddress.IPv6Address(node['public6'])
assert source_public.compressed==node['public6'] and source_public != public
assert len([candidate for candidate in source_nodes if ipaddress.IPv6Address(candidate['public6'])==source_public])==1
print(('first' if source_first else 'second')+' '+str(node['index'])+' '+str(source_public))
PAIR_CONTROL_MASQUE_SIDES
   )" || return 1
   read -r pair_control_masque_source_side pair_control_masque_source_machine_index pair_control_masque_source_public6 <<< "$side_index"
   [[ ( "$pair_control_masque_source_side" == first || "$pair_control_masque_source_side" == second ) &&
      "$pair_control_masque_source_machine_index" =~ ^[1-9][0-9]*$ && -n "$pair_control_masque_source_public6" ]] || return 1
   if [[ "$pair_control_masque_source_side" == first ]]; then
      pair_control_masque_destination_side=second
      pair_control_masque_source_router="$first_router"; pair_control_masque_destination_router="$second_router"
   else
      pair_control_masque_destination_side=first
      pair_control_masque_source_router="$second_router"; pair_control_masque_destination_router="$first_router"
   fi
}

# The listener address is on-link in every plain VDC.  Bind the selected
# connector machine's exact namespace through its current provider owner so a
# /128 route beats NDP for the synthetic shared public /64.  The namespace
# inode is journaled and must keep matching the live provider handle.
pair_control_masque_bind_source_machine()
{
   local workspace runtime subnet endpoints provider_pid source tag inode current
   workspace="$pair_control_first_workspace"; runtime="$pair_control_first_runtime"; subnet="$pair_control_first_subnet"; endpoints="$pair_control_first_endpoints"
   [[ "$pair_control_masque_source_side" == first ]] || { workspace="$pair_control_second_workspace"; runtime="$pair_control_second_runtime"; subnet="$pair_control_second_subnet"; endpoints="$pair_control_second_endpoints"; }
   provider_pid="$(pair_control_parent_identity "$workspace" "$runtime" "$subnet" "$endpoints")" || return 1
   source="/proc/$provider_pid/root/run/netns/pvd-m${pair_control_masque_source_machine_index}-${runtime}"
   [[ -e "$source" && ! -L "$source" ]] || return 1
   tag="$(pair_control_tag)" || return 1
   pair_control_masque_source_namespace="pcm-${tag}"
   if [[ -e "/run/netns/$pair_control_masque_source_namespace" ]]; then
      [[ -f "$pair_control_dir/masque-source-machine-namespace" && ! -L "$pair_control_dir/masque-source-machine-namespace" ]] || return 1
      inode="$(stat -Lc %i "$source")"; current="$(stat -Lc %i "/run/netns/$pair_control_masque_source_namespace")" || return 1
      [[ "$inode" == "$current" && "$inode" == "$(<"$pair_control_dir/masque-source-machine-namespace")" ]] || return 1
      return 0
   fi
   touch "/run/netns/$pair_control_masque_source_namespace" || return 1
   mount --bind "$source" "/run/netns/$pair_control_masque_source_namespace" || return 1
   inode="$(stat -Lc %i "$source")"; current="$(stat -Lc %i "/run/netns/$pair_control_masque_source_namespace")" || return 1
   [[ "$inode" == "$current" ]] || return 1
   if [[ -e "$pair_control_dir/masque-source-machine-namespace" ]]; then
      [[ -f "$pair_control_dir/masque-source-machine-namespace" && ! -L "$pair_control_dir/masque-source-machine-namespace" &&
         "$(<"$pair_control_dir/masque-source-machine-namespace")" == "$inode" ]] || return 1
   else
      pair_write "$pair_control_dir/masque-source-machine-namespace" "$inode" || return 1
   fi
}

pair_control_load_masque_descriptor()
{
   local path="$pair_control_dir/masque-descriptor"
   pair_control_masque_args=()
   [[ -e "$path" || -L "$path" ]] || return 3
   [[ -f "$path" && ! -L "$path" ]] || return 2
   mapfile -t pair_control_masque_args < "$path" || return 2
   [[ ${#pair_control_masque_args[@]} -eq 6 ]] || return 2
   pair_control_parse_masque_args "${pair_control_masque_args[@]}" || return 2
   pair_control_masque_side || return 2
}

pair_control_service_route_exact()
{
   [[ "$#" -eq 4 ]] || return 2
   local namespace="$1" prefix="$2" gateway="$3" device="$4" rows
   rows="$(ip -n "$namespace" -j -6 route show exact "$prefix")" || return 2
   python3 - "$prefix" "$gateway" "$device" "$rows" <<'PAIR_CONTROL_ROUTE_EXACT'
import ipaddress,json,sys
prefix,gateway,device,encoded=sys.argv[1:]
try:
    rows=json.loads(encoded)
    if not isinstance(rows,list): raise ValueError('route list')
    if not rows: raise SystemExit(1)
    network=ipaddress.IPv6Network(prefix,strict=True)
    if len(rows)!=1: raise ValueError('route count')
    route=rows[0]
    destination=route.get('dst')
    if destination is None: raise ValueError('missing destination')
    if '/' not in destination: destination += '/128'
    if ipaddress.IPv6Network(destination,strict=True)!=network: raise ValueError('destination')
    if route.get('gateway')!=gateway or route.get('dev')!=device: raise ValueError('next hop')
except (KeyError,ValueError):
    raise SystemExit(2)
PAIR_CONTROL_ROUTE_EXACT
}

pair_control_service_route_expected()
{
   [[ "$#" -eq 3 ]] || return 2
   printf '%s via %s dev %s\n' "$1" "$2" "$3"
}

pair_control_service_route_journal_valid()
{
   local name="$1" prefix="$2" gateway="$3" device="$4" expected
   expected="$(pair_control_service_route_expected "$prefix" "$gateway" "$device")" || return 1
   [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" &&
      -f "$pair_control_dir/$name" && ! -L "$pair_control_dir/$name" &&
      "$(<"$pair_control_dir/$name-intent")" == "$expected" &&
      "$(<"$pair_control_dir/$name")" == "$expected" ]]
}

# The connector machine owns both a synthetic public address and a private
# address on bond0. Pin the public source on the one admitted listener /128 so
# the exact firewall/SNAT tuple matches; the reverse-SNAT /128 route below then
# delivers the reply through the already-routed private carrier.
pair_control_masque_machine_route_expected()
{
   [[ "$#" -eq 4 ]] || return 2
   printf '%s via %s dev %s src %s\n' "$1" "$2" "$3" "$4"
}

pair_control_masque_machine_route_exact()
{
   [[ "$#" -eq 5 ]] || return 2
   local namespace="$1" prefix="$2" gateway="$3" device="$4" source="$5" rows
   rows="$(ip -n "$namespace" -j -6 route show exact "$prefix")" || return 2
   python3 - "$prefix" "$gateway" "$device" "$source" "$rows" <<'PAIR_CONTROL_MASQUE_MACHINE_ROUTE_EXACT'
import ipaddress,json,sys
prefix,gateway,device,source,encoded=sys.argv[1:]
try:
    rows=json.loads(encoded)
    if not isinstance(rows,list): raise ValueError('route list')
    # An empty exact-prefix query is the normal pre-install state.  Preserve
    # status 1 for it so the owner can durably write its intent and add the
    # one authorized route; malformed or competing route state stays distinct.
    if not rows: raise SystemExit(1)
    if len(rows)!=1: raise ValueError('route count')
    route=rows[0]
    destination=route.get('dst')
    if destination is None: raise ValueError('missing destination')
    if '/' not in destination: destination += '/128'
    if ipaddress.IPv6Network(destination,strict=True)!=ipaddress.IPv6Network(prefix,strict=True): raise ValueError('destination')
    if route.get('gateway')!=gateway or route.get('dev')!=device: raise ValueError('next hop')
    if route.get('prefsrc',route.get('src'))!=source: raise ValueError('source')
except (KeyError,ValueError):
    raise SystemExit(2)
PAIR_CONTROL_MASQUE_MACHINE_ROUTE_EXACT
}

pair_control_masque_machine_route_journal_valid()
{
   local name="$1" prefix="$2" gateway="$3" device="$4" source="$5" expected
   expected="$(pair_control_masque_machine_route_expected "$prefix" "$gateway" "$device" "$source")" || return 1
   [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" &&
      -f "$pair_control_dir/$name" && ! -L "$pair_control_dir/$name" &&
      "$(<"$pair_control_dir/$name-intent")" == "$expected" &&
      "$(<"$pair_control_dir/$name")" == "$expected" ]]
}

pair_control_install_masque_machine_route()
{
   local namespace="$1" name="$2" prefix="$3" gateway="$4" device="$5" source="$6" expected state owned=0
   expected="$(pair_control_masque_machine_route_expected "$prefix" "$gateway" "$device" "$source")" || return 1
   if [[ -e "$pair_control_dir/$name-intent" || -L "$pair_control_dir/$name-intent" ]]; then
      [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" && "$(<"$pair_control_dir/$name-intent")" == "$expected" ]] || return 1
      owned=1
   elif [[ -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]]; then
      return 1
   fi
   if pair_control_masque_machine_route_exact "$namespace" "$prefix" "$gateway" "$device" "$source"; then
      [[ "$owned" == 1 ]] || return 1
   else
      state=$?
      [[ "$state" == 1 ]] || return 1
      [[ "$owned" == 1 ]] || pair_write "$pair_control_dir/$name-intent" "$expected" || return 1
      ip -n "$namespace" -6 route add "$prefix" via "$gateway" dev "$device" src "$source" || return 1
      pair_control_masque_machine_route_exact "$namespace" "$prefix" "$gateway" "$device" "$source" || return 1
   fi
   pair_write "$pair_control_dir/$name" "$expected"
}

pair_control_remove_masque_machine_route()
{
   local namespace="$1" name="$2" prefix="$3" gateway="$4" device="$5" source="$6" expected state
   [[ -e "$pair_control_dir/$name-intent" || -L "$pair_control_dir/$name-intent" ||
      -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]] || return 0
   expected="$(pair_control_masque_machine_route_expected "$prefix" "$gateway" "$device" "$source")" || return 1
   [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" && "$(<"$pair_control_dir/$name-intent")" == "$expected" ]] || return 1
   if [[ -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]]; then
      [[ -f "$pair_control_dir/$name" && ! -L "$pair_control_dir/$name" && "$(<"$pair_control_dir/$name")" == "$expected" ]] || return 1
   fi
   if pair_control_masque_machine_route_exact "$namespace" "$prefix" "$gateway" "$device" "$source"; then
      ip -n "$namespace" -6 route del "$prefix" via "$gateway" dev "$device" src "$source" || return 1
   else
      state=$?
      [[ "$state" == 1 ]] || return 1
   fi
}

# Only parent-local delivery routes can be shared between pair operations.
# The parent runtime and namespace inode, rather than pc-first/pc-second (which
# are operation-local aliases), identify their existing VDC lifecycle owner.
pair_control_parent_local_service_route_name()
{
   [[ "$1" =~ ^service-(source|destination)-local-route(-opposite|-flow-([2-9]|[1-5][0-9]|6[0-3]))?$ ]]
}

pair_control_parent_local_service_route()
{
   local action="$1" namespace="$2" name="$3" prefix="$4" gateway="$5" device="$6" side workspace runtime route_lock_fd status
   pair_control_parent_local_service_route_name "$name" || return 1
   case "$namespace" in
      pc-first) side=first; workspace="$pair_control_first_workspace"; runtime="$pair_control_first_runtime" ;;
      pc-second) side=second; workspace="$pair_control_second_workspace"; runtime="$pair_control_second_runtime" ;;
      *) return 1 ;;
   esac
   # Fault admission already retains both workspace locks across its query.
   # Read-only validation must not try to acquire those same locks again.
   if [[ "$action" == validate ]]; then
      pair_control_parent_local_service_route_locked "$@"
      return
   fi
   pair_lock_workspace "$workspace" route_lock_fd || return 1
   if pair_control_parent_local_service_route_locked "$action" "$namespace" "$name" "$prefix" "$gateway" "$device"; then
      status=0
   else status=$?; fi
   pair_unlock_workspace "$route_lock_fd" || return 1
   return "$status"
}

pair_control_parent_local_service_route_locked()
{
   local action="$1" namespace="$2" name="$3" prefix="$4" gateway="$5" device="$6"
   local inode expected identity digest operation directory reference entry owner entries other=0 state legacy=0
   # side, workspace and runtime are selected by the locked caller. This also
   # rejects a live replacement provider before reading or changing its routes.
   pair_control_current_parent_bound "$side" || return 1
   inode="$(<"$pair_control_dir/$side-namespace")"
   [[ "$inode" =~ ^[1-9][0-9]*$ && "$runtime" =~ ^[1-9][0-9]*$ && "$device" == vdcbr0 ]] || return 1
   expected="$(pair_control_service_route_expected "$prefix" "$gateway" "$device")" || return 1
   identity="$runtime $inode $expected"
   digest="$(printf '%s\n' "$identity" | sha256sum | awk '{print $1}')" || return 1
   operation="$(pair_control_digest)" || return 1
   [[ "$digest" =~ ^[0-9a-f]{64}$ && "$operation" =~ ^[0-9a-f]{64}$ ]] || return 1
   directory="$workspace/virtual-datacenter.service-routes"
   [[ ! -L "$directory" && ( ! -e "$directory" || -d "$directory" ) ]] || return 1
   if [[ -e "$pair_control_dir/$name-intent" || -L "$pair_control_dir/$name-intent" ]]; then
      pair_regular_root_receipt "$pair_control_dir/$name-intent" &&
         [[ "$(<"$pair_control_dir/$name-intent")" == "$expected" ]] || return 1
      legacy=1
   fi
   if [[ -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]]; then
      [[ "$legacy" == 1 ]] && pair_regular_root_receipt "$pair_control_dir/$name" &&
         [[ "$(<"$pair_control_dir/$name")" == "$expected" ]] || return 1
   fi
   directory="$directory/$digest"
   [[ ! -L "$directory" && ( ! -e "$directory" || -d "$directory" ) ]] || return 1
   reference="$directory/ref-$operation-$name"
   if [[ -e "$directory/owner" || -L "$directory/owner" ]]; then
      pair_regular_root_receipt "$directory/owner" && [[ "$(<"$directory/owner")" == "$identity" ]] || return 1
   else
      # A legacy operation can migrate its exact intent on replay or clean it
      # up directly. Never adopt an unjournaled, already-present kernel route.
      if [[ -d "$directory" ]]; then
         entries="$(ls -A -- "$directory")" || return 1
         [[ -z "$entries" ]] || return 1
      fi
      if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then
         [[ "$legacy" == 1 ]] || return 1
         state=0
      else state=$?; [[ "$state" == 1 ]] || return 1; fi
      if [[ "$action" == remove ]]; then
         [[ "$legacy" == 1 ]] || return 0
         [[ "$state" == 1 ]] || ip -n "$namespace" -6 route del "$prefix" via "$gateway" dev "$device" || return 1
         return 0
      fi
      [[ "$action" != validate ]] || { [[ "$legacy" == 1 && "$state" == 0 ]]; return; }
      [[ "$action" == install ]] || return 1
      mkdir -p -m 0700 "$directory" || return 1
      pair_write "$directory/owner" "$identity" || return 1
   fi
   # References survive process loss until their exact operation is recovered.
   # A corrupt/symlinked reference must never turn another owner into absence.
   for entry in "$directory"/ref-*; do
      [[ -e "$entry" || -L "$entry" ]] || continue
      owner="${entry##*/ref-}"; owner="${owner:0:64}"
      [[ "$owner" =~ ^[0-9a-f]{64}$ ]] &&
         pair_control_parent_local_service_route_name "${entry##*/ref-$owner-}" &&
         pair_regular_root_receipt "$entry" && [[ "$(<"$entry")" == "$owner $identity" ]] || return 1
      [[ "$entry" == "$reference" ]] || other=1
   done
   if [[ -e "$directory/removed" || -L "$directory/removed" ]]; then
      pair_regular_root_receipt "$directory/removed" && [[ "$(<"$directory/removed")" == "$identity" ]] || return 1
   fi
   case "$action" in
      install)
         # A released owner is a retry witness, not permission to adopt an
         # identical route subsequently installed by somebody else.
         if [[ -e "$directory/removed" ]]; then
            if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then return 1; else
               state=$?; [[ "$state" == 1 ]] || return 1
            fi
         fi
         pair_write "$pair_control_dir/$name-intent" "$expected" || return 1
         pair_write "$reference" "$operation $identity" || return 1
         if [[ -e "$directory/removed" ]]; then rm -- "$directory/removed" && sync -f "$directory" || return 1; fi
         if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then :; else
            state=$?; [[ "$state" == 1 ]] || return 1
            ip -n "$namespace" -6 route add "$prefix" via "$gateway" dev "$device" || return 1
            pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device" || return 1
         fi
         pair_write "$pair_control_dir/$name" "$expected"
         ;;
      validate)
         [[ -f "$reference" && ! -L "$reference" && ! -e "$directory/removed" ]]
         ;;
      remove)
         # Absence means a crash before reference publication, or a completed
         # previous release. In either case another operation still owns its
         # own refs; a retry must not fall back to legacy route deletion.
         [[ -e "$reference" ]] || return 0
         if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then
            if [[ "$other" == 0 ]]; then
               ip -n "$namespace" -6 route del "$prefix" via "$gateway" dev "$device" || return 1
               if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then return 1; else
                  state=$?; [[ "$state" == 1 ]] || return 1
               fi
            fi
         else state=$?; [[ "$state" == 1 ]] || return 1; fi
         [[ "$other" == 1 ]] || pair_write "$directory/removed" "$identity" || return 1
         rm -- "$reference" && sync -f "$directory"
         ;;
      *) return 1 ;;
   esac
}

pair_control_install_service_route()
{
   if pair_control_parent_local_service_route_name "$2"; then
      pair_control_parent_local_service_route install "$@"
      return
   fi
   local namespace="$1" name="$2" prefix="$3" gateway="$4" device="$5" expected state owned=0 shared digest
   expected="$(pair_control_service_route_expected "$prefix" "$gateway" "$device")" || return 1
   digest="$(printf '%s\n%s\n' "$namespace" "$expected" | sha256sum | awk '{print $1}')" || return 1
   [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
   shared="$pair_control_dir/service-route-owner-$digest"
   if [[ -e "$shared" || -L "$shared" ]]; then
      [[ -f "$shared" && ! -L "$shared" && "$(<"$shared")" == "$namespace $expected" ]] || return 1
      owned=1
   fi
   if [[ -e "$pair_control_dir/$name-intent" || -L "$pair_control_dir/$name-intent" ]]; then
      [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" && "$(<"$pair_control_dir/$name-intent")" == "$expected" ]] || return 1
      owned=1
   elif [[ -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]]; then
      return 1
   fi
   if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then
      [[ "$owned" == 1 ]] || return 1
   else
      state=$?
      [[ "$state" == 1 ]] || return 1
      pair_write "$shared" "$namespace $expected" || return 1
      pair_write "$pair_control_dir/$name-intent" "$expected" || return 1
      ip -n "$namespace" -6 route add "$prefix" via "$gateway" dev "$device" || return 1
      pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device" || return 1
   fi
   pair_write "$shared" "$namespace $expected" || return 1
   pair_write "$pair_control_dir/$name-intent" "$expected" || return 1
   pair_write "$pair_control_dir/$name" "$expected"
}

pair_control_install_service_inside()
{
   [[ ${#pair_control_service_args[@]} -eq 13 ]] || return 1
   local requested descriptor_path name
   requested="$(pair_control_service_descriptor)" || return 1
   pair_control_select_service_slot || return 1
   descriptor_path="$(pair_control_service_path service-descriptor "$pair_control_service_transit_slot")" || return 1
   if [[ -e "$descriptor_path" || -L "$descriptor_path" ]]; then
      [[ -f "$descriptor_path" && ! -L "$descriptor_path" && "$(<"$descriptor_path")" == "$requested" ]] || return 1
   else
      pair_write "$descriptor_path" "$requested" || return 1
      pair_control_service_args=()
      mapfile -t pair_control_service_args <<< "$requested"
      pair_control_parse_service_args "${pair_control_service_args[@]}" || return 1
   fi
   pair_control_service_side || return 1
   # Rebuild the restrictive policy with every descriptor persisted before
   # either of this direction's external /128 routes becomes live.
   pair_control_firewall || return 1
   pair_control_service_args=()
   mapfile -t pair_control_service_args <<< "$requested"
   pair_control_parse_service_args "${pair_control_service_args[@]}" || return 1
   pair_control_service_side || return 1
   name="$(pair_control_service_name service-source-route "$pair_control_service_transit_slot")" || return 1
   pair_control_install_service_route "pc-$pair_control_service_source_side" "$name" \
      "${pair_control_service_destination_address}/128" "$pair_control_service_source_router" vdcbr0 || return 1
   name="$(pair_control_service_name service-destination-route "$pair_control_service_transit_slot")" || return 1
   pair_control_install_service_route "pc-$pair_control_service_destination_side" "$name" \
      "${pair_control_service_source_address}/128" "$pair_control_service_destination_router" vdcbr0 || return 1
   name="$(pair_control_service_name service-router-source-route "$pair_control_service_transit_slot")" || return 1
   pair_control_install_service_route "$pair_control_router_ns" "$name" \
      "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" "${pair_control_service_source_side}0" || return 1
   name="$(pair_control_service_name service-router-destination-route "$pair_control_service_transit_slot")" || return 1
   pair_control_install_service_route "$pair_control_router_ns" "$name" \
      "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" "${pair_control_service_destination_side}0" || return 1
   name="$(pair_control_service_name service-source-local-route "$pair_control_service_transit_slot")" || return 1
   pair_control_install_service_route "pc-$pair_control_service_source_side" "$name" \
      "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" vdcbr0 || return 1
   name="$(pair_control_service_name service-destination-local-route "$pair_control_service_transit_slot")" || return 1
   pair_control_install_service_route "pc-$pair_control_service_destination_side" "$name" \
      "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" vdcbr0 || return 1
   pair_write "$(pair_control_service_path service-phase "$pair_control_service_transit_slot")" prepared
}

pair_control_validate_service_one_inside()
{
   local slot="$1" loaded name phase
   if pair_control_load_service_descriptor "$slot"; then
      loaded=0
   else
      loaded=$?
   fi
   [[ "$loaded" == 0 ]] || return "$loaded"
   pair_control_service_side || return 1
   phase="$(pair_control_service_path service-phase "$slot")" || return 1
   [[ -f "$phase" && ! -L "$phase" && "$(<"$phase")" == prepared ]] || return 1
   name="$(pair_control_service_name service-source-route "$slot")" || return 1
   pair_control_service_route_journal_valid "$name" "${pair_control_service_destination_address}/128" "$pair_control_service_source_router" vdcbr0 || return 1
   name="$(pair_control_service_name service-destination-route "$slot")" || return 1
   pair_control_service_route_journal_valid "$name" "${pair_control_service_source_address}/128" "$pair_control_service_destination_router" vdcbr0 || return 1
   name="$(pair_control_service_name service-router-source-route "$slot")" || return 1
   pair_control_service_route_journal_valid "$name" "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" "${pair_control_service_source_side}0" || return 1
   name="$(pair_control_service_name service-router-destination-route "$slot")" || return 1
   pair_control_service_route_journal_valid "$name" "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" "${pair_control_service_destination_side}0" || return 1
   name="$(pair_control_service_name service-source-local-route "$slot")" || return 1
   pair_control_service_route_journal_valid "$name" "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" vdcbr0 || return 1
   name="$(pair_control_service_name service-destination-local-route "$slot")" || return 1
   pair_control_service_route_journal_valid "$name" "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" vdcbr0 || return 1
   pair_control_parent_local_service_route validate "pc-$pair_control_service_destination_side" "$name" \
      "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" vdcbr0 || return 1
   name="$(pair_control_service_name service-source-local-route "$slot")" || return 1
   pair_control_parent_local_service_route validate "pc-$pair_control_service_source_side" "$name" \
      "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" vdcbr0 || return 1
   pair_control_service_route_exact "pc-$pair_control_service_source_side" "${pair_control_service_destination_address}/128" "$pair_control_service_source_router" vdcbr0 || return 1
   pair_control_service_route_exact "pc-$pair_control_service_destination_side" "${pair_control_service_source_address}/128" "$pair_control_service_destination_router" vdcbr0 || return 1
   pair_control_service_route_exact "$pair_control_router_ns" "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" "${pair_control_service_source_side}0" || return 1
   pair_control_service_route_exact "$pair_control_router_ns" "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" "${pair_control_service_destination_side}0" || return 1
   pair_control_service_route_exact "pc-$pair_control_service_source_side" "${pair_control_service_source_address}/128" "$pair_control_service_source_ingress_private6" vdcbr0 || return 1
   pair_control_service_route_exact "pc-$pair_control_service_destination_side" "${pair_control_service_destination_address}/128" "$pair_control_service_destination_ingress_private6" vdcbr0
}

pair_control_validate_service_inside()
{
   local loaded slot
   for slot in $(pair_control_service_slots); do
      if pair_control_validate_service_one_inside "$slot"; then loaded=0; else loaded=$?; fi
      [[ "$loaded" == 0 || "$loaded" == 3 ]] || return 1
   done
}

pair_control_install_masque_inside()
{
   [[ ${#pair_control_masque_args[@]} -eq 6 ]] || return 1
   local requested=""
   requested="$(pair_control_masque_descriptor)" || return 1
   if [[ -e "$pair_control_dir/masque-descriptor" || -L "$pair_control_dir/masque-descriptor" ]]; then
      [[ -f "$pair_control_dir/masque-descriptor" && ! -L "$pair_control_dir/masque-descriptor" &&
         "$(<"$pair_control_dir/masque-descriptor")" == "$requested" ]] || return 1
   else
      pair_write "$pair_control_dir/masque-descriptor" "$requested" || return 1
   fi
   pair_control_masque_side || return 1
   # Persist the tuple before the restrictive firewall and each exact /128
   # route.  A partial crash therefore fails closed on recovery.
   pair_control_firewall || return 1
   pair_control_masque_bind_source_machine || return 1
   pair_control_install_service_route "pc-$pair_control_masque_source_side" masque-source-route \
      "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" vdcbr0 || return 1
   pair_control_install_service_route "$pair_control_router_ns" masque-router-destination-route \
      "${pair_control_masque_destination_public6}/128" "$pair_control_masque_destination_private6" "${pair_control_masque_destination_side}0" || return 1
   # The listener reply is reverse-SNATed to the connector's public identity.
   # Its site can share the listener's synthetic /64, so a journaled /128 via
   # the verified connector private endpoint must beat that connected route.
   pair_control_install_service_route "$pair_control_router_ns" masque-router-source-public-route \
      "${pair_control_masque_source_public6}/128" "$pair_control_masque_source_private6" "${pair_control_masque_source_side}0" || return 1
   # This route is the decisive override for the connector: its ordinary
   # public /64 connected route would otherwise issue NDP locally instead of
   # entering the Mothership-owned pair carrier.
   pair_control_install_masque_machine_route "$pair_control_masque_source_namespace" masque-source-machine-route \
      "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" bond0 "$pair_control_masque_source_public6" || return 1
   pair_write "$pair_control_dir/masque-phase" prepared
}

pair_control_validate_masque_inside()
{
   local loaded
   if pair_control_load_masque_descriptor; then loaded=0; else loaded=$?; fi
   [[ "$loaded" == 0 ]] || return "$loaded"
   [[ -f "$pair_control_dir/masque-phase" && ! -L "$pair_control_dir/masque-phase" && "$(<"$pair_control_dir/masque-phase")" == prepared ]] || return 1
   pair_control_masque_bind_source_machine || return 1
   pair_control_service_route_journal_valid masque-source-route "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" vdcbr0 || return 1
   pair_control_service_route_journal_valid masque-router-destination-route "${pair_control_masque_destination_public6}/128" "$pair_control_masque_destination_private6" "${pair_control_masque_destination_side}0" || return 1
   pair_control_service_route_journal_valid masque-router-source-public-route "${pair_control_masque_source_public6}/128" "$pair_control_masque_source_private6" "${pair_control_masque_source_side}0" || return 1
   pair_control_masque_machine_route_journal_valid masque-source-machine-route "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" bond0 "$pair_control_masque_source_public6" || return 1
   pair_control_service_route_exact "pc-$pair_control_masque_source_side" "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" vdcbr0 || return 1
   pair_control_service_route_exact "$pair_control_router_ns" "${pair_control_masque_destination_public6}/128" "$pair_control_masque_destination_private6" "${pair_control_masque_destination_side}0" || return 1
   pair_control_service_route_exact "$pair_control_router_ns" "${pair_control_masque_source_public6}/128" "$pair_control_masque_source_private6" "${pair_control_masque_source_side}0" || return 1
   pair_control_masque_snat_present || return 1
   pair_control_masque_machine_route_exact "$pair_control_masque_source_namespace" "${pair_control_masque_destination_public6}/128" "$pair_control_masque_source_router" bond0 "$pair_control_masque_source_public6"
}

pair_control_router_namespace_missing_owned()
{
   local namespace="$1" recorded
   [[ -n "${pair_control_router_ns:-}" && "$namespace" == "$pair_control_router_ns" &&
      ! -e "/run/netns/$namespace" ]] || return 1
   [[ -f "$pair_control_dir/router-namespace" && ! -L "$pair_control_dir/router-namespace" ]] || return 2
   recorded="$(<"$pair_control_dir/router-namespace")"
   [[ "$recorded" =~ ^[1-9][0-9]*$ ]] || return 2
   # A live pair owner may still recreate its private router.  Only recovery of
   # a dead owner can treat its recorded, now-unreachable mount as removed.
   pair_control_owner_dead || return 2
}

pair_control_remove_service_route()
{
   local namespace="$1" name="$2" prefix="$3" gateway="$4" device="$5" expected state
   [[ -e "$pair_control_dir/$name-intent" || -L "$pair_control_dir/$name-intent" ||
      -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]] || return 0
   expected="$(pair_control_service_route_expected "$prefix" "$gateway" "$device")" || return 1
   [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" && "$(<"$pair_control_dir/$name-intent")" == "$expected" ]] || return 1
   if [[ -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]]; then
      [[ -f "$pair_control_dir/$name" && ! -L "$pair_control_dir/$name" && "$(<"$pair_control_dir/$name")" == "$expected" ]] || return 1
   fi
   if pair_control_parent_local_service_route_name "$name"; then
      pair_control_parent_local_service_route remove "$@"
      return
   fi
   # The router namespace is private to the pair supervisor.  A recovery mount
   # can still clean both durable parent routes after that supervisor has died,
   # but must not try `ip -n` against the absent private router.
   if pair_control_router_namespace_missing_owned "$namespace"; then
      return 0
   else
      state=$?
      # A matching private router name that is absent is never an `ip -n`
      # target unless the durable record proves its dead-owner completion.
      [[ "$state" == 1 ]] || return 1
   fi
   if pair_control_service_route_exact "$namespace" "$prefix" "$gateway" "$device"; then
      ip -n "$namespace" -6 route del "$prefix" via "$gateway" dev "$device" || return 1
   else
      state=$?
      [[ "$state" == 1 ]] || return 1
   fi
}

pair_control_firewall_digest()
{
   # Counter changes are expected once the carrier is live; hash only the
   # policy and rule shape, not packet/byte counters.
   ip netns exec "$pair_control_router_ns" ip6tables-save |
      sed -E '/^#/d; s/\[[0-9]+:[0-9]+\]/[0:0]/g' | sha256sum | awk '{print $1}'
}

pair_control_firewall()
{
   local left right digest
   # The router namespace is new, but flush explicitly so the journaled digest
   # describes exactly the forwarding policy installed below.
   ip netns exec "$pair_control_router_ns" ip6tables -F
   ip netns exec "$pair_control_router_ns" ip6tables -P FORWARD DROP
   IFS=, read -r -a pair_control_first_endpoint_array <<< "$pair_control_first_endpoints"
   IFS=, read -r -a pair_control_second_endpoint_array <<< "$pair_control_second_endpoints"
   for left in "${pair_control_first_endpoint_array[@]}"; do for right in "${pair_control_second_endpoint_array[@]}"; do
      ip netns exec "$pair_control_router_ns" ip6tables -A FORWARD -i first0 -o second0 -s "$left" -d "$right" -p tcp --dport "$pair_control_port" -j ACCEPT
      ip netns exec "$pair_control_router_ns" ip6tables -A FORWARD -i second0 -o first0 -s "$right" -d "$left" -p tcp --dport "$pair_control_port" -j ACCEPT
   done; done
   ip netns exec "$pair_control_router_ns" ip6tables -A FORWARD -i first0 -o second0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
   ip netns exec "$pair_control_router_ns" ip6tables -A FORWARD -i second0 -o first0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
   local service_slot service_load
   for service_slot in $(pair_control_service_slots); do
      if pair_control_load_service_descriptor "$service_slot"; then
         pair_control_service_side || return 1
         ip netns exec "$pair_control_router_ns" ip6tables -A FORWARD \
            -i "${pair_control_service_source_side}0" -o "${pair_control_service_destination_side}0" \
            -s "$pair_control_service_source_address" -d "$pair_control_service_destination_address" \
            -p tcp --sport "$pair_control_service_source_port" --dport "$pair_control_service_destination_port" -j ACCEPT || return 1
      else
         service_load=$?
         [[ "$service_load" == 3 ]] || return 1
      fi
   done
   local masque_load
   if pair_control_load_masque_descriptor; then
      pair_control_masque_side || return 1
      ip netns exec "$pair_control_router_ns" ip6tables -A FORWARD \
         -i "${pair_control_masque_source_side}0" -o "${pair_control_masque_destination_side}0" \
         -s "$pair_control_masque_source_public6" -d "$pair_control_masque_destination_public6" \
         -p udp --dport "$pair_control_masque_udp_port" -j ACCEPT || return 1
      # Include the complete installed NAT and filter state in the receipt.
      pair_control_install_masque_snat || return 1
   else
      masque_load=$?
      [[ "$masque_load" == 3 ]] || return 1
   fi
   # NDP is link-local to each VDC bridge and router interface. It never
   # traverses this router's FORWARD hook, so there is no broad ICMPv6 rule.
   digest="$(pair_control_firewall_digest)" || return 1
   [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
   pair_write "$pair_control_dir/firewall-digest" "$digest"
}

# The carrier preserves the listener's public destination but translates only
# this authenticated connector tuple to the router address on the listener's
# private link.  Conntrack reverses that translation; the separately journaled
# source-public /128 route then delivers the reply back to the connector.
pair_control_masque_snat_expected()
{
   [[ "$#" -eq 0 ]] || return 2
   printf 'POSTROUTING -o %s -s %s -d %s -p udp --dport %s SNAT %s\n' \
      "${pair_control_masque_destination_side}0" "$pair_control_masque_source_public6" \
      "$pair_control_masque_destination_public6" "$pair_control_masque_udp_port" "$pair_control_masque_destination_router"
}

pair_control_masque_snat_present()
{
   ip netns exec "$pair_control_router_ns" ip6tables -t nat -C POSTROUTING \
      -o "${pair_control_masque_destination_side}0" -s "$pair_control_masque_source_public6" \
      -d "$pair_control_masque_destination_public6" -p udp --dport "$pair_control_masque_udp_port" \
      -j SNAT --to-source "$pair_control_masque_destination_router"
}

pair_control_install_masque_snat()
{
   local expected present owned=0
   expected="$(pair_control_masque_snat_expected)" || return 1
   if [[ -e "$pair_control_dir/masque-router-snat-intent" || -L "$pair_control_dir/masque-router-snat-intent" ]]; then
      [[ -f "$pair_control_dir/masque-router-snat-intent" && ! -L "$pair_control_dir/masque-router-snat-intent" &&
         "$(<"$pair_control_dir/masque-router-snat-intent")" == "$expected" ]] || return 1
      owned=1
   elif [[ -e "$pair_control_dir/masque-router-snat" || -L "$pair_control_dir/masque-router-snat" ]]; then
      return 1
   fi
   if pair_control_masque_snat_present; then
      [[ "$owned" == 1 ]] || return 1
   else
      present=$?
      [[ "$present" == 1 ]] || return 1
      [[ "$owned" == 1 ]] || pair_write "$pair_control_dir/masque-router-snat-intent" "$expected" || return 1
      ip netns exec "$pair_control_router_ns" ip6tables -t nat -A POSTROUTING \
         -o "${pair_control_masque_destination_side}0" -s "$pair_control_masque_source_public6" \
         -d "$pair_control_masque_destination_public6" -p udp --dport "$pair_control_masque_udp_port" \
         -j SNAT --to-source "$pair_control_masque_destination_router" || return 1
      pair_control_masque_snat_present || return 1
   fi
   pair_write "$pair_control_dir/masque-router-snat" "$expected"
}

pair_control_remove_masque_snat()
{
   local expected present
   [[ -e "$pair_control_dir/masque-router-snat-intent" || -L "$pair_control_dir/masque-router-snat-intent" ||
      -e "$pair_control_dir/masque-router-snat" || -L "$pair_control_dir/masque-router-snat" ]] || return 0
   expected="$(pair_control_masque_snat_expected)" || return 1
   [[ -f "$pair_control_dir/masque-router-snat-intent" && ! -L "$pair_control_dir/masque-router-snat-intent" &&
      "$(<"$pair_control_dir/masque-router-snat-intent")" == "$expected" ]] || return 1
   if [[ -e "$pair_control_dir/masque-router-snat" || -L "$pair_control_dir/masque-router-snat" ]]; then
      [[ -f "$pair_control_dir/masque-router-snat" && ! -L "$pair_control_dir/masque-router-snat" &&
         "$(<"$pair_control_dir/masque-router-snat")" == "$expected" ]] || return 1
   fi
   if pair_control_masque_snat_present; then
      ip netns exec "$pair_control_router_ns" ip6tables -t nat -D POSTROUTING \
         -o "${pair_control_masque_destination_side}0" -s "$pair_control_masque_source_public6" \
         -d "$pair_control_masque_destination_public6" -p udp --dport "$pair_control_masque_udp_port" \
         -j SNAT --to-source "$pair_control_masque_destination_router" || return 1
      if pair_control_masque_snat_present; then return 1; else present=$?; [[ "$present" == 1 ]] || return 1; fi
   else
      present=$?
      # An owner may have persisted intent and then died before adding the
      # rule.  Its absence is the completed no-op, as for owned route cleanup.
      [[ "$present" == 1 ]] || return 1
   fi
}

pair_control_serve()
{
   pair_control_parse "$@" || return
   [[ "$(pair_control_descriptor)" == "$(<"$pair_control_dir/descriptor")" ]] || return 1
   mount --make-rprivate /
   pair_write "$pair_control_dir/owner" "$$ $(awk '{sub(/^.*\) /, ""); print $20}' /proc/$$/stat) $(stat -Lc %i /proc/$$/ns/mnt)"
   mount -t tmpfs -o mode=0700,nosuid,nodev tmpfs /run/netns
   pair_control_router_ns=""; pair_control_first_link=""; pair_control_second_link=""
   pair_control_first_router=""; pair_control_second_router=""
   trap 'pair_control_cleanup_inside || true' EXIT
   trap 'exit 0' TERM INT HUP
   pair_control_bind_parents || return 1
   local first_bridge_mac second_bridge_mac first_mtu second_mtu
   first_bridge_mac="$(pair_control_bridge_mac first)" || return 1
   second_bridge_mac="$(pair_control_bridge_mac second)" || return 1
   pair_write "$pair_control_dir/first-bridge-mac" "$first_bridge_mac"
   pair_write "$pair_control_dir/second-bridge-mac" "$second_bridge_mac"
   first_mtu="$(pair_control_link_mtu pc-first vdcbr0)" || return 1
   second_mtu="$(pair_control_link_mtu pc-second vdcbr0)" || return 1
   local tag addresses first_mac second_mac first_link_identity second_link_identity router_namespace_inode first_route_intent second_route_intent
   tag="$(pair_control_tag)" || return 1
   pair_control_router_ns="pc-r-$tag"
   pair_control_first_link="pc${tag}a"; pair_control_second_link="pc${tag}b"
   addresses="$(pair_control_addresses)" || return 1
   read -r pair_control_first_router_cidr pair_control_first_router pair_control_second_router_cidr pair_control_second_router <<< "$addresses" || return 1
   # No pair may reuse a node's private IPv6 identity.  This checks the live
   # manifest as well as the deterministic descriptor-derived router address.
   if ! python3 - "$pair_control_first_workspace/test-cluster-manifest.json" "$pair_control_second_workspace/test-cluster-manifest.json" "$pair_control_first_router" "$pair_control_second_router" <<'PAIR_CONTROL_ROUTER_UNIQUE'
import json,sys
first,second,first_router,second_router=sys.argv[1:]
all_addresses={n['private6'] for path in (first,second) for n in json.load(open(path))['nodes']}
assert first_router not in all_addresses and second_router not in all_addresses
PAIR_CONTROL_ROUTER_UNIQUE
   then
      return 1
   fi
   [[ -z "$(ip -n pc-first -o -6 route show exact "$pair_control_second_subnet")" && -z "$(ip -n pc-second -o -6 route show exact "$pair_control_first_subnet")" ]] || return 1
   ip netns add "$pair_control_router_ns"
   router_namespace_inode="$(stat -Lc %i "/run/netns/$pair_control_router_ns")" || return 1
   pair_write "$pair_control_dir/router-namespace" "$router_namespace_inode"
   first_mac="$(pair_control_link_mac first)" || return 1
   second_mac="$(pair_control_link_mac second)" || return 1
   pair_write "$pair_control_dir/first-link-intent" "$first_mac"
   pair_write "$pair_control_dir/second-link-intent" "$second_mac"
   ip -n "$pair_control_router_ns" link add first0 type veth peer name "$pair_control_first_link" address "$first_mac"
   ip -n "$pair_control_router_ns" link set "$pair_control_first_link" netns pc-first
   ip -n "$pair_control_router_ns" link add second0 type veth peer name "$pair_control_second_link" address "$second_mac"
   ip -n "$pair_control_router_ns" link set "$pair_control_second_link" netns pc-second
   # Bridge forwarding cannot send IPv6 Packet Too Big when a smaller
   # bridge port drops a jumbo frame. Match each VDC's underlay before joining
   # its bridge so ordinary TCP records can reach the routed boundary.
   ip -n "$pair_control_router_ns" link set first0 mtu "$first_mtu"
   ip -n pc-first link set "$pair_control_first_link" mtu "$first_mtu"
   ip -n "$pair_control_router_ns" link set second0 mtu "$second_mtu"
   ip -n pc-second link set "$pair_control_second_link" mtu "$second_mtu"
   ip -n pc-first link set "$pair_control_first_link" master vdcbr0
   ip -n pc-second link set "$pair_control_second_link" master vdcbr0
   first_link_identity="$(pair_link_identity pc-first "$pair_control_first_link")" || return 1
   second_link_identity="$(pair_link_identity pc-second "$pair_control_second_link")" || return 1
   pair_write "$pair_control_dir/first-link" "$first_link_identity"
   pair_write "$pair_control_dir/second-link" "$second_link_identity"
   ip -n "$pair_control_router_ns" -6 addr add "$pair_control_first_router_cidr" dev first0
   ip -n "$pair_control_router_ns" -6 addr add "$pair_control_second_router_cidr" dev second0
   # Install and journal the restrictive policy before either forwarding or a
   # cross-VDC route becomes live.
   pair_control_firewall || return 1
   ip -n "$pair_control_router_ns" link set first0 up
   ip -n "$pair_control_router_ns" link set second0 up
   ip -n pc-first link set "$pair_control_first_link" up
   ip -n pc-second link set "$pair_control_second_link" up
   # VDC parents are created with IPv6 forwarding already enabled.  It is
   # shared parent state, never toggled or restored by an individual pair.
   [[ "$(ip netns exec pc-first sysctl -n net.ipv6.conf.all.forwarding)" == 1 && "$(ip netns exec pc-second sysctl -n net.ipv6.conf.all.forwarding)" == 1 ]] || return 1
   ip netns exec "$pair_control_router_ns" sysctl -q -w net.ipv6.conf.all.forwarding=1
   first_route_intent="$pair_control_second_subnet via $pair_control_first_router dev vdcbr0"
   pair_write "$pair_control_dir/first-route-intent" "$first_route_intent"
   ip -n pc-first -6 route add "$pair_control_second_subnet" via "$pair_control_first_router" dev vdcbr0
   pair_write "$pair_control_dir/first-route" "$first_route_intent"
   second_route_intent="$pair_control_first_subnet via $pair_control_second_router dev vdcbr0"
   pair_write "$pair_control_dir/second-route-intent" "$second_route_intent"
   ip -n pc-second -6 route add "$pair_control_first_subnet" via "$pair_control_second_router" dev vdcbr0
   pair_write "$pair_control_dir/second-route" "$second_route_intent"
   pair_write "$pair_control_dir/phase" prepared
   while [[ ! -e "$pair_control_dir/stop" ]]; do sleep 0.2; done
}

pair_control_recover_remove()
{
   pair_control_parse "$@" || return
   [[ "$(pair_control_descriptor)" == "$(<"$pair_control_dir/descriptor")" ]] || return 1
   pair_control_owner_dead || return 1
   mount --make-rprivate /
   mount -t tmpfs -o mode=0700,nosuid,nodev tmpfs /run/netns
   # Bind only a parent whose durable namespace identity still matches the
   # journal. A restarted/reused VDC is never a cleanup target.
   pair_control_bind_parents || return 1
   local tag
   tag="$(pair_control_tag)" || return 1
   pair_control_router_ns="pc-r-$tag"; pair_control_first_link="pc${tag}a"; pair_control_second_link="pc${tag}b"
   local addresses
   addresses="$(pair_control_addresses)" || return 1
   read -r _ pair_control_first_router _ pair_control_second_router <<< "$addresses" || return 1
   pair_control_cleanup_inside
}

pair_control_query_inside()
{
   [[ -f "$pair_control_dir/phase" && ! -L "$pair_control_dir/phase" && "$(<"$pair_control_dir/phase")" == prepared && ! -e "$pair_control_dir/stop" ]] || { echo "pair-control query rejected: phase" >&2; return 1; }
   [[ -f "$pair_control_dir/router-namespace" && ! -L "$pair_control_dir/router-namespace" &&
      -e "/run/netns/$pair_control_router_ns" &&
      "$(stat -Lc %i "/run/netns/$pair_control_router_ns")" == "$(<"$pair_control_dir/router-namespace")" ]] || { echo "pair-control query rejected: router-namespace" >&2; return 1; }
   pair_control_current_parent_bound first || { echo "pair-control query rejected: first-current-parent" >&2; return 1; }
   pair_control_current_parent_bound second || { echo "pair-control query rejected: second-current-parent" >&2; return 1; }
   local side bridge_mac
   for side in first second; do
      bridge_mac="$(pair_control_bridge_mac "$side")" || return 1
      [[ -f "$pair_control_dir/$side-bridge-mac" && ! -L "$pair_control_dir/$side-bridge-mac" &&
         "$bridge_mac" == "$(<"$pair_control_dir/$side-bridge-mac")" ]] || {
         echo "pair-control query rejected: $side-bridge-mac" >&2; return 1; }
   done
   pair_control_link_owned first "$pair_control_first_link" || { echo "pair-control query rejected: first-link" >&2; return 1; }
   pair_control_link_owned second "$pair_control_second_link" || { echo "pair-control query rejected: second-link" >&2; return 1; }
   local first_mtu second_mtu
   first_mtu="$(pair_control_link_mtu pc-first vdcbr0)" || return 1
   second_mtu="$(pair_control_link_mtu pc-second vdcbr0)" || return 1
   [[ "$(pair_control_link_mtu pc-first "$pair_control_first_link")" == "$first_mtu" &&
      "$(pair_control_link_mtu "$pair_control_router_ns" first0)" == "$first_mtu" &&
      "$(pair_control_link_mtu pc-second "$pair_control_second_link")" == "$second_mtu" &&
      "$(pair_control_link_mtu "$pair_control_router_ns" second0)" == "$second_mtu" ]] || {
      echo "pair-control query rejected: link-mtu" >&2; return 1; }
   [[ -f "$pair_control_dir/first-route-intent" && ! -L "$pair_control_dir/first-route-intent" &&
      -f "$pair_control_dir/first-route" && ! -L "$pair_control_dir/first-route" &&
      "$(<"$pair_control_dir/first-route-intent")" == "$pair_control_second_subnet via $pair_control_first_router dev vdcbr0" &&
      "$(<"$pair_control_dir/first-route")" == "$(<"$pair_control_dir/first-route-intent")" ]] || { echo "pair-control query rejected: first-route-journal" >&2; return 1; }
   [[ -f "$pair_control_dir/second-route-intent" && ! -L "$pair_control_dir/second-route-intent" &&
      -f "$pair_control_dir/second-route" && ! -L "$pair_control_dir/second-route" &&
      "$(<"$pair_control_dir/second-route-intent")" == "$pair_control_first_subnet via $pair_control_second_router dev vdcbr0" &&
      "$(<"$pair_control_dir/second-route")" == "$(<"$pair_control_dir/second-route-intent")" ]] || { echo "pair-control query rejected: second-route-journal" >&2; return 1; }
   [[ "$(ip -n pc-first -o -6 route show exact "$pair_control_second_subnet")" == "$(<"$pair_control_dir/first-route-intent")"* ]] || { echo "pair-control query rejected: first-route" >&2; return 1; }
   [[ "$(ip -n pc-second -o -6 route show exact "$pair_control_first_subnet")" == "$(<"$pair_control_dir/second-route-intent")"* ]] || { echo "pair-control query rejected: second-route" >&2; return 1; }
   pair_control_validate_service_inside || { echo "pair-control query rejected: service" >&2; return 1; }
   local masque_valid
   if pair_control_validate_masque_inside; then masque_valid=0; else masque_valid=$?; fi
   [[ "$masque_valid" == 0 || "$masque_valid" == 3 ]] || { echo "pair-control query rejected: masque" >&2; return 1; }
   [[ -f "$pair_control_dir/firewall-digest" && ! -L "$pair_control_dir/firewall-digest" &&
      "$(<"$pair_control_dir/firewall-digest")" =~ ^[0-9a-f]{64}$ &&
      "$(pair_control_firewall_digest)" == "$(<"$pair_control_dir/firewall-digest")" ]] || { echo "pair-control query rejected: firewall" >&2; return 1; }
   pair_control_emit_service_receipt()
   {
      printf 'PAIR_CONTROL operationID=%s firstClusterUUID=%s secondClusterUUID=%s firstRuntimeIdentity=%s secondRuntimeIdentity=%s firstPrivate6Subnet=%s secondPrivate6Subnet=%s port=%s phase=prepared service=1 source=%s:%s destination=%s:%s sourceIngress=%s destinationIngress=%s\n' \
         "$pair_control_id" "$pair_control_first_uuid" "$pair_control_second_uuid" "$pair_control_first_runtime" "$pair_control_second_runtime" "$pair_control_first_subnet" "$pair_control_second_subnet" "$pair_control_port" \
         "$pair_control_service_source_address" "$pair_control_service_source_port" "$pair_control_service_destination_address" "$pair_control_service_destination_port" \
         "$pair_control_service_source_ingress_private6" "$pair_control_service_destination_ingress_private6"
   }
   local load_status slot count=0
   for slot in $(pair_control_service_slots); do
      if pair_control_load_service_descriptor "$slot"; then
         pair_control_emit_service_receipt
         count=$((count+1))
      else
         load_status=$?
         [[ "$load_status" == 3 ]] || return 1
      fi
   done
   if [[ "$count" == 0 ]]; then
      printf 'PAIR_CONTROL operationID=%s firstClusterUUID=%s secondClusterUUID=%s firstRuntimeIdentity=%s secondRuntimeIdentity=%s firstPrivate6Subnet=%s secondPrivate6Subnet=%s port=%s phase=prepared\n' \
         "$pair_control_id" "$pair_control_first_uuid" "$pair_control_second_uuid" "$pair_control_first_runtime" "$pair_control_second_runtime" "$pair_control_first_subnet" "$pair_control_second_subnet" "$pair_control_port"
   fi
}

# This fault owns only two temporary FORWARD drops in the existing pair router.
# It never changes either VDC bridge, link state, route, or runtime interface,
# so each cluster retains its internal connectivity and service routes.
pair_control_fault_monotonic_ns()
{
   # Match the probe and lifecycle observer scale: unlike monotonic time,
   # BOOTTIME includes suspended time and therefore brackets guest pauses.
   python3 -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))'
}

pair_control_fault_sleep()
{
   python3 - "$1" <<'PAIR_CONTROL_FAULT_SLEEP'
import sys,time
time.sleep(int(sys.argv[1]) / 1000)
PAIR_CONTROL_FAULT_SLEEP
}

# Netem is confined to the pre-admitted router; callers cannot select an
# interface or namespace. Fixed handles are private to this operation's netns.
pair_control_netem_validate()
{
   python3 - "$pair_control_fault_kind" "$pair_control_fault_delay_ms" "$pair_control_fault_duration_ms" \
      "$pair_control_fault_latency_ms" "$pair_control_fault_percentage_bps" "$pair_control_fault_seed" "$pair_control_fault_direction" <<'PAIR_CONTROL_NETEM_VALIDATE'
import sys
kind,onset,duration,latency,percentage,seed,direction=sys.argv[1:]
assert kind in ('delay','loss','reorder') and direction in ('both','first-to-second','second-to-first')
assert all(x.isascii() and x.isdecimal() and str(int(x))==x for x in (onset,duration,latency,percentage,seed))
onset,duration,latency,percentage,seed=map(int,(onset,duration,latency,percentage,seed))
assert 0<=onset<=30000 and 1<=duration<=60000 and 1<=seed<=2**32-1
assert (1<=latency<=30000 if kind in ('delay','reorder') else latency==0)
assert (1<=percentage<=10000 if kind in ('loss','reorder') else percentage==0)
PAIR_CONTROL_NETEM_VALIDATE
}

pair_control_netem_tuple()
{
   printf 'operationID=%s kind=%s onsetMs=%s durationMs=%s latencyMs=%s percentageBps=%s seed=%s direction=%s\n' \
      "$pair_control_id" "$pair_control_fault_kind" "$pair_control_fault_delay_ms" "$pair_control_fault_duration_ms" \
      "$pair_control_fault_latency_ms" "$pair_control_fault_percentage_bps" "$pair_control_fault_seed" "$pair_control_fault_direction"
}

pair_control_netem_device()
{
   case "$1" in first) printf '%s\n' second0 ;; second) printf '%s\n' first0 ;; *) return 2 ;; esac
}

pair_control_netem_handle()
{
   case "$1" in first) printf '%s\n' 7d02: ;; second) printf '%s\n' 7d01: ;; *) return 2 ;; esac
}

pair_control_netem_scope()
{
   [[ "$pair_control_router_ns" == "pc-r-$(pair_control_tag)" &&
      -f "$pair_control_dir/router-namespace" && ! -L "$pair_control_dir/router-namespace" &&
      -e "/run/netns/$pair_control_router_ns" &&
      "$(stat -Lc %i "/run/netns/$pair_control_router_ns")" == "$(<"$pair_control_dir/router-namespace")" ]]
}

pair_control_netem_intent()
{
   local side="$1" device index
   pair_control_netem_scope || return 1
   device="$(pair_control_netem_device "$side")" || return 1
   index="$(ip -n "$pair_control_router_ns" -j link show dev "$device" | python3 -c 'import json,sys; x=json.load(sys.stdin); assert len(x)==1 and x[0]["ifindex"]>0; print(x[0]["ifindex"])')" || return 1
   printf '%s routerInode=%s ifindex=%s egress=%s handle=%s\n' "$(pair_control_netem_tuple)" \
      "$(<"$pair_control_dir/router-namespace")" "$index" "$device" "$(pair_control_netem_handle "$side")"
}

# Only default noqueue is an admissible root before add. The exact netem
# readback includes defaults too: an extra impairment is never silently owned.
pair_control_netem_state()
{
   local side="$1" state="$2" device json
   pair_control_netem_scope || return 1
   device="$(pair_control_netem_device "$side")" || return 1
   json="$(ip netns exec "$pair_control_router_ns" tc -j qdisc show dev "$device")" || return 1
   python3 - "$state" "$(pair_control_netem_handle "$side")" "$pair_control_fault_kind" \
      "$pair_control_fault_latency_ms" "$pair_control_fault_percentage_bps" "$pair_control_fault_seed" "$json" <<'PAIR_CONTROL_NETEM_STATE'
import json,math,sys
state,handle,kind,latency,percentage,seed,raw=sys.argv[1:]
rows=json.loads(raw); assert isinstance(rows,list)
roots=[x for x in rows if x.get('root',False)]
if state=='absent':
    assert len(roots)==0 or (len(roots)==1 and roots[0]['kind']=='noqueue' and roots[0]['handle']=='0:')
else:
    assert state=='owned' and len(roots)==1
    q=roots[0]; assert q['kind']=='netem' and q['handle']==handle
    o=q['options']; keys={'limit','seed','ecn','gap'}
    assert o['limit']==1000 and o['seed']==int(seed) and o['ecn'] is False
    assert o['gap']==(1 if kind=='reorder' else 0)
    def equal(a,b): assert math.isfinite(a) and math.isclose(a,b,rel_tol=1e-6,abs_tol=1e-8)
    if kind in ('delay','reorder'):
        keys.add('delay'); d=o['delay']; assert set(d)=={'delay','jitter','correlation'}
        equal(d['delay'],int(latency)/1000); assert d['jitter']==0 and d['correlation']==0
    if kind=='loss':
        keys.add('loss-random'); p=o['loss-random']; assert set(p)=={'loss','correlation'}
        equal(p['loss'],int(percentage)/10000); assert p['correlation']==0
    if kind=='reorder':
        keys.add('reorder'); p=o['reorder']; assert set(p)=={'reorder','correlation'}
        equal(p['reorder'],int(percentage)/10000); assert p['correlation']==0
    assert set(o)==keys
PAIR_CONTROL_NETEM_STATE
}

pair_control_netem_preflight()
{
   local side help
   pair_control_netem_validate && pair_control_netem_scope || return 1
   command -v tc >/dev/null || return 1
   # Parsing help never sends an RTM_NEWQDISC request. Kernel support is then
   # proved by add + exact readback, with durable intent already in place.
   help="$(ip netns exec "$pair_control_router_ns" tc qdisc add netem help 2>&1)" || :
   [[ "$help" == *netem* && "$help" == *seed* && "$help" == *delay* && "$help" == *loss* && "$help" == *reorder* ]] || return 1
   while IFS= read -r side; do pair_control_netem_state "$side" absent || return 1; done < <(pair_control_fault_selected_sides)
}

pair_control_netem_install()
{
   local side="$1" device handle intent percentage
   device="$(pair_control_netem_device "$side")"; handle="$(pair_control_netem_handle "$side")" || return 1
   intent="$(pair_control_netem_intent "$side")" || return 1
   pair_control_netem_state "$side" absent || return 1
   pair_write "$pair_control_dir/netem-$side-intent" "$intent" || return 1
   local args=(qdisc add dev "$device" root handle "$handle" netem limit 1000)
   printf -v percentage '%d.%02d%%' "$((pair_control_fault_percentage_bps / 100))" "$((pair_control_fault_percentage_bps % 100))"
   case "$pair_control_fault_kind" in
      delay) args+=(delay "${pair_control_fault_latency_ms}ms") ;;
      loss) args+=(loss random "$percentage" 0%) ;;
      reorder) args+=(delay "${pair_control_fault_latency_ms}ms" reorder "$percentage" 0%) ;;
      *) return 2 ;;
   esac
   args+=(seed "$pair_control_fault_seed")
   ip netns exec "$pair_control_router_ns" tc "${args[@]}" || return 1
   pair_control_netem_state "$side" owned || return 1
   pair_write "$pair_control_dir/netem-$side-installed" "$intent"
}

pair_control_netem_remove()
{
   local side="$1" intent device handle path="$pair_control_dir/netem-$1"
   if [[ ! -e "$path-intent" && ! -L "$path-intent" && ! -e "$path-installed" && ! -L "$path-installed" ]]; then
      pair_control_netem_state "$side" absent; return
   fi
   intent="$(pair_control_netem_intent "$side")" || return 1
   [[ -f "$path-intent" && ! -L "$path-intent" && "$(<"$path-intent")" == "$intent" ]] || return 1
   if [[ -e "$path-installed" || -L "$path-installed" ]]; then
      [[ -f "$path-installed" && ! -L "$path-installed" && "$(<"$path-installed")" == "$intent" ]] || return 1
   fi
   if ! pair_control_netem_state "$side" absent 2>/dev/null; then
      pair_control_netem_state "$side" owned || return 1
      device="$(pair_control_netem_device "$side")"; handle="$(pair_control_netem_handle "$side")" || return 1
      # Never replace/change, and never delete a root with another handle.
      ip netns exec "$pair_control_router_ns" tc qdisc del dev "$device" root handle "$handle" || return 1
      pair_control_netem_state "$side" absent || return 1
   fi
   rm -f -- "$path-installed" "$path-intent"
}

pair_control_netem_restore()
{
   [[ -f "$pair_control_dir/netem-active" && ! -L "$pair_control_dir/netem-active" &&
      "$(<"$pair_control_dir/netem-active")" == "$(pair_control_netem_tuple)" ]] || return 1
   local side status=0
   while IFS= read -r side; do pair_control_netem_remove "$side" || status=1; done < <(pair_control_fault_selected_sides)
   [[ "$status" == 0 ]] || return 1
   pair_write "$pair_control_dir/netem-restored" "$(pair_control_netem_tuple) restored=ABSENT" || return 1
   rm -f -- "$pair_control_dir/netem-active"
}

pair_control_netem_load_active()
{
   [[ -f "$pair_control_dir/netem-active" && ! -L "$pair_control_dir/netem-active" ]] || return 1
   local operation kind onset duration latency percentage seed direction extra
   read -r operation kind onset duration latency percentage seed direction extra < "$pair_control_dir/netem-active" || return 1
   [[ -z "$extra" && "$operation" == "operationID=$pair_control_id" ]] || return 1
   pair_control_fault_kind="${kind#kind=}"; pair_control_fault_delay_ms="${onset#onsetMs=}"; pair_control_fault_duration_ms="${duration#durationMs=}"
   pair_control_fault_latency_ms="${latency#latencyMs=}"; pair_control_fault_percentage_bps="${percentage#percentageBps=}"; pair_control_fault_seed="${seed#seed=}"
   pair_control_fault_direction="${direction#direction=}"
   pair_control_netem_validate && [[ "$(<"$pair_control_dir/netem-active")" == "$(pair_control_netem_tuple)" ]]
}

pair_control_netem_forget_removed_links()
{
   local side path
   [[ -f "$pair_control_dir/router-namespace" && ! -L "$pair_control_dir/router-namespace" ]] || return 1
   for side in first second; do
      # cleanup_inside has verified both owned peers absent before unmounting
      # the matching parent namespaces; validate the abandoned intent too.
      path="$pair_control_dir/netem-$side"
      [[ ! -L "$path-intent" && ! -L "$path-installed" ]] || return 1
      if [[ -e "$path-intent" || -e "$path-installed" ]]; then
         [[ -f "$path-intent" ]] || return 1
         python3 - "$(<"$path-intent")" "$(pair_control_netem_tuple)" \
            "$(<"$pair_control_dir/router-namespace")" "$(pair_control_netem_device "$side")" "$(pair_control_netem_handle "$side")" <<'PAIR_CONTROL_NETEM_FORGET'
import re,sys
raw,base,inode,device,handle=sys.argv[1:]
assert re.fullmatch(re.escape(base+' routerInode='+inode)+r' ifindex=[1-9][0-9]*'+re.escape(' egress='+device+' handle='+handle),raw)
PAIR_CONTROL_NETEM_FORGET
         [[ "$?" == 0 ]] || return 1
         if [[ -e "$path-installed" ]]; then [[ -f "$path-installed" && "$(<"$path-installed")" == "$(<"$path-intent")" ]] || return 1; fi
         rm -f -- "$path-installed" "$path-intent"
      fi
   done
   pair_write "$pair_control_dir/netem-restored" "$(pair_control_netem_tuple) restored=ABSENT ownedPeersRemoved=1" || return 1
   rm -f -- "$pair_control_dir/netem-active"
}

pair_control_netem_inside()
{
   pair_control_query_inside >/dev/null || return 1
   [[ ! -e "$pair_control_dir/fault-active" && ! -L "$pair_control_dir/fault-active" &&
      ! -e "$pair_control_dir/netem-active" && ! -L "$pair_control_dir/netem-active" ]] || return 1
   pair_control_netem_preflight || return 1
   local side begin end installed="" restored="" device handle
   for side in first second; do
      [[ ! -e "$pair_control_dir/netem-$side-intent" && ! -L "$pair_control_dir/netem-$side-intent" &&
         ! -e "$pair_control_dir/netem-$side-installed" && ! -L "$pair_control_dir/netem-$side-installed" ]] || return 1
   done
   pair_write "$pair_control_dir/netem-active" "$(pair_control_netem_tuple)" || return 1
   trap 'pair_control_netem_restore' EXIT; trap 'exit 130' TERM INT HUP
   pair_control_fault_sleep "$pair_control_fault_delay_ms" || return 1
   while IFS= read -r side; do
      pair_control_netem_install "$side" || return 1
      device="$(pair_control_netem_device "$side")"; handle="$(pair_control_netem_handle "$side")" || return 1
      installed+="${installed:+,}$device:${handle}netem"; restored+="${restored:+,}$device:${handle}ABSENT"
   done < <(pair_control_fault_selected_sides)
   begin="$(pair_control_fault_monotonic_ns)" || return 1
   pair_control_fault_sleep "$pair_control_fault_duration_ms" || return 1
   # Bracket only the interval when all selected qdiscs remain installed.
   while IFS= read -r side; do pair_control_netem_state "$side" owned || return 1; done < <(pair_control_fault_selected_sides)
   end="$(pair_control_fault_monotonic_ns)" || return 1
   pair_control_netem_restore || return 1
   pair_write "$pair_control_dir/netem-last" "$(pair_control_netem_tuple) beginNs=$begin endNs=$end installQdisc=$installed restoreQdisc=$restored" || return 1
   printf 'PAIR_CONTROL_FAULT operationID=%s clock=CLOCK_BOOTTIME kind=%s onsetMs=%s durationMs=%s latencyMs=%s percentageBps=%s seed=%s direction=%s installQdisc=%s restoreQdisc=%s beginNs=%s endNs=%s\n' \
      "$pair_control_id" "$pair_control_fault_kind" "$pair_control_fault_delay_ms" "$pair_control_fault_duration_ms" \
      "$pair_control_fault_latency_ms" "$pair_control_fault_percentage_bps" "$pair_control_fault_seed" "$pair_control_fault_direction" "$installed" "$restored" "$begin" "$end"
   trap - EXIT TERM INT HUP
}

pair_control_fault_selected_sides()
{
   case "$pair_control_fault_direction" in
      both) printf '%s\n' first second ;;
      first-to-second) printf '%s\n' first ;;
      second-to-first) printf '%s\n' second ;;
      *) return 2 ;;
   esac
}

pair_control_fault_rule_text()
{
   [[ "$1" == first || "$1" == second ]] || return 2
   if [[ "$1" == first ]]; then printf '%s\n' 'FORWARD -i first0 -o second0 -j DROP';
   else printf '%s\n' 'FORWARD -i second0 -o first0 -j DROP'; fi
}

pair_control_fault_rule_witness()
{
   local restored=${2:-0}
   [[ "$restored" == 0 || "$restored" == 1 ]] || return 2
   case "$1:$restored" in
      first:0) printf '%s\n' first0-to-second0-DROP ;;
      first:1) printf '%s\n' first0-to-second0-ABSENT ;;
      second:0) printf '%s\n' second0-to-first0-DROP ;;
      second:1) printf '%s\n' second0-to-first0-ABSENT ;;
      *) return 2 ;;
   esac
}

pair_control_fault_rule_present()
{
   [[ "$1" == first || "$1" == second ]] || return 2
   if [[ "$1" == first ]]; then ip netns exec "$pair_control_router_ns" ip6tables -C FORWARD -i first0 -o second0 -j DROP
   else ip netns exec "$pair_control_router_ns" ip6tables -C FORWARD -i second0 -o first0 -j DROP; fi
}

pair_control_fault_add_rule()
{
   local side="$1" expected="$2" name="fault-$1-rule" present
   [[ "$expected" == "$(pair_control_fault_rule_text "$side")" ]] || return 1
   if pair_control_fault_rule_present "$side"; then return 1; else present=$?; fi
   [[ "$present" == 1 ]] || return 1
   pair_write "$pair_control_dir/$name-intent" "$expected" || return 1
   if [[ "$side" == first ]]; then ip netns exec "$pair_control_router_ns" ip6tables -I FORWARD 1 -i first0 -o second0 -j DROP || return 1
   else ip netns exec "$pair_control_router_ns" ip6tables -I FORWARD 1 -i second0 -o first0 -j DROP || return 1; fi
   pair_control_fault_rule_present "$side" || return 1
   pair_write "$pair_control_dir/$name" "$expected"
}

pair_control_fault_remove_rule()
{
   local side="$1" expected="$2" name="fault-$1-rule" present
   [[ "$expected" == "$(pair_control_fault_rule_text "$side")" ]] || return 1
   [[ -e "$pair_control_dir/$name-intent" || -L "$pair_control_dir/$name-intent" || -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]] || return 0
   [[ -f "$pair_control_dir/$name-intent" && ! -L "$pair_control_dir/$name-intent" && "$(<"$pair_control_dir/$name-intent")" == "$expected" ]] || return 1
   if [[ -e "$pair_control_dir/$name" || -L "$pair_control_dir/$name" ]]; then [[ -f "$pair_control_dir/$name" && ! -L "$pair_control_dir/$name" && "$(<"$pair_control_dir/$name")" == "$expected" ]] || return 1; fi
   if pair_control_fault_rule_present "$side"; then
      if [[ "$side" == first ]]; then ip netns exec "$pair_control_router_ns" ip6tables -D FORWARD -i first0 -o second0 -j DROP || return 1
      else ip netns exec "$pair_control_router_ns" ip6tables -D FORWARD -i second0 -o first0 -j DROP || return 1; fi
      if pair_control_fault_rule_present "$side"; then return 1; else present=$?; fi
      [[ "$present" == 1 ]] || return 1
   else
      present=$?
      [[ "$present" == 1 && ! -e "$pair_control_dir/$name" && ! -L "$pair_control_dir/$name" ]] || return 1
   fi
   rm -f -- "$pair_control_dir/$name" "$pair_control_dir/$name-intent"
}

pair_control_fault_restore_inside()
{
   [[ -f "$pair_control_dir/fault-active" && ! -L "$pair_control_dir/fault-active" &&
      "$(<"$pair_control_dir/fault-active")" == "delayMs=$pair_control_fault_delay_ms durationMs=$pair_control_fault_duration_ms direction=$pair_control_fault_direction" ]] || return 1
   if [[ "${pair_control_fault_touched:-0}" != 1 ]]; then rm -f -- "$pair_control_dir/fault-active"; return; fi
   # Capture the interval endpoint while every successfully-installed selected
   # drop is still active.  A partial install has no begin receipt and is
   # cleaned without publishing a completed fault interval.
   local side rule status=0 end rules="" begin=""
   end="$(pair_control_fault_monotonic_ns)" || return 1
   if [[ -f "$pair_control_dir/fault-begin-ns" && ! -L "$pair_control_dir/fault-begin-ns" &&
         "$(<"$pair_control_dir/fault-begin-ns")" =~ ^[0-9]+$ ]]; then
      begin="$(<"$pair_control_dir/fault-begin-ns")"
   fi
   while IFS= read -r side; do
      rule="$(pair_control_fault_rule_text "$side")" || return 1
      pair_control_fault_remove_rule "$side" "$rule" || status=1
      rules+="${rules:+,}$side"
   done < <(pair_control_fault_selected_sides)
   [[ "$status" == 0 && -f "$pair_control_dir/firewall-digest" && ! -L "$pair_control_dir/firewall-digest" &&
      "$(pair_control_firewall_digest)" == "$(<"$pair_control_dir/firewall-digest")" ]] || return 1
   if [[ -z "$begin" ]]; then rm -f -- "$pair_control_dir/fault-active"; pair_control_fault_touched=0; return; fi
   pair_write "$pair_control_dir/fault-end-ns" "$end" || return 1
   if [[ "$pair_control_fault_direction" == both ]]; then
      pair_write "$pair_control_dir/fault-last" "delayMs=$pair_control_fault_delay_ms durationMs=$pair_control_fault_duration_ms beginNs=$begin endNs=$end firstRule=$(pair_control_fault_rule_text first) secondRule=$(pair_control_fault_rule_text second)" || return 1
   else
      pair_write "$pair_control_dir/fault-last" "delayMs=$pair_control_fault_delay_ms durationMs=$pair_control_fault_duration_ms direction=$pair_control_fault_direction beginNs=$begin endNs=$end rules=$rules" || return 1
   fi
   rm -f -- "$pair_control_dir/fault-active"; pair_control_fault_touched=0
}

pair_control_fault_inside()
{
   if [[ "${pair_control_fault_kind:-drop}" != drop ]]; then pair_control_netem_inside; return; fi
   [[ ! -e "$pair_control_dir/netem-active" && ! -L "$pair_control_dir/netem-active" ]] || return 1
   pair_control_query_inside >/dev/null || return 1
   [[ ! -e "$pair_control_dir/fault-active" && ! -L "$pair_control_dir/fault-active" ]] || return 1
   local journal side rule begin end install_witness restore_witness
   for journal in fault-begin-ns fault-end-ns fault-first-rule fault-first-rule-intent fault-second-rule fault-second-rule-intent; do
      if [[ -e "$pair_control_dir/$journal" || -L "$pair_control_dir/$journal" ]]; then [[ -f "$pair_control_dir/$journal" && ! -L "$pair_control_dir/$journal" ]] || return 1; rm -f -- "$pair_control_dir/$journal"; fi
   done
   pair_write "$pair_control_dir/fault-active" "delayMs=$pair_control_fault_delay_ms durationMs=$pair_control_fault_duration_ms direction=$pair_control_fault_direction" || return 1
   pair_control_fault_touched=0; trap 'pair_control_fault_restore_inside' EXIT; trap 'exit 130' TERM INT HUP
   pair_control_fault_sleep "$pair_control_fault_delay_ms" || return 1
   pair_control_fault_touched=1
   while IFS= read -r side; do
      rule="$(pair_control_fault_rule_text "$side")" || return 1
      if pair_control_fault_rule_present "$side"; then return 1; else [[ "$?" == 1 ]] || return 1; fi
      pair_control_fault_add_rule "$side" "$rule" || return 1
   done < <(pair_control_fault_selected_sides)
   begin="$(pair_control_fault_monotonic_ns)" || return 1; pair_write "$pair_control_dir/fault-begin-ns" "$begin" || return 1
   pair_control_fault_sleep "$pair_control_fault_duration_ms" || return 1
   pair_control_fault_restore_inside || return 1; end="$(<"$pair_control_dir/fault-end-ns")"
   if [[ "$pair_control_fault_direction" == both ]]; then
      printf 'PAIR_CONTROL_FAULT operationID=%s clock=CLOCK_BOOTTIME delayMs=%s durationMs=%s beginNs=%s endNs=%s\n' "$pair_control_id" "$pair_control_fault_delay_ms" "$pair_control_fault_duration_ms" "$begin" "$end"
   else
      while IFS= read -r side; do
         install_witness="$(pair_control_fault_rule_witness "$side" 0)" || return 1
         restore_witness="$(pair_control_fault_rule_witness "$side" 1)" || return 1
      done < <(pair_control_fault_selected_sides)
      [[ -n "$install_witness" && -n "$restore_witness" ]] || return 1
      printf 'PAIR_CONTROL_FAULT operationID=%s clock=CLOCK_BOOTTIME delayMs=%s durationMs=%s direction=%s installRule=%s restoreRule=%s beginNs=%s endNs=%s\n' "$pair_control_id" "$pair_control_fault_delay_ms" "$pair_control_fault_duration_ms" "$pair_control_fault_direction" "$install_witness" "$restore_witness" "$begin" "$end"
   fi
   trap - EXIT TERM INT HUP
}

pair_control_action()
{
   local action="$1"; shift
   [[ "$action" == query || "$action" == remove || "$action" == service || "$action" == masque || "$action" == fault ]] || return 2
   pair_control_parse "$@" || return
   if [[ "$action" == remove && ! -e "$pair_control_dir" ]]; then return 0; fi
   [[ -r "$pair_control_dir/descriptor" && ! -L "$pair_control_dir/descriptor" && "$(pair_control_descriptor)" == "$(<"$pair_control_dir/descriptor")" &&
      -f "$pair_control_dir/phase" && ! -L "$pair_control_dir/phase" ]] || return 1
   pair_control_lock_both || return 1
   if [[ "$(<"$pair_control_dir/phase")" == removed ]]; then pair_control_unlock_both; [[ "$action" == remove ]]; return; fi
   if ! pair_control_owner_live; then
      pair_control_unlock_both
      [[ "$action" == remove ]] || return 1
      exec unshare --mount --propagation private -- bash "$0" --pair-control-recover-remove "$@"
   fi
   if [[ "$action" == remove ]]; then
      pair_write "$pair_control_dir/stop" requested
      pair_control_unlock_both
      for _ in $(seq 1 100); do [[ "$(<"$pair_control_dir/phase")" == removed ]] && return 0; sleep 0.1; done
      return 1
   fi
   if [[ "$action" == fault ]]; then
      exec nsenter -t "$pair_control_pid" -m -- bash "$0" --pair-control-inside fault "$@"
   fi
   pair_control_unlock_both
   if [[ "$action" == service ]]; then
      exec nsenter -t "$pair_control_pid" -m -- bash "$0" --pair-control-inside service "$@"
   fi
   if [[ "$action" == masque ]]; then
      exec nsenter -t "$pair_control_pid" -m -- bash "$0" --pair-control-inside masque "$@"
   fi
   exec nsenter -t "$pair_control_pid" -m -- bash "$0" --pair-control-inside "$@"
}

pair_control_inside()
{
   local action=query
   if [[ "${1:-}" == service || "${1:-}" == masque || "${1:-}" == fault ]]; then action="$1"; shift; fi
   pair_control_parse "$@" || return
   pair_control_owner_live || { echo "pair-control query rejected: live-owner" >&2; return 1; }
   [[ "$(stat -Lc %i /proc/self/ns/mnt)" == "$pair_control_mount" && "$(pair_control_descriptor)" == "$(<"$pair_control_dir/descriptor")" ]] || { echo "pair-control query rejected: owner-mount-or-descriptor" >&2; return 1; }
   local tag
   tag="$(pair_control_tag)" || return 1
   pair_control_router_ns="pc-r-$tag"; pair_control_first_link="pc${tag}a"; pair_control_second_link="pc${tag}b"
   local addresses
   addresses="$(pair_control_addresses)" || return 1
   read -r _ pair_control_first_router _ pair_control_second_router <<< "$addresses" || return 1
   if [[ "$action" == service ]]; then
      pair_control_install_service_inside || return 1
   fi
   if [[ "$action" == masque ]]; then
      pair_control_install_masque_inside || return 1
   fi
   if [[ "$action" == fault ]]; then
      pair_control_fault_inside
      return
   fi
   pair_control_query_inside
}

pair_control_launch()
{
   pair_control_parse "$@" || return
   command -v ip >/dev/null && command -v ip6tables >/dev/null && command -v ip6tables-save >/dev/null && command -v sha256sum >/dev/null && command -v sed >/dev/null || return 1
   mkdir -p -m 0700 /mnt/prodigy-vdc-pair-control
   [[ ! -L /mnt/prodigy-vdc-pair-control ]] || return 1
   pair_control_lock_both || return 1
   if [[ -d "$pair_control_dir" ]]; then
      [[ -r "$pair_control_dir/descriptor" && ! -L "$pair_control_dir/descriptor" && "$(pair_control_descriptor)" == "$(<"$pair_control_dir/descriptor")" && "$(<"$pair_control_dir/phase")" == prepared ]] || { pair_control_unlock_both; return 1; }
      pair_control_owner_live || { pair_control_unlock_both; return 1; }
      pair_control_unlock_both
      nsenter -t "$pair_control_pid" -m -- bash "$0" --pair-control-inside "$@"
      return
   fi
   mkdir -m 0700 "$pair_control_dir" || { pair_control_unlock_both; return 1; }
   pair_write "$pair_control_dir/descriptor" "$(pair_control_descriptor)"
   pair_write "$pair_control_dir/phase" preparing
   # Validate both bound parent identities before the detached supervisor can
   # create an interface in either namespace.
   pair_control_parent_identity "$pair_control_first_workspace" "$pair_control_first_runtime" "$pair_control_first_subnet" "$pair_control_first_endpoints" >/dev/null &&
      pair_control_parent_identity "$pair_control_second_workspace" "$pair_control_second_runtime" "$pair_control_second_subnet" "$pair_control_second_endpoints" >/dev/null || {
      pair_write "$pair_control_dir/phase" removed; pair_control_unlock_both; return 1; }
   pair_control_unlock_both
   setsid nohup unshare --mount --propagation private -- bash "$0" --pair-control-serve "$@" >"$pair_control_dir/provider.log" 2>&1 </dev/null &
   for _ in $(seq 1 100); do
      if [[ "$(<"$pair_control_dir/phase")" == prepared ]]; then pair_control_owner_live && return 0; fi
      [[ "$(<"$pair_control_dir/phase")" == removed ]] && break
      sleep 0.1
   done
   cat "$pair_control_dir/provider.log" >&2
   return 1
}

pair_launch()
{
   pair_parse "$@"
   [[ "$#" == 14 ]]
   pair_workspace_reset_flagged "$pair_source_workspace" && return 1
   pair_workspace_reset_flagged "$pair_target_workspace" && return 1
   mkdir -p -m 0700 /mnt/prodigy-vdc-pairs
   [[ ! -L /mnt/prodigy-vdc-pairs ]]
   if [[ -d "$pair_dir" ]]; then
      [[ -r "$pair_dir/descriptor" && "$(pair_descriptor)" == "$(<"$pair_dir/descriptor")" ]]
      pair_owner_live
      [[ "$(<"$pair_dir/phase")" == prepared ]]
      return
   fi
   mkdir -m 0700 "$pair_dir"
   pair_write "$pair_dir/descriptor" "$(pair_descriptor)"
   pair_write "$pair_dir/phase" preparing
   setsid nohup unshare --mount --propagation private -- bash "$0" --pair-serve "$@" >"$pair_dir/provider.log" 2>&1 </dev/null &
   for _ in $(seq 1 100); do
      if [[ "$(<"$pair_dir/phase")" == prepared ]]; then pair_owner_live; return; fi
      if [[ "$(<"$pair_dir/phase")" == removed ]]; then cat "$pair_dir/provider.log" >&2; return 1; fi
      sleep 0.1
   done
   cat "$pair_dir/provider.log" >&2
   return 1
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
      workspace_reset_only_cleanup "${workspace}" "${control_socket_path}"
      return
   fi
   local pid_path="${workspace}/virtual-datacenter.pid"
   local cleanup_receipt_path="${workspace}/virtual-datacenter.cleanup"
   local provider_pid="" runtime_identity="" retained_cgroup_root="" retained_scope=""
   local cleanup_receipt_ok=1
   [[ ! -r "${pid_path}" ]] || provider_pid="$(<"${pid_path}")"
   if [[ "${provider_pid}" =~ ^[0-9]+$ && "${provider_pid}" -gt 1 ]]
   then
      runtime_identity="$(runtime_identity_for_workspace "${workspace}" "${provider_pid}")" || return 1
      if provider_process "${provider_pid}" "${workspace}"
      then
         local provider_cgroup="$(cut -d: -f3 "/proc/${provider_pid}/cgroup")"
         [[ "${provider_cgroup}" == */prodigy-vdc-${runtime_identity}/provider ]] || return 1
         retained_cgroup_root="/sys/fs/cgroup${provider_cgroup%/provider}"
      elif [[ -r "${workspace}/virtual-datacenter.cgroup" ]]
      then
         retained_cgroup_root="$(<"${workspace}/virtual-datacenter.cgroup")"
      else
         echo "cannot resolve retained provider cgroup owner" >&2
         return 1
      fi
      valid_retained_cgroup_root "${retained_cgroup_root}" "${runtime_identity}" || return 1
      retained_scope="${retained_cgroup_root%/prodigy-vdc-${runtime_identity}}"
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
   fi
   if [[ -n "${runtime_identity}" ]] &&
      ! vdc_cleanup_receipt_exact "${cleanup_receipt_path}" "${runtime_identity}"
   then
      cleanup_receipt_ok=0
   fi
   if [[ "${provider_pid}" =~ ^[0-9]+$ && "${provider_pid}" -gt 1 ]]
   then
      local cgroup_root="${retained_cgroup_root}"
      local host_edge="" parent_edge=""
      [[ ! -w "${cgroup_root}/cgroup.kill" ]] || printf '1\n' > "${cgroup_root}/cgroup.kill"
      for _ in $(seq 1 50)
      do
         find "${cgroup_root}" -depth -type d -exec rmdir {} \; >/dev/null 2>&1 || true
         [[ -d "${cgroup_root}" ]] || break
         sleep 0.02
      done
      [[ ! -d "${cgroup_root}" ]] || cleanup_receipt_ok=0
      if vdc_resolve_owned_boundary "${runtime_identity}" host_edge parent_edge
      then
         ip link del "${host_edge}" >/dev/null 2>&1 || true
      fi
   fi
   [[ -z "${retained_scope}" ]] || restore_cgroup_scope_if_idle "${retained_scope}"
   rm -f -- "${control_socket_path}" || cleanup_receipt_ok=0
   if [[ -e "${control_socket_path%/*}" || -L "${control_socket_path%/*}" ]]
   then
      rmdir -- "${control_socket_path%/*}" 2>/dev/null || cleanup_receipt_ok=0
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
   # The BGP/MASQUE underlay selector is an optional second tail argument.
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

case "${1:-}" in
   --recover-storage-mounts) shift; recover_storage_mounts "$@"; exit ;;
   --fault-member-storage) shift; fault_member_storage "$@"; exit ;;
   --enter-spare) shift; enter_spare_machine "$@"; exit ;;
   --run-spare) shift; run_spare_machine "$@"; exit ;;
   --pair-launch) shift; pair_launch "$@"; exit ;;
   --pair-serve) shift; pair_serve "$@"; exit ;;
   --pair-recover-remove) shift; pair_recover_remove "$@"; exit ;;
   --pair-action) shift; pair_action "$@"; exit ;;
   --pair-inside) shift; pair_inside "$@"; exit ;;
   --pair-control-launch) shift; pair_control_launch "$@"; exit ;;
   --pair-control-serve) shift; pair_control_serve "$@"; exit ;;
   --pair-control-recover-remove) shift; pair_control_recover_remove "$@"; exit ;;
   --pair-control-action) shift; pair_control_action "$@"; exit ;;
   --pair-control-inside) shift; pair_control_inside "$@"; exit ;;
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
if [[ "${private_network_domain}" -gt 0 ]]
then
   private6_prefix+=":$(printf '%x' "${private_network_domain}")"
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
[[ "$spare_machine_count" == 0 || ( "$storage_device_count" == 0 && "$fake_boundary" == 0 ) ]]
required=(btrfs find findmnt flock install ip mkfs.btrfs mount mountpoint mv python3 realpath rm rmdir seq setsid stat tr truncate umount unshare xargs)
[[ "$spare_machine_count" == 0 ]] || required+=(awk cp du mknod pivot_root ss touch)
[[ "${storage_device_count}" -eq 0 ]] || required+=(mkfs.ext4)
if [[ "${fake_boundary}" == "1" ]]
then
   required+=(bpftool ip6tables iptables sysctl tc)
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
# Public wormholes and Mothership-authorized private BGP/MASQUE carriers require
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
storage_mounts=()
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
      ip6tables -t nat -C POSTROUTING -s 2602:fac0:0:12ab:34cd::/88 -j MASQUERADE >/dev/null 2>&1 && return 1
      ip6tables -t nat -C POSTROUTING -s fd00:31::2/128 -j MASQUERADE >/dev/null 2>&1 && return 1
      ip -o route show exact 198.18.0.0/16 2>/dev/null | grep -F "via 172.31.0.2 dev ${host_edge}" >/dev/null && return 1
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

cleanup()
{
   local status="$?"
   if [[ "${cleaned}" -eq 1 ]]
   then
      return
   fi
   cleaned=1
   trap - ERR EXIT HUP INT TERM
   # Before C++ commits the matching operation receipt, this process has only
   # observed retained resources. Leaving must return sole ownership to the
   # frozen original supervisor without touching its roots, cgroups, or links.
   if [[ "${adopted_mode}" -eq 1 && "${adoption_committed}" -eq 0 ]]
   then
      exit "${status}"
   fi
   set +e

   for machine_pid in "${machine_pids[@]}"
   do
      kill -TERM -- "-${machine_pid}" >/dev/null 2>&1 || true
      kill -TERM "${machine_pid}" >/dev/null 2>&1 || true
   done
   sleep 0.2
   for machine_pid in "${machine_pids[@]}"
   do
      kill -KILL -- "-${machine_pid}" >/dev/null 2>&1 || true
      kill -KILL "${machine_pid}" >/dev/null 2>&1 || true
      wait "${machine_pid}" >/dev/null 2>&1 || true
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
   rm -f "${filesystem_image}" "${workspace}"/machine*.storage*.ext4 >/dev/null 2>&1 || true

   [[ -z "${cgroup_control}" || ! -w "${cgroup_control}/cgroup.procs" ]] || printf '%s\n' "${pid}" > "${cgroup_control}/cgroup.procs" 2>/dev/null || true
   if [[ -n "${cgroup_root}" ]]; then
      [[ ! -e "${cgroup_root}/cgroup.kill" ]] || printf '1\n' > "${cgroup_root}/cgroup.kill" 2>/dev/null || true
      find "${cgroup_root}" -depth -type d -exec rmdir {} \; >/dev/null 2>&1 || true
   fi
   [[ -z "${cgroup_scope}" ]] || restore_cgroup_scope_if_idle
   rm -f "${ready_path}" "${seed_runtime_path}" "${runtime_path}" >/dev/null 2>&1 || true
   rm -f -- "${control_socket_path}" >/dev/null 2>&1 || true
   rmdir -- "${control_socket_path%/*}" >/dev/null 2>&1 || true
   if vdc_owned_resources_absent && { [[ "${boundary_owned}" == 0 ]] || rmdir -- "${boundary_lock}"; }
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
if [[ "${fake_boundary}" == 1 ]]; then
   # A second provider shares the host's synthetic prefixes. Reject it before
   # creating a VDC. Only the provider that acquired the boundary can clean it.
   mkdir -- "${boundary_lock}" || { echo "public test boundary is already owned or unavailable" >&2; failed 1 "$LINENO"; }
   boundary_owned=1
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
filesystem_size_bytes=$(( (machine_storage_mb * machine_count + 4096) * 1048576 ))
machine_memory_bytes=$(( machine_memory_mb * 1048576 ))
machine_storage_bytes=$(( machine_storage_mb * 1048576 ))
truncate -s "${filesystem_size_bytes}" "${filesystem_image}"
mkfs.btrfs -f "${filesystem_image}" >/dev/null
mount -o loop "${filesystem_image}" "${filesystem_root}"
mkdir -p "${filesystem_root}/machines" "${machine_bpffs_root}"
btrfs quota enable "${filesystem_root}"

prepare_cgroup_scope
cgroup_root="${cgroup_scope}/prodigy-vdc-${runtime_identity}"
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
      storage_image="${workspace}/machine${index}.storage${device}.ext4"
      mkdir "${storage_mount}"
      truncate -s "$((storage_device_mb * 1048576))" "${storage_image}"
      mkfs.ext4 -F "${storage_image}" >/dev/null
      mount -o loop "${storage_image}" "${storage_mount}"
      storage_mounts+=("${storage_mount}")
   done
   printf '%s %s\n' "$((machine_logical_cores * 100000))" 100000 > "${cgroup_root}/machine${index}/cpu.max"
   printf '%s\n' "${machine_memory_bytes}" > "${cgroup_root}/machine${index}/memory.max"
   printf '%s\n' 32768 > "${cgroup_root}/machine${index}/pids.max"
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
   ip netns exec "${parent_ns}" ip -6 addr add 2001:db8:100::1/64 nodad dev vdcbr0
fi
ip netns exec "${parent_ns}" ip link set vdcbr0 up
# The VDC parent is the owned IPv6 router for its children and any authorized
# pair-control transit. Individual pair operations must never toggle this
# shared namespace setting or try to restore it during cleanup.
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
   else
      ip netns exec "${child_ns}" ip -6 addr add "2001:db8:100::$(printf '%x' "${host_octet}")/64" nodad dev bond0
   fi
   ip netns exec "${child_ns}" ip route replace default via "${private4_prefix}.1" dev bond0
   ip netns exec "${child_ns}" ip -6 route replace default via "${private6_prefix}::1" dev bond0
done

atomic_write "${pid_path}" "${pid}\n"
atomic_write "${identity_path}" "${runtime_identity}\n"
atomic_write "${workspace}/virtual-datacenter.cgroup" "${cgroup_root}\n"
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
   ip netns exec "${parent_ns}" sysctl -q -w net.ipv4.ip_forward=1
   ip netns exec "${parent_ns}" sysctl -q -w net.ipv6.conf.all.forwarding=1
   ip netns exec "${parent_ns}" ip6tables -t nat -A POSTROUTING -s 2602:fac0:0:12ab:34cd::/88 -o "${parent_edge}" -j SNAT --to-source fd00:31::2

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
   setsid bash "$0" --enter-machine "${enter_arguments[@]}" \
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
   # A current marker keeps the explicit fault in progress. A reset marker is
   # durable authorization to finish its deliberate whole-machine teardown.
   [[ -e "${workspace}/fault-machine-${index}" ]] && return 0
   if [[ -e "${reset_marker}" ]]
   then
      if read -r reset_pid reset_extra < "${reset_marker}" &&
         [[ "${reset_pid}" =~ ^[0-9]+$ && -z "${reset_extra}" && "${reset_pid}" == "${machine_pid}" ]]
      then
         reset_machine_cgroup "${index}"
         start_machine "${index}"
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
   local index host_octet role public6
{
   printf '{"workspaceRoot":"%s","manifestPath":"%s","controlSocketPath":"%s","parentNamespace":"%s","parentPid":%s,"datacenterFragment":%s,"privateIPv4Subnet":"%s","privateIPv6Subnet":"%s","machineCount":%s,"brainCount":%s,"machineLogicalCores":%s,"machineMemoryMB":%s,"machineStorageMB":%s,"storageDeviceCount":%s,"storageDeviceMB":%s,"interContainerMTU":%s,"leaderIndex":0,"leaderNamespace":"","nodes":[' \
      "${workspace}" "${manifest_path}" "${control_socket_path}" "${parent_ns}" "${pid}" "${datacenter_fragment}" "${private4_subnet}" "${private6_subnet}" "${machine_count}" "${brain_count}" "${machine_logical_cores}" "${machine_memory_mb}" "${machine_storage_mb}" "${storage_device_count}" "${storage_device_mb}" "${inter_container_mtu}"
   for index in $(seq 1 "${machine_count}")
   do
      [[ "${index}" -eq 1 ]] || printf ','
      host_octet=$((9 + index))
      role="neuron"
      [[ "${index}" -gt "${brain_count}" ]] || role="brain"
      if [[ "${fake_boundary}" == "1" ]]
      then
         public6="2602:fac0:0:12ab:34cd::$(printf '%x' "${host_octet}")"
      else
         public6="2001:db8:100::$(printf '%x' "${host_octet}")"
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

publish_runtime
pair_unlock_workspace "${workspace_startup_lock_fd}"
workspace_startup_lock_fd=""

while true
do
   for index in $(seq 1 "${machine_count}")
   do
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
