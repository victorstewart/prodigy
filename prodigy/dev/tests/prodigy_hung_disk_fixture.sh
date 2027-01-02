#!/usr/bin/env bash
# The driver owns the suspended device. It must be able to resume it even
# when the unit is stuck in the kernel, including during its own shutdown.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"
export DM_DISABLE_UDEV=1

skip() { echo "SKIP: $*" >&2; exit 77; }
[[ $# == 1 && -x "$1" ]] || { echo "usage: $0 /path/to/prodigy_neuron_artifact_unit" >&2; exit 2; }
[[ "$(uname -s)" == Linux && "$EUID" == 0 ]] || skip "requires a disposable Linux guest"
grep -qw device-mapper /proc/misc || skip "device mapper unavailable"
[[ -c /dev/mapper/control && -c /dev/loop-control ]] || skip "device mapper or loops unavailable"
for tool in dmsetup losetup mkfs.btrfs mkfs.xfs btrfs unshare timeout; do
   command -v "$tool" >/dev/null || skip "missing $tool"
done
marker=/run/prodigy-disposable-linux
if [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" == apple-container ]]; then
   [[ "${PRODIGY_DEV_APPLE_CONTAINER_ID:-}" == "$(uname -n)" && "$(readlink /proc/1/exe)" == /.cz-init ]] ||
      skip "requires the launcher-verified Apple Container"
else
   [[ -f "$marker" && ! -L "$marker" && "$(stat -c %u "$marker")" == 0 &&
      "$(cat "$marker")" == prodigy-disposable-linux-v1 ]] &&
      (( (8#$(stat -c %a "$marker") & 022) == 0 )) || skip "requires the disposable Linux marker"
fi
dmsetup version >/dev/null || skip "device mapper unavailable"
losetup --find >/dev/null || skip "no free loop device"

fixture()
{
   set -euo pipefail
   [[ ! /proc/self/ns/mnt -ef /proc/1/ns/mnt && ! /proc/self/ns/net -ef /proc/1/ns/net ]]
   echo "HUNG_DISK guest=$(readlink /proc/1/ns/net) isolated=$(readlink /proc/self/ns/net)"
   work=$(mktemp -d /tmp/prodigy-disk.XXXXXXXX)
   loops=() maps=() probes=()
   suspended=0
   cleanup()
   {
      local status=$? item
      trap - EXIT INT TERM HUP
      set +e
      if (( suspended )); then dmsetup resume "${maps[0]}" || status=1; fi
      if [[ -n "${child:-}" ]]; then prodigy_test_signal TERM "$child" 2>/dev/null; wait "$child"; fi
      for item in "$work"/probe-{a,b}; do
         if mountpoint -q "$item"; then umount "$item" || status=1; fi
      done
      for item in "${probes[@]}"; do losetup -d "$item" || status=1; done
      for item in "$work"/{mount,a,b,c}; do
         if mountpoint -q "$item"; then umount -R "$item" || status=1; fi
      done
      for item in "${maps[@]}"; do dmsetup remove --retry "$item" || status=1; done
      for item in "${loops[@]}"; do losetup -d "$item" || status=1; done
      rm -f -- "$work"/{fixture.btrfs,a.xfs,b.xfs,c.xfs} || status=1
      rmdir "$work"/{mount,a,b,c,probe-a,probe-b} "$work" || status=1
      exit "$status"
   }
   trap cleanup EXIT
   trap 'exit 1' INT TERM HUP
   mkdir "$work"/{mount,a,b,c,probe-a,probe-b}
   truncate -s 1G "$work/fixture.btrfs"
   mkfs.btrfs -q "$work/fixture.btrfs"
   mount -o loop "$work/fixture.btrfs" "$work/mount"
   for disk in a b c; do
      truncate -s 1G "$work/$disk.xfs"
      loop=$(losetup --find --show "$work/$disk.xfs")
      loops+=("$loop")
      name="${work##*/}-$disk"
      dmsetup create "$name" --noudevsync --table "0 $(blockdev --getsz "$loop") linear $loop 0"
      maps+=("$name")
      dmsetup mknodes "$name"
      mkfs.xfs -q "/dev/mapper/$name"
      mount "/dev/mapper/$name" "$work/$disk"
   done

   suspend_map() { suspended=1; dmsetup suspend --nolockfs --noflush "${maps[0]}"; }
   resume_map() { dmsetup resume "${maps[0]}"; suspended=0; }

   # The first request comes from the worker between fallocate and fsync.
   # Descriptors 8 and 9 carry the acknowledgements and requests separately
   # from normal test output. EOF or a missed deadline also resumes the disk.
   coproc UNIT {
      export PRODIGY_TEST_BTRFS_CONTAINERS_ROOT="$work/mount" PRODIGY_TEST_ONLY=hung-disk
      exec "$1" 8<&0 9>&1 1>&2
   }
   child=$UNIT_PID
   for action in suspend resume suspend resume; do
      read -r -t 85 command <&"${UNIT[0]}"
      [[ "$command" == "$action" ]]
      "${action}_map"
      printf . >&"${UNIT[1]}"
   done
   status=0
   wait "$child" || status=$?
   child=
   (( status == 0 )) || return 1

   # Probe the kernel's cross-filesystem Btrfs mount lock separately. It is
   # an observation, not an exemption from the grant and Ring assertions.
   for disk in a b; do
      truncate -s 256M "$work/$disk/probe"
      mkfs.btrfs -q "$work/$disk/probe"
      probe=$(losetup --find --show --direct-io=on "$work/$disk/probe")
      probes+=("$probe")
   done
   suspend_map
   mount "${probes[0]}" "$work/probe-a" & first=$!
   sleep 1
   mount "${probes[1]}" "$work/probe-b" & second=$!
   sleep 3
   echo "HUNG_DISK mountA=$(kill -0 "$first" 2>/dev/null && echo pending || echo ready) mountB=$(kill -0 "$second" 2>/dev/null && echo pending || echo ready)"
   resume_map
   wait "$first"
   wait "$second"
}
export -f fixture prodigy_test_signal
exec timeout -k 20s 270s unshare --mount --net --propagation private -- bash -c 'fixture "$1"' bash "$1"
