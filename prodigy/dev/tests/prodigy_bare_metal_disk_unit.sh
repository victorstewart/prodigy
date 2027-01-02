#!/usr/bin/env bash
# Runs the script that shrinks a bare metal server's system on its first start
# (iaas/bare.metal.user.data.h), and the program it leaves for the end of the
# shutdown, on a disk image in a plain file. It needs no privileges, attaches
# no device and mounts nothing: what would touch the machine is a stand-in.
# It cannot show that a real systemd hands over to that program. Also checks
# how the installer divides disks (remote.bootstrap.h).
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH="${PATH}:/usr/sbin:/sbin"
for command in chroot debugfs e2fsck ldd mkfs.ext4 resize2fs sfdisk truncate unshare
do
   command -v "${command}" >/dev/null || { echo "SKIP: ${command} is missing"; exit 77; }
done
if [[ "${1:-}" != inside ]]
then
   unshare --user --map-root-user true 2>/dev/null || { echo "SKIP: no user namespaces here"; exit 77; }
   exec unshare --user --map-root-user -- bash "${BASH_SOURCE[0]}" inside
fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
failed=0
pivot="${work}/run/initramfs"
# A stand-in for one partition: e2fsprogs reads "file?offset=bytes".
start=1052672
part="/dev/vdt?offset=$((start * 512))"
sed '1,/R"SH(/{s/.*R"SH(//;t;d}' "${here}/../../iaas/bare.metal.user.data.h" | sed '/^)SH"/,$d' |
   sed -e "s|/sys/\(class/\)\{0,1\}block/|${work}&|g" -e "s|^export PATH=|&${work}/bin:|" -e "s|^state=.*|state=${work}/state|" \
      -e "s|^pivot=.*|pivot=${pivot}|" -e "s|^last=.*|last=${work}/bin/last|" >"${work}/script"
[[ "$(tail -n 1 "${work}/script")" == "keep 'it did not restart'" ]] || { echo "FAIL extract" >&2; exit 1; }
check() { if eval "$2"; then echo "PASS bare_metal_system_disk_$1"; else echo "FAIL bare_metal_system_disk_$1"; failed=1; tail -n 12 "${work}/state" "${work}/out"; fi; }

mkdir -p "${work}/bin" "${work}/dev" "${work}/files"
stub() { printf '#!/bin/sh\n%s\n' "$2" >"${work}/bin/$1"; chmod 0755 "${work}/bin/$1"; }
stub findmnt "case \$2 in SOURCE) echo '${part}' ;; *) cat '${work}/type' ;; esac"
stub stat "cat '${work}/usage'"
stub systemctl "echo \"\$*\" >'${work}/restart'; cat '${work}/refusal' 2>/dev/null && exit 1; exit 0"
# The restart ends the script while it waits.
stub sleep "[ \"\$1\" != 900 ] || [ -e '${work}/stays' ] || kill \$PPID"
stub mount 'case $1 in -o) ;; *) echo "mounts $1" ;; esac'
stub umount '[ ! -e /busy ]'
# resize2fs also cuts a plain file to the file system's size, unlike a disk.
stub sync '[ ! -e /truncate ] || /truncate -s 447G /dev/vdt'
stub last 'echo "ends with $*"'
seq 200000 >"${work}/files/kept"

block() { mkdir -p "${work}/sys/devices/$1/queue"; echo "$2" >"${work}/sys/devices/$1/queue/rotational"; echo 0 >"${work}/sys/devices/$1/removable"; echo $((447 * 2097152)) >"${work}/sys/devices/$1/size"
          ln -s "../devices/$1" "${work}/sys/block/$1"; ln -s "../../devices/$1" "${work}/sys/class/block/$1"; }
partition() { local path="${work}/sys/devices/vdt/$1"; mkdir -p "${path}"; echo "$2" >"${path}/partition"; echo "$3" >"${path}/start"; echo "$4" >"${path}/size"; ln -s "../../devices/vdt/$1" "${work}/sys/class/block/$1"; }

# Another case: a 447 GiB disk with the system on its last partition.
begin()
{
   rm -rf "${work:?}"/{sys,run,state,restart,refusal,stays,out,dev/vdt}
   # The real one has a directory /log.
   mkdir -p "${work}/sys/block" "${work}/sys/class/block" "${work}/run" "${pivot}/log"
   echo ext4 >"${work}/type"; echo '100000000 99000000 4096' >"${work}/usage"
   block vdt 0; block vdu 0
   truncate -s 447G "${work}/dev/vdt"
   printf 'label: %s\nsize=%s\ntype=linux\n' "${1:-gpt}" 513MiB | sfdisk --quiet "${work}/dev/vdt"
   size="$(sectors)"
   partition 'vdt1' 1 2048 $((start - 2048)); partition "${part##*/}" 2 "${start}" "${size}"
   mkfs.ext4 -q -d "${work}/files" -E "offset=$((start * 512))" "${work}/dev/vdt" $((size / 8)) 2>/dev/null
}
first_start() { { sh "${work}/script" >"${work}/out" 2>&1; } 2>/dev/null; }
shutdown()
{
   mkdir -p "${pivot}/dev" "${pivot}/proc/sys/kernel" "${pivot}/oldroot${work}"
   : >"${pivot}/proc/mounts"
   ln "${work}/dev/vdt" "${pivot}/dev/vdt"
   cp -L "$(command -v truncate)" "${pivot}/truncate"
   chroot "${pivot}" /shutdown reboot --timeout 90s >>"${work}/out" 2>&1
   cp "${pivot}/oldroot${work}/state" "${work}/state" 2>/dev/null
}
sectors() { sfdisk --dump "${work}/dev/vdt" | sed -n 's/.*vdt2 .*size= *\([0-9]*\),.*/\1/p'; }
whole() { e2fsck -fn "${work}/dev/vdt?offset=$((start * 512))" >/dev/null 2>&1 && debugfs -R 'cat /kept' "${work}/dev/vdt?offset=$((start * 512))" 2>/dev/null | cmp -s - "${work}/files/kept"; }
# Read the superblock through the same offset-aware interface as the file check.
blocks() { LC_ALL=C debugfs -R stats "${work}/dev/vdt?offset=$((start * 512))" 2>/dev/null | sed -n 's/^Block count: *//p'; }
unchanged() { [[ "$(sectors)" == "${size}" ]] && whole; }
kept() { grep -q "^The system keeps its whole disk: .*$1" "${work}/state" && [[ ! -e "${work}/restart" && ! -e "${pivot}/shutdown" ]] && unchanged; }

for label in gpt dos
do
   begin "${label}"
   first_start
   check "${label}_asks_for_one_restart" '[[ "$(cat "${work}/restart")" == *reboot.target ]] && unchanged'
   shutdown
   check "${label}_shrinks_to_48_gib" '[[ "$(sectors)" == 100663296 && "$(blocks)" == 12581888 ]] && whole'
   check "${label}_reports_and_ends_the_shutdown" 'grep -q "^The system has 48 GiB" "${work}/state" && grep -q "^ends with reboot --timeout 90s" "${work}/out"'
   rm "${work}/restart"
   first_start
   check "${label}_runs_once" '[[ ! -e "${work}/restart" ]]'
done

begin; first_start; : >"${pivot}/busy"; shutdown
check leaves_a_busy_system_alone 'unchanged && grep -q "did not finish" "${work}/state" && grep -q "^ends with reboot" "${work}/out"'
for tool in e2fsck resize2fs
do
   begin; first_start
   printf '#!/bin/sh\nexit 8\n' >"${pivot}$(PATH=/usr/sbin:/usr/bin:/sbin:/bin command -v "${tool}")"
   shutdown
   check "keeps_the_partition_when_${tool}_fails" 'unchanged && grep -q "could not shrink" "${work}/state" && grep -q "^ends with reboot" "${work}/out"'
done

begin; echo btrfs >"${work}/type"; first_start
check needs_ext4 'kept "not on an ext4 partition"'
begin; echo 234881023 >"${work}/sys/class/block/${part##*/}/size"; first_start
check needs_112_gib 'kept "smaller than 112 GiB"'
begin; partition vdt3 3 $((start + size)) 2048; first_start
check needs_to_be_the_last_partition 'kept "another partition follows"'
begin; echo '100000000 90000000 4096' >"${work}/usage"; first_start
check needs_a_nearly_empty_system 'kept "24 GiB or more"'
begin; block nvme0n1 0; first_start
check leaves_a_slower_system_disk 'kept "faster nvme0n1"'
begin; block vdv 1; block sr0 1; first_start
check ignores_slower_disks '[[ -e "${work}/restart" ]]'
begin; echo refused >"${work}/refusal"; first_start; rm -f "${work}/restart"
check starts_normally_when_a_restart_is_refused 'kept "cannot restart"'
begin; : >"${work}/stays"; first_start; rm -f "${work}/restart"
check starts_normally_when_the_restart_does_not_come 'kept "did not restart"'

# The first free sector, aligned to 1 MiB, and the GiB behind the system.
{ sed -n '/^  prodigy_free_space() {/,/^  }/p' "${here}/../../remote.bootstrap.h"; echo 'blockdev() { echo 512; }; prodigy_system_disk=$1; prodigy_free_space'; } >"${work}/free"
free() { rm -f "${work}/disk"; truncate -s "$2" "${work}/disk"; printf "$3" | sfdisk --quiet "${work}/disk"; if [[ "$(sh "${work}/free" "${work}/disk" 2>&1 | tee "${work}/out")" == "$4" ]]; then echo "PASS bare_metal_free_$1"; else echo "FAIL bare_metal_free_$1"; cat "${work}/out"; failed=1; fi; }
free finds_the_space_behind_the_system 447G 'label: gpt\nsize=513MiB\nsize=48GiB\n' '101715968 398'
free finds_no_space_on_a_full_disk 100G 'label: gpt\nsize=513MiB\nsize=+\n' '0 0'
free works_on_an_mbr_disk 100G 'label: dos\nsize=48GiB\n' '100665344 51'
# "disk speed extents" in, "volume stripes extents disks" out; 32 MiB each.
{ sed -n '/^  prodigy_layout() {/,/^  }/p' "${here}/../../remote.bootstrap.h"; echo prodigy_layout; } >"${work}/layout"
layout() { : >"${work}/state"; if [[ "$(printf '%b' "$2" | sh "${work}/layout" 2>&1 | tee "${work}/out")" == "$3" ]]; then echo "PASS bare_metal_layout_$1"; else echo "FAIL bare_metal_layout_$1"; cat "${work}/out"; failed=1; fi; }
layout levels_two_equal_disks 'a2 1 27072\nb 1 28607\n' $'containers 1 4095 a2:0-1279 b:0-2814\ndata 2 51584 a2 b'
layout uses_one_disk 'b 1 28607\n' $'containers 1 2860 b:0-2859\ndata 1 25747 b'
layout keeps_32_gib_for_images 'a2 1 1023\nb 1 1023\n' $'containers 1 1024 a2:0-511 b:0-511\ndata 2 1022 a2 b'
layout stripes_unequal_disks_as_wide_as_it_can 'a 1 20000\nb 1 30000\nc 1 60000\n' $'containers 1 4096 c:0-4095\ndata 3 60000 a b c\ndata 2 20000 b c\ndata 1 25904 c'
layout keeps_images_off_the_fastest_disks 'b 1 14000\nn0 2 47000\nn1 2 47000\n' $'containers 1 4096 b:0-4095\ndata 2 94000 n0 n1'
layout ignores_a_slow_disk_without_room 'b 1 1023\nn0 2 47000\n' $'containers 1 4096 n0:0-4095\ndata 1 42904 n0'
exit "${failed}"
