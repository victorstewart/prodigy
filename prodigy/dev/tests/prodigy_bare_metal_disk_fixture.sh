#!/usr/bin/env bash
# Runs the installer's own bare metal storage preparation (remote.bootstrap.h)
# against loop devices: which disks it joins, how it divides them, what it
# refuses, and what a second or interrupted run does. It works in a private
# mount namespace.
# Privileged: only as root on a disposable Linux guest or sacrificial host
# with device-mapper and without a volume group called "prodigy".
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
missing=0
for command in blkid losetup lvcreate mkfs.btrfs mkfs.ext4 mkfs.xfs partx resize2fs sfdisk; do command -v "${command}" >/dev/null || missing=1; done
if [[ "$(uname -s)" != Linux || "${EUID}" -ne 0 || "${missing}" -ne 0 ]] || ! grep -q device-mapper /proc/misc ||
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" != apple-container && "$(cat "${marker}" 2>/dev/null)" != prodigy-disposable-linux-v1 ]] ||
   vgs prodigy >/dev/null 2>&1
then
   echo "SKIP: the bare metal disk fixture needs root, LVM and device-mapper inside a disposable Linux boundary"
   exit 77
fi
[[ "${1:-}" == inside ]] || exec unshare --mount --propagation private -- bash "${BASH_SOURCE[0]}" inside

script="$(sed -n '/void prodigyAppendBareMetalStorageCommand(/,/)SH"_ctv/p' "${here}/../../remote.bootstrap.h" | sed '1,/R"SH(/d;/^)SH"/,$d')"
[[ "${script}" == *'vgcreate --yes'* ]] || { echo "FAIL extract" >&2; exit 1; }
work="$(mktemp -d)"
export work
failed=0

# The preparation sees the test's loop devices as this server's only disks,
# and the first one's last partition as its system. There may be no udev.
lsblk()
{
   local argument device="" options=()
   for argument in "$@"; do if [[ "${argument}" == /dev/* ]]; then device="${argument}"; else options+=("${argument}"); fi; done
   # Without a name lsblk would list the machine's own disks.
   [[ "${device:-${disks}}" == *[!\ ]* ]] || return 1
   command lsblk "${options[@]}" ${device:-${disks}} | sed 's/ loop / disk /;s/ loop$/ disk/;s/^loop$/disk/'
}
findmnt() { command findmnt "${@:1:$#-1}" "${work}/system"; }
systemctl() { :; }
udevadm() { :; }
export -f lsblk findmnt systemctl udevadm

check() { if eval "$2"; then echo "PASS bare_metal_disk_$1"; else echo "FAIL bare_metal_disk_$1"; failed=1; tail -n 8 "${work}/out"; fi; }
disk() { truncate -s "$2" "${work}/$1.img" && losetup --find --partscan --show "${work}/$1.img"; }
only_loop() { local device; for device in "$@"; do [[ "${device}" == /dev/loop* && -b "${device}" ]] || { echo "FAIL loop device" >&2; exit 1; }; done; }
prepare() { bash -c "set -eu; ${1:-${script}}" >"${work}/out" 2>&1; echo $?; }
blank() { [[ -z "$(wipefs --no-act "$1")" ]]; }
start() { dd if="$1" bs=1M count=64 status=none | md5sum; }
kind() { stat -f -c %T "$1"; }
gibibytes() { echo $(($(blockdev --getsize64 "$1") / 1073741824)); }
stripes() { lvs --noheadings --segments -o stripes prodigy/data | tr -d ' ' | paste -sd,; }
members() { pvs --noheadings -o pv_name --select vg_name=prodigy | tr -d ' ' | sort | paste -sd' '; }
prepared() { [[ $(prepare) = 0 && $(kind /containers) = btrfs && $(kind /mnt/prodigy-data) = xfs ]]; }

mkdir -p /containers "${work}/mnt" "${work}/system"
mount --bind "${work}/mnt" /mnt

# A case has a system disk of the first size, whose system takes the second
# or all of it, and empty disks of the other sizes.
begin()
{
   printf 'LABEL=root / ext4 defaults 0 1' >"${work}/fstab"
   mount --bind "${work}/fstab" /etc/fstab
   system="$(disk system "$1")"
   only_loop "${system}"
   printf 'label: gpt\nsize=512MiB,type=uefi\nsize=%s,type=linux\n' "$2" | sfdisk --quiet "${system}"
   partx --update "${system}"
   mkfs.ext4 -q "${system}p2"
   mount "${system}p2" "${work}/system"
   echo kept >"${work}/system/file"
   shift 2
   local size index=0
   others=()
   for size in "$@"; do others+=("$(disk "other${index}" "${size}")"); index=$((index + 1)); done
   [[ $# -eq 0 ]] || only_loop "${others[@]}"
   export disks="${system} ${others[*]:-}"
}
end()
{
   umount /containers /mnt/prodigy-data 2>/dev/null
   vgchange --activate n prodigy >/dev/null 2>&1
   umount "${work}/system" /etc/fstab
   local device
   for device in "${system}" "${others[@]}"; do partx --delete "${device}" 2>/dev/null; losetup --detach "${device}"; done
   rm -f "${work}"/*.img
}

begin 447G 48GiB 447G
check joins_the_system_disk_and_an_empty_disk 'prepared && [[ "$(members)" == "${system}p3 ${others[0]}" && "$(stripes)" == 2 ]]'
check gives_images_a_tenth_and_data_the_rest '(( $(gibibytes /dev/mapper/prodigy-containers) == 84 && $(gibibytes /dev/mapper/prodigy-data) >= 760 ))'
check ties_both_mounts_to_prodigy '[[ $(grep -c x-systemd.required-by=prodigy.service /etc/fstab) = 2 && $(head -n 1 /etc/fstab) = "LABEL=root / ext4 defaults 0 1" ]]'
check keeps_small_log_writes 'xfs_info /mnt/prodigy-data | grep -q "sunit=1 " && xfs_info /mnt/prodigy-data | grep -q "sunit=64 *swidth=128"'
touch /containers/keep /mnt/prodigy-data/keep
check runs_again_without_a_change '[[ $(prepare) = 0 && -f /containers/keep && -f /mnt/prodigy-data/keep ]]'
umount /containers /mnt/prodigy-data; vgchange --activate n prodigy >/dev/null 2>&1
check mounts_what_it_prepared_before '[[ $(prepare) = 0 && -f /containers/keep && -f /mnt/prodigy-data/keep && $(wc -l </etc/fstab) = 3 ]]'
check keeps_the_system '[[ "$(cat "${work}/system/file")" == kept && $(gibibytes "${system}p2") == 48 ]]'
end

begin 447G 4GiB 447G
check grows_a_small_system_to_48_gib 'prepared && [[ $(gibibytes "${system}p2") == 48 && "$(cat "${work}/system/file")" == kept && $(df --output=size -BG "${work}/system" | tail -n 1 | tr -dc 0-9) -ge 46 && "$(stripes)" == 2 ]]'
end

begin 447G + 447G
check leaves_a_system_that_fills_its_disk 'prepared && [[ "$(members)" == "${others[0]}" && "$(stripes)" == 1 && "$(cat "${work}/system/file")" == kept ]]'
end

begin 447G 48GiB
check uses_a_server_with_one_disk 'prepared && [[ "$(members)" == "${system}p3" ]]'
end

begin 100G + 100G 200G 300G
echo 'label: gpt' | sfdisk --quiet "${others[1]}"
check stripes_unequal_disks 'prepared && [[ "$(stripes)" == 3,2* ]]'
end

begin 100G + 100G 100G
for step in 'vgcreate --yes' 'vgchange --activate y' 'vgchange --addtag complete' 'prodigy_format data' 'prodigy_format containers' 'prodigy_mount data'
do
   cut="${script/"${step}"/exit 9; "${step}"}"
   check "is_interrupted_before_${step// /_}" '[[ "${cut}" != "${script}" && $(prepare "${cut}") != 0 ]]'
done
check continues_after_every_interruption 'prepared && [[ "$(stripes)" == 2 ]]'
end

for content in 'mkfs.xfs -q' 'echo size=10GiB | sfdisk --quiet --label gpt'
do
   begin 100G + 100G 200G
   eval "${content} ${others[1]}"
   saved="$(start "${others[1]}")"
   check leaves_a_disk_with_content 'prepared && [[ "$(members)" == "${others[0]}" && $(start "${others[1]}") == "${saved}" ]]'
   end
done

begin 100G + 40G
check refuses_a_server_with_too_little_space '[[ $(prepare) = 1 ]] && grep -q "less than 64 GiB" "${work}/out" && blank "${others[0]}"'
end

begin 100G + 100G 100G
mkfs.btrfs -q "${others[1]}"
mount "${others[1]}" /containers
check leaves_an_existing_btrfs_store_alone '[[ $(prepare) = 0 ]] && blank "${others[0]}"'
end

begin 100G + 100G 100G
prepare >/dev/null
umount /containers /mnt/prodigy-data; vgchange --activate n prodigy >/dev/null 2>&1; losetup --detach "${others[1]}"
check never_starts_without_a_disk '[[ $(prepare) != 0 ]] && ! mountpoint -q /containers'
others=("${others[0]}")
end

umount /mnt
rm -rf --one-file-system "${work}"
exit "${failed}"
