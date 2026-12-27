#!/usr/bin/env bash
# Runs the installer's own bare metal disk preparation (remote.bootstrap.h)
# against loop devices: what it formats, what it refuses, and what a second or
# interrupted run does. It works in a private mount namespace.
# Privileged: only as root on a disposable Linux guest or sacrificial host.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
if [[ "$(uname -s)" != Linux || "${EUID}" -ne 0 ]] || ! command -v mkfs.btrfs >/dev/null || ! command -v mkfs.xfs >/dev/null ||
   ! command -v sfdisk >/dev/null ||
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" != apple-container && "$(cat "${marker}" 2>/dev/null)" != prodigy-disposable-linux-v1 ]]
then
   echo "SKIP: the bare metal disk fixture needs root inside a disposable Linux boundary"
   exit 77
fi
[[ "${1:-}" == inside ]] || exec unshare --mount --propagation private -- bash "${BASH_SOURCE[0]}" inside

script="$(sed -n '/void prodigyAppendBareMetalStorageCommand(/,/)SH"_ctv/p' "${here}/../../remote.bootstrap.h" | sed '1,/R"SH(/d;/^)SH"/d')"
[[ "${script}" == *'sfdisk --quiet'* ]] || { echo "FAIL extract" >&2; exit 1; }
work="$(mktemp -d)"
failed=0

# The preparation sees the test's loop devices as this server's only disks.
# This kernel may not read partition tables, and there may be no udev.
lsblk()
{
   local argument device="" options=()
   for argument in "$@"; do if [[ "${argument}" == /dev/* ]]; then device="${argument}"; else options+=("${argument}"); fi; done
   # Without a name lsblk would list the machine's own disks.
   [[ "${device:-${disks}}" == *[!\ ]* ]] || return 1
   command lsblk "${options[@]}" ${device:-${disks}} | sed 's/ loop / disk /;s/ loop$/ disk/'
}
systemctl() { :; }
udevadm() { local device; for device in ${disks}; do partx --update "${device}" 2>/dev/null; done; return 0; }
export -f lsblk systemctl udevadm

check() { if eval "$2"; then echo "PASS bare_metal_disk_$1"; else echo "FAIL bare_metal_disk_$1"; failed=1; tail -n 5 "${work}/out"; fi; }
disk() { truncate -s "$2" "${work}/$1.img" && losetup --find --partscan --show "${work}/$1.img"; }
only_loop() { local device; for device in "$@"; do [[ "${device}" == /dev/loop* && -b "${device}" ]] || { echo "FAIL loop device" >&2; exit 1; }; done; }
prepare() { bash -c "set -eu; ${1:-${script}}" >"${work}/out" 2>&1; echo $?; }
blank() { [[ -z "$(wipefs --no-act "$1")" ]]; }
start() { dd if="$1" bs=1M count=64 status=none | md5sum; }
kind() { stat -f -c %T "$1"; }
mebibytes() { echo $(($(blockdev --getsize64 "$1") / 1048576)); }

mkdir -p /containers "${work}/mnt" "${work}/system"
mount --bind "${work}/mnt" /mnt
system="$(disk system 100G)"
only_loop "${system}"
printf 'label: gpt\nsize=512MiB,type=uefi\ntype=linux\n' | sfdisk --quiet "${system}"
partx --add "${system}" 2>/dev/null
mkfs.ext4 -q "${system}p2"
mount "${system}p2" "${work}/system"
before="$(start "${system}")"

# Each case gets the system disk above and its own others.
begin()
{
   printf 'LABEL=root / ext4 defaults 0 1' >"${work}/fstab"
   mount --bind "${work}/fstab" /etc/fstab
   export disks="${system}"
   local size index=0
   others=()
   for size in "$@"; do others+=("$(disk "other${index}" "${size}")"); index=$((index + 1)); done
   [[ $# -eq 0 ]] || only_loop "${others[@]}"
   disks="${system} ${others[*]:-}"
}
end()
{
   umount /containers /mnt/prodigy-data 2>/dev/null
   umount /etc/fstab
   [[ ${#others[@]} -eq 0 ]] || losetup --detach "${others[@]}"
   rm -f "${work}"/other*.img
}

begin 447G
check prepares_an_empty_disk '[[ $(prepare) = 0 && $(kind /containers) = btrfs && $(kind /mnt/prodigy-data) = xfs ]]'
check ties_both_mounts_to_prodigy '[[ $(grep -c x-systemd.required-by=prodigy.service /etc/fstab) = 2 && $(head -n 1 /etc/fstab) = "LABEL=root / ext4 defaults 0 1" ]]'
touch /containers/keep /mnt/prodigy-data/keep
check runs_again_without_a_change '[[ $(prepare) = 0 && -f /containers/keep && -f /mnt/prodigy-data/keep ]]'
umount /containers /mnt/prodigy-data
check mounts_what_it_prepared_before '[[ $(prepare) = 0 && -f /containers/keep && -f /mnt/prodigy-data/keep && $(wc -l </etc/fstab) = 3 ]]'
end

begin 100G
cut="${script/'prodigy_format "$prodigy_root" btrfs prodigy-containers'/exit 9}"
check is_interrupted_between_formats '[[ $(prepare "${cut}") = 9 ]] && blank "${others[0]}p2"'
uuid="$(blkid -p -s UUID -o value "${others[0]}p1")"
check continues_after_an_interruption '[[ $(prepare) = 0 && $(kind /containers) = btrfs && $(blkid -p -s UUID -o value "${others[0]}p1") = "${uuid}" ]]'
check keeps_32_gib_for_images '(( $(mebibytes "${others[0]}p2") >= 32768 && $(mebibytes "${others[0]}p2") <= 32770 ))'
end

begin 80G 2T
echo 'label: gpt' | sfdisk --quiet "${others[1]}"
check takes_the_largest_disk '[[ $(prepare) = 0 && $(findmnt -no SOURCE /containers) = "${others[1]}p2" ]] && blank "${others[0]}"'
check keeps_128_gib_for_images '(( $(mebibytes "${others[1]}p2") >= 131072 && $(mebibytes "${others[1]}p2") <= 131074 ))'
end

for content in 'mkfs.xfs -q' 'echo size=10GiB | sfdisk --quiet --label gpt'
do
   begin 447G
   eval "${content} ${others[0]}"
   saved="$(start "${others[0]}")"
   check refuses_a_disk_with_content '[[ $(prepare) = 1 && $(start "${others[0]}") = "${saved}" ]] && grep -q "found no empty disk" "${work}/out"'
   end
done

begin
check refuses_a_server_with_one_disk '[[ $(prepare) = 1 ]]'
end

begin 100G 100G
for device in "${others[@]}"
do
   printf 'size=60GiB,name="prodigy-data"\nname="prodigy-containers"\n' | sfdisk --quiet --label gpt "${device}"
   partx --add "${device}" 2>/dev/null
done
check refuses_two_prepared_disks '[[ $(prepare) = 1 ]] && blank "${others[0]}p1" && blank "${others[1]}p1" && grep -q "not unique" "${work}/out"'
end

begin 100G 100G
mkfs.btrfs -q "${others[1]}"
mount "${others[1]}" /containers
check leaves_an_existing_btrfs_store_alone '[[ $(prepare) = 0 ]] && blank "${others[0]}"'
end

check never_touches_the_system_disk '[[ $(start "${system}") = "${before}" ]]'
umount "${work}/system"
losetup --detach "${system}"
umount /mnt
rm -rf --one-file-system "${work}"
exit "${failed}"
