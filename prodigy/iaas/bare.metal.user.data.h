#pragma once

#include <types/types.containers.h>

// A bare metal server's image fills its first disk with the system, which
// needs little of it. This frees the rest for the volume that Prodigy's
// installer lays over all disks (prodigyAppendBareMetalStorageCommand).
//
// ext4 shrinks only while unmounted, so on its very first start the server
// restarts once more. systemd's own last step of a shutdown, after everything
// is unmounted, is to enter /run/initramfs and run its /shutdown: there the
// system shrinks. This runs once, before SSH starts, and only on a server
// whose system disk is as fast as the disks that databases will use. Whatever
// fails leaves the system as it was, and the installer uses the other disks.
constexpr static char prodigyBareMetalSystemDiskScript[] = R"SH(#!/bin/sh
state=/var/lib/prodigy-system-disk
[ ! -e "$state" ] || exit 0
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
pivot=/run/initramfs
keep() {
  rm -f "$pivot/shutdown"
  echo "The system keeps its whole disk: $1" >"$state"
  exit 0
}
part=$(findmnt -nro SOURCE /)
name=${part##*/}
[ "$(findmnt -nro FSTYPE /)" = ext4 ] && [ -r "/sys/class/block/$name/partition" ] || keep 'it is not on an ext4 partition'
disk=$(readlink -f "/sys/class/block/$name")
disk=${disk%/*}
disk=${disk##*/}
number=$(cat "/sys/class/block/$name/partition")
start=$(cat "/sys/class/block/$name/start")
[ "$(cat "/sys/class/block/$name/size")" -ge 234881024 ] || keep 'its partition is smaller than 112 GiB'
for other in "/sys/class/block/$disk/$disk"*/start; do
  [ "$(cat "$other")" -le "$start" ] || keep 'another partition follows it'
done
set -- $(stat -f -c '%b %f %S' /)
[ "$((($1 - $2) * $3 / 1073741824))" -lt 24 ] || keep 'it holds 24 GiB or more'
speed() {
  case $1 in
    nvme*) echo 2 ;;
    *) if [ "$(cat "/sys/block/$1/queue/rotational")" = 1 ]; then echo 0; else echo 1; fi ;;
  esac
}
for other in /sys/block/*; do
  other=${other##*/}
  case $other in loop*|ram*|zram*|sr*|fd*|md*|dm-*) continue ;; esac
  [ "$(cat "/sys/block/$other/removable")" = 0 ] && [ "$(cat "/sys/block/$other/size")" -ge 67108864 ] || continue
  [ "$(speed "$other")" -le "$(speed "$disk")" ] || keep "databases use the faster $other"
done
last=/usr/lib/systemd/systemd-shutdown
tools='cat e2fsck mount resize2fs sfdisk sleep sync umount'
files="/bin/sh $last"
for tool in $tools; do
  files="$files $(command -v "$tool")" || keep "$tool is missing"
done
mount -o remount,exec /run && mkdir -p "$pivot/etc" || keep 'cannot prepare its restart'
for file in $files $(ldd $files | grep -o '/[^ ]*\.so[^ ]*' | sort -u); do
  mkdir -p "$pivot${file%/*}" && cp -L "$file" "$pivot$file" || keep "cannot copy $file"
done
chroot "$pivot" /bin/sh -c "for tool in $tools; do \$tool --version; [ \$? -lt 126 ] || exit 1; done" >/dev/null 2>&1 </dev/null ||
  keep 'its tools do not run on their own'
: >"$pivot/etc/initrd-release"
{
  echo '#!/bin/sh'
  echo "part=$part disk=/dev/$disk number=$number state=$state last=$last"
  cat <<'END'
# The last program of this start, as process 1. The kernel would panic if it
# ended: restart then.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
echo 10 >/proc/sys/kernel/panic
# systemd leaves a hardware watchdog running, which must not cut into this.
[ ! -c /dev/watchdog0 ] || echo V >/dev/watchdog0
shrink() {
  e2fsck -fy "$part"
  [ $? -lt 4 ] && resize2fs "$part" 49148M && sync &&
    echo 'size=48GiB' | sfdisk --no-reread --no-tell-kernel -N "$number" "$disk"
}
# Others use names like /log here.
log=/prodigy-system-disk.log
for try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if umount -R /oldroot; then
    outcome='The system keeps its whole disk: it could not shrink'
    if shrink >"$log" 2>&1; then outcome='The system has 48 GiB of its disk'; fi
    mount "$part" /oldroot && { echo "$outcome"; cat "$log"; } >"/oldroot$state"
    umount /oldroot
    break
  fi
  sleep 1
done
sync
exec "$last" "$@"
END
} >"$pivot/shutdown" && chmod 0755 "$pivot/shutdown" || keep 'cannot prepare its restart'
echo 'The system keeps its whole disk: the restart that shrinks it did not finish' >"$state"
sync
systemctl start --no-block --job-mode=replace-irreversibly reboot.target || keep 'cannot restart'
sleep 900
keep 'it did not restart'
)SH";

// cloud-init first reads the configuration, then runs the disk script before
// anything grows the system, and runs `bootstrapScript` once the server is up.
static inline void prodigyBuildBareMetalUserData(const String& bootstrapScript, String& userData)
{
  userData.assign("Content-Type: multipart/mixed; boundary=\"=prodigy=\"\n"
                  "MIME-Version: 1.0\n\n"
                  "--=prodigy=\n"
                  "Content-Type: text/cloud-config\n\n"
                  "#cloud-config\n"
                  "growpart: {mode: 'off'}\n"
                  "resize_rootfs: false\n"
                  "--=prodigy=\n"
                  "Content-Type: text/cloud-boothook\n\n"_ctv);
  userData.append(prodigyBareMetalSystemDiskScript);
  if (bootstrapScript.size() > 0)
  {
    userData.append("--=prodigy=\n"
                    "Content-Type: text/x-shellscript\n\n"_ctv);
    userData.append(bootstrapScript);
    userData.append("\n"_ctv);
  }
  userData.append("--=prodigy=--\n"_ctv);
}
