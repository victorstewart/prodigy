#!/bin/sh
# Exercise the installer's decisions with partial and failed LVM replies.
# No devices, mounts or host LVM commands. Only the text filters are real.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
program=$(sed -n '/^  prodigy_system=$(findmnt /,/^  prodigy_format containers mkfs.btrfs /{s/mkfs\.xfs/mock_format/g;s/mkfs\.btrfs/mock_format/g;p;}' "$here/../../remote.bootstrap.h")
case $program in *'lvremove --yes'*'prodigy_format containers'*) ;; *) echo 'FAIL extract'; exit 1;; esac
filter_path=$PATH
check() (
   scenario=$1
   PATH=/dev/null
   export PATH
   awk() { PATH=$filter_path command awk "$@"; }
   grep() { PATH=$filter_path command grep "$@"; }
   head() { PATH=$filter_path command head "$@"; }
   tr() { PATH=$filter_path command tr "$@"; }
   prodigy_disk_failure() { echo refused; exit 1; }
   prodigy_parent() { echo disk; }
   prodigy_free_space() { echo '0 0'; }
   prodigy_speed() { echo 2; }
   findmnt() { case $* in *FSTYPE*) echo ext4;; *) echo system;; esac; }
   lsblk() { echo part; }
   blockdev() { echo 51539607552; }
   resize2fs() { echo changed; exit 2; }
   mock_format() { echo changed; exit 2; }
   operation() { if [ "$scenario" = resume ]; then echo "$1"; else echo changed; exit 2; fi; }
   vgchange() { case $* in *addtag*) operation complete;; esac; }
   lvremove() { operation remove; }
   created=
   lvcreate() { created=$3; operation "create $3"; }
   lvextend() { operation extend; }
   wipefs() { case $scenario in content|untagged) echo ext4;; esac; }
   vgs() {
      case $* in
         *vg_tags*) case $scenario in stripes|untagged|finished) echo complete;; esac; return 0;;
      esac
      echo prodigy
      case $scenario in groups) return 5;; duplicate) echo prodigy;; esac
   }
   lvs() {
      case $* in
         *lv_name*prodigy/*) [ -n "$created" ] && [ "${4##*/}" = "$created" ] || return 5; echo "$created";;
         *lv_tags*) case $scenario in finished|resume) echo formatted;; esac; return 0;;
         *stripes*) echo '  2'; [ "$scenario" != stripes ] || return 5;;
         *) echo data; echo containers; case $scenario in volumes) return 5;; unrelated) echo unrelated;; esac;;
      esac
   }
   pvs() { printf 'a 20000\nb 40000\n'; case $scenario in supply) return 5;; esac; }
   # End before mount handling. Reject even a failed mutation attempt.
   eval "$program"
)
failed=0
for scenario in groups duplicate volumes unrelated supply stripes content untagged; do
   status=0
   result=$(check "$scenario" 2>&1) || status=$?
   if [ "$status" = 1 ] && [ "$result" = refused ]; then
      echo "PASS bare_metal_inventory_$scenario"
   else
      echo "FAIL bare_metal_inventory_$scenario ($status: $result)"
      failed=1
   fi
done
status=0
result=$(check finished 2>&1) || status=$?
if [ "$status" = 0 ] && [ -z "$result" ]; then
   echo PASS bare_metal_inventory_formatted
else
   echo FAIL bare_metal_inventory_formatted
   failed=1
fi
status=0
result=$(check resume 2>&1) || status=$?
if [ "$status" = 0 ] && [ "$result" = "remove
create containers
create data
extend
complete" ]; then
   echo PASS bare_metal_inventory_unequal_segments
else
   echo "FAIL bare_metal_inventory_unequal_segments ($status: $result)"
   failed=1
fi
exit "$failed"
