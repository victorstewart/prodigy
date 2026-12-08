#!/usr/bin/env bash
# prodigy_dev_accepted_fixed_file_sender_unit.sh builds named network
# namespaces with iproute2. Run from the caller's mount namespace, iproute2
# self-binds /run/netns there and leaves that mount behind after the
# namespaces are deleted. Run the sender test inside a private copy of this
# mount table whose /run/netns starts as a plain directory, and require that
# it is still not a mount point afterwards.
set -euo pipefail

sender_script="${1:-}"
transport_unit_bin="${2:-}"
if [[ -z "${sender_script}" || -z "${transport_unit_bin}" ]]
then
   echo "usage: $0 /path/to/prodigy_dev_accepted_fixed_file_sender_unit.sh /path/to/prodigy_transport_tls_unit"
   exit 64
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for a private mount namespace"
   exit 77
fi
for dep in unshare mountpoint umount ip
do
   if ! command -v "${dep}" >/dev/null 2>&1
   then
      echo "SKIP: missing dependency ${dep}"
      exit 77
   fi
done

if [[ "${PRODIGY_ACCEPTED_SENDER_ISOLATION_OUTER:-0}" != 1 ]]
then
   exec env PRODIGY_ACCEPTED_SENDER_ISOLATION_OUTER=1 \
      unshare --mount --propagation private -- bash "$0" "$@"
fi
if [[ "$(readlink /proc/self/ns/mnt)" == "$(readlink /proc/1/ns/mnt)" ]]
then
   echo "FAIL: host isolation probe is not in a private mount namespace"
   exit 1
fi

# Only this private copy of the mount table changes here.
mkdir -p /run/netns
for _attempt in 1 2 3 4
do
   mountpoint -q /run/netns || break
   umount -R /run/netns
done
if mountpoint -q /run/netns
then
   echo "SKIP: cannot start from an unmounted /run/netns"
   exit 77
fi

status=0
bash "${sender_script}" "${transport_unit_bin}" || status=$?
if [[ "${status}" -eq 77 ]]
then
   echo "SKIP: accepted fixed-file sender test skipped"
   exit 77
fi

failures=0
if [[ "${status}" -ne 0 ]]
then
   echo "FAIL: accepted_fixed_file_sender_passes_in_private_namespaces (status=${status})"
   failures=$((failures + 1))
fi
if mountpoint -q /run/netns
then
   echo "FAIL: accepted_fixed_file_sender_leaves_caller_run_netns_unmounted"
   failures=$((failures + 1))
else
   echo "PASS: accepted_fixed_file_sender_leaves_caller_run_netns_unmounted"
fi
if compgen -G "/run/netns/prodigy-dev-accepted-sender-*" >/dev/null
then
   echo "FAIL: accepted_fixed_file_sender_leaves_no_named_namespace_files"
   failures=$((failures + 1))
else
   echo "PASS: accepted_fixed_file_sender_leaves_no_named_namespace_files"
fi
[[ "${failures}" -eq 0 ]]
