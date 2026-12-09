#!/usr/bin/env bash
set -euo pipefail

# Source selection for a container that holds whitehole addresses. Every link,
# address and route is created inside a private network namespace that this
# script unshares; the host namespace is never a target.

unit="${1:-}"

if [[ -z "${unit}" || ! -x "${unit}" ]]
then
   echo "usage: $0 /path/to/prodigy_container_whitehole_source_unit" >&2
   exit 2
fi

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: container whitehole source unit requires root for a private network namespace"
   exit 77
fi

for command in ip readlink unshare
do
   if ! command -v "${command}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${command}"
      exit 77
   fi
done

if [[ "${PRODIGY_CONTAINER_WHITEHOLE_SOURCE_UNIT_ISOLATED:-0}" != 1 ]]
then
   exec env \
      PRODIGY_CONTAINER_WHITEHOLE_SOURCE_UNIT_ISOLATED=1 \
      PRODIGY_CONTAINER_WHITEHOLE_SOURCE_UNIT_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
      unshare --net -- bash "$0" "${unit}"
fi

if [[ "$(readlink /proc/self/ns/net)" == "${PRODIGY_CONTAINER_WHITEHOLE_SOURCE_UNIT_PARENT_NETNS:-}" ]]
then
   echo "FAIL: container whitehole source unit network namespace isolation was not established" >&2
   exit 1
fi

# Prodigy places each container behind a netkit pair; the peer end holds the
# container and whitehole addresses. The namespace dies with this process.
ip link set lo up
if ! ip link add pwhsrch0 type netkit mode l3 peer name pwhsrcp0 >/dev/null 2>&1
then
   echo "SKIP: kernel or iproute2 cannot create a netkit pair"
   exit 77
fi
ip link set pwhsrch0 up

"${unit}" pwhsrcp0
