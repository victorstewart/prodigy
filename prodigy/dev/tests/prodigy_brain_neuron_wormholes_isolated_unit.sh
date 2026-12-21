#!/usr/bin/env bash
# The Neuron wormhole checks in prodigy_brain_replication_credentials_unit drive
# the real Switchboard openWormhole path, which attaches the XDP balancer to the
# boundary netdev. Run them only in a private network and mount namespace with a
# private bpffs, against a dummy boundary this runner creates there.
set -euo pipefail

unit="${1:-}"
if [[ -z "${unit}" || ! -x "${unit}" ]]
then
   echo "usage: $0 /path/to/prodigy_brain_replication_credentials_unit" >&2
   exit 2
fi

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: neuron wormhole isolation requires root"
   exit 77
fi

if [[ "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" != 1 ]]
then
   echo "SKIP: neuron wormhole checks attach XDP; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated Linux guest"
   exit 77
fi

for command in find findmnt ip mount readlink umount unshare
do
   if ! command -v "${command}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${command}"
      exit 77
   fi
done

if [[ "${PRODIGY_NEURON_WORMHOLES_UNIT_ISOLATED:-0}" != 1 ]]
then
   exec env \
      PRODIGY_NEURON_WORMHOLES_UNIT_ISOLATED=1 \
      PRODIGY_NEURON_WORMHOLES_UNIT_PARENT_NETNS="$(readlink /proc/self/ns/net)" \
      PRODIGY_NEURON_WORMHOLES_UNIT_PARENT_MNTNS="$(readlink /proc/self/ns/mnt)" \
      PRODIGY_NEURON_WORMHOLES_UNIT_PARENT_BPFFS="$(findmnt -n -o MAJ:MIN --target /sys/fs/bpf)" \
      unshare --mount --net --propagation private -- bash "$0" "${unit}"
fi

if [[ "$(readlink /proc/self/ns/net)" == "${PRODIGY_NEURON_WORMHOLES_UNIT_PARENT_NETNS:-}" ||
      "$(readlink /proc/self/ns/net)" == "$(readlink /proc/1/ns/net)" ||
      "$(readlink /proc/self/ns/mnt)" == "${PRODIGY_NEURON_WORMHOLES_UNIT_PARENT_MNTNS:-}" ]]
then
   echo "FAIL: neuron wormhole namespace isolation was not established" >&2
   exit 1
fi

mount -t bpf bpf /sys/fs/bpf
boundary=pwormb0
cleanup()
{
   ip link delete "${boundary}" >/dev/null 2>&1 || true
   umount /sys/fs/bpf >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ "$(findmnt -n -o MAJ:MIN --target /sys/fs/bpf)" == "${PRODIGY_NEURON_WORMHOLES_UNIT_PARENT_BPFFS:-}" ]]
then
   echo "FAIL: neuron wormhole checks did not receive a private bpffs" >&2
   exit 1
fi
if [[ -n "$(find /sys/fs/bpf -mindepth 1 -maxdepth 1 -print -quit)" ]]
then
   echo "FAIL: neuron wormhole private bpffs is not empty" >&2
   exit 1
fi

ip link set lo up
# The Apple Container kernel has no dummy device. A veth end serves as well:
# nothing here needs a carrier or a peer that answers.
ip link add "${boundary}" type dummy 2>/dev/null ||
   ip link add "${boundary}" type veth peer name "${boundary}p"
ip link set "${boundary}" mtu 1500
ip link set "${boundary}" up

SWITCHBOARD_NETDEV="${boundary}" PRODIGY_TEST_ONLY=neuron-wormholes "${unit}"
