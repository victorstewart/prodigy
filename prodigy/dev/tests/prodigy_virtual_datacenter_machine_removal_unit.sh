#!/usr/bin/env bash
set -euo pipefail

provider="${1:-}"
[[ -r "${provider}" ]] || {
   echo "usage: $0 /path/to/mothership.virtual.datacenter.provider.sh" >&2
   exit 2
}

tmpdir="$(mktemp -d)"
trap 'rm -rf -- "${tmpdir:?}"' EXIT

# Load only removal and repair helpers, without entering the dispatcher. Every command that
# would touch a kernel resource is a recording stand-in below.
awk '
   /^(repair_machines|publish_runtime|release_machine_mount|move_site_gateway_from|machine_identity_matches|remove_machine|serve_machine_removal|machine_bpffs_path|remove_datacenter_machine)\(\)$/ { found++; copying=1 }
   copying { print }
   copying && /^}$/ { finished++; copying=0 }
   END { exit(found == 9 && finished == 9 ? 0 : 1) }
' "${provider}" | sed 's/"${EUID}" -eq 0/0 -eq 0/' > "${tmpdir}/removal.sh"
source "${tmpdir}/removal.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

calls="${tmpdir}/calls"
broken="${tmpdir}/broken"
# Records a call; the call numbered in ${broken} fails.
call()
{
   printf '%s\n' "$*" >> "${calls}"
   [[ ! -s "${broken}" || "$(wc -l < "${calls}" | tr -d ' ')" -ne "$(<"${broken}")" ]]
}
ip()
{
   case "$*" in
      *" link show dev vp2") [[ -e "${tmpdir}/link" ]]; return ;;
      *" link show dev "*) fail "looked at another machine: $*" ;;
   esac
   call ip "$@" || return 1
   case "$*" in
      *" link del vp2") rm -f "${tmpdir}/link" ;;
      "-n pvd-m1-77 -4 route show default") printf 'default via %s.1 dev bond0 \n' "${machine_router4}" ;;
      "-n pvd-m1-77 -6 route show default") printf 'default via %s::1 dev bond0 metric 1024 pref medium\n' "${machine_router6}" ;;
   esac
}
btrfs()
{
   if [[ "$1 $2" == "subvolume list" ]]
   then
      call btrfs "$@" || return 1
      printf 'ID 256 gen 1 top level 5 path %s\n' machines/1 machines/1/store machines/2 machines/2/store machines/2/store/data machines/20/store
      return 0
   fi
   call btrfs "$@" || return 1
   [[ "$*" != "subvolume delete ${filesystem_root}/machines/2" ]] || rmdir "${filesystem_root}/machines/2"
}
mountpoint() { [[ -e "${tmpdir}/mounted$(printf '%s' "$2" | tr / _)" ]]; }
umount()
{
   call umount "$@" || return 1
   rm -f "${tmpdir}/mounted$(printf '%s' "$1" | tr / _)"
}
rmdir() { call rmdir "$@" && command rmdir "$@"; }
reset_machine_cgroup() { call reset_machine_cgroup "$@"; }
provider_machine_process() { return 1; }
kill() { fail "signalled $*"; }
sleep() { :; }

filesystem_root="${tmpdir}/filesystem"
machine_bpffs_root="${filesystem_root}/machine-bpffs"
cgroup_root="${tmpdir}/cgroup"
control_socket_path=/fixture.sock
parent_ns=pvd-p-77
pid=77
machine_count=3
brain_count=2
machine_logical_cores=8
machine_memory_mb=1024
machine_storage_mb=1024
storage_device_count=1
storage_device_mb=64
inter_container_mtu=1448
public_ingress_mtu=1500
datacenter_fragment=1
private4_prefix=10.0.0
private4_subnet=10.0.0.0/24
private6_prefix=fd00:10
private6_subnet=fd00:10::/64
fake_boundary=1
uuid=0xa2
machine_router4=10.0.0
machine_router6=fd00:10

setup()
{
   workspace="${tmpdir}/workspace"
   manifest_path="${workspace}/manifest.json"
   runtime_path="${workspace}/runtime"
   rm -rf -- "${workspace:?}" "${filesystem_root:?}" "${cgroup_root:?}"
   mkdir -p "${workspace}/boot" "${workspace}/transport-tls" "${filesystem_root}/machines" "${cgroup_root}"
   local index
   for index in 1 2 3
   do
      mkdir -p "${workspace}/machines/${index}" "${filesystem_root}/machines/${index}" "${cgroup_root}/machine${index}"
      : > "${workspace}/boot/${index}.json"
      printf '{"uuid":"000000000000000000000000000000a%s"}\n' "${index}" > "${workspace}/transport-tls/${index}.json"
      : > "${workspace}/machine${index}.storage1.ext4"
   done
   : > "${workspace}/fault-machine-2"
   : > "${tmpdir}/link"
   : > "${tmpdir}/mounted$(printf '%s' "${filesystem_root}/storage/2/1" | tr / _)"
   : > "${tmpdir}/mounted$(printf '%s' "${machine_bpffs_root}/machine2" | tr / _)"
   child_names=(pvd-m1-77 pvd-m2-77 pvd-m3-77)
   machine_pids=(4000101 4000102 4000103)
   machine_removed=()
   recovering_machine=0
   site_gateway=2
   : > "${calls}"
   : > "${broken}"
}

request() { printf '%s\n' "$1" > "${workspace}/remove-machine-2"; serve_machine_removal 2 || true; }

expect_removed()
{
   local index name
   [[ "$(<"${workspace}/removed-machine-2")" == "${uuid}" ]] || fail "$1: no receipt"
   for name in boot/2.json transport-tls/2.json machines/2 machine2.storage1.ext4 fault-machine-2 remove-machine-2
   do
      [[ ! -e "${workspace}/${name}" ]] || fail "$1: kept ${name}"
   done
   [[ ! -e "${filesystem_root}/machines/2" && ! -e "${cgroup_root}/machine2" && ! -e "${tmpdir}/link" ]] || fail "$1: kept resources"
   for index in 1 3
   do
      [[ -e "${workspace}/boot/${index}.json" && -e "${workspace}/transport-tls/${index}.json" &&
         -d "${workspace}/machines/${index}" && -e "${workspace}/machine${index}.storage1.ext4" &&
         -d "${filesystem_root}/machines/${index}" && -d "${cgroup_root}/machine${index}" ]] || fail "$1: touched machine ${index}"
   done
   ! grep -v 'route show default$' "${calls}" | grep -E 'vp[13]|pvd-m[13]-|machines/(1|3|20)(/|$)|machine[13]($|[^0-9])|198\.18\.0\.1[02]/' || fail "$1: named another machine"
   [[ "$(tr '\n' ' ' < "${runtime_path}")" == "4000101 0 4000103 " ]] || fail "$1: runtime file"
   python3 -I - "${manifest_path}" <<'PY' || fail "$1: manifest"
import json, sys
m = json.load(open(sys.argv[1]))
assert (m["machineCount"], m["brainCount"], m["machineRemoval"]) == (2, 1, 1)
assert [(n["index"], n["role"], n["pid"]) for n in m["nodes"]] == [(1, "brain", 4000101), (3, "neuron", 4000103)]
PY
   [[ "${machine_removed[1]}" -eq 1 && "${site_gateway}" -eq 1 ]] || fail "$1: supervisor state"
}

# Exercise the provider's own publication format with a hole in the middle.
setup
repair_list()
{
   repair_machines "${runtime_path}" "${manifest_path}" "${workspace}" "${parent_ns}" "${pid}"
}
machine_pids=("$$" 0 1)
machine_removed[1]=1
publish_runtime
[[ "$(repair_list)" == "1 $$"$'\n3 1' ]] || fail "repair lost the original machine numbers"

machine_pids[2]=99999999
publish_runtime
if repair_list >/dev/null 2>&1; then fail "repair accepted a dead machine"; fi
machine_pids[2]=1
machine_removed[1]=0
machine_pids[1]="$$"
publish_runtime
printf '%s\n' "$$" 0 1 > "${runtime_path}"
if repair_list >/dev/null 2>&1; then fail "repair accepted a removed node in the manifest"; fi
machine_removed[1]=1
publish_runtime
if repair_list >/dev/null 2>&1; then fail "repair accepted a missing node"; fi

# A UUID that the slot does not hold changes nothing.
setup
request 0xa1
[[ "$(<"${workspace}/remove-machine-failure-2")" == "failed at identity" && ! -s "${calls}" &&
   -z "${machine_removed[1]:-}" && -e "${workspace}/transport-tls/2.json" && ! -e "${workspace}/remove-machine-2" ]] || fail "wrong UUID"

# Neither does a machine that a recovery holds.
setup
recovering_machine=2
request "${uuid}"
[[ ! -s "${calls}" && -e "${workspace}/remove-machine-failure-2" && ! -e "${workspace}/removed-machine-2" ]] || fail "recovering machine"

setup
request "${uuid}"
expect_removed "removal"
grep -qx "ip netns exec pvd-p-77 ip route replace 198.18.0.0/16 via 10.0.0.10 dev vdcbr0 src 10.0.0.1 mtu 1500" "${calls}" || fail "IPv4 gateway"
grep -qx "ip netns exec pvd-p-77 ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via fd00:10::a dev vdcbr0" "${calls}" || fail "IPv6 gateway"
# After a renumber the shared prefixes go to the address that it has now.
machine_router4=10.1.0
machine_router6=fd00:11
setup
request "${uuid}"
expect_removed "removal after a renumber"
grep -qx "ip netns exec pvd-p-77 ip route replace 198.18.0.0/16 via 10.1.0.10 dev vdcbr0 src 10.1.0.1 mtu 1500" "${calls}" || fail "renumbered IPv4 gateway"
grep -qx "ip netns exec pvd-p-77 ip -6 route replace 2602:fac0:0:12ab:34cd::/88 via fd00:11::a dev vdcbr0" "${calls}" || fail "renumbered IPv6 gateway"
machine_router4=10.0.0
machine_router6=fd00:10
[[ "$(grep 'subvolume delete' "${calls}")" == "btrfs subvolume delete ${filesystem_root}/machines/2/store/data
btrfs subvolume delete ${filesystem_root}/machines/2/store
btrfs subvolume delete ${filesystem_root}/machines/2" ]] || fail "inner volumes first"
total="$(wc -l < "${calls}" | tr -d ' ')"
[[ "${total}" -ge 10 ]] || fail "too few steps observed: ${total}"

# The receipt answers a repeated request without another step.
: > "${calls}"
request "${uuid}"
[[ ! -s "${calls}" && ! -e "${workspace}/remove-machine-2" && ! -e "${workspace}/remove-machine-failure-2" ]] || fail "repeated request"
request 0xa3
[[ ! -s "${calls}" && -e "${workspace}/remove-machine-failure-2" ]] || fail "another UUID on a finished slot"

# Whichever step fails, repeating the request finishes the removal.
for step in $(seq 1 "${total}")
do
   setup
   printf '%s\n' "${step}" > "${broken}"
   request "${uuid}"
   : > "${broken}"
   if [[ ! -e "${workspace}/removed-machine-2" ]]
   then
      [[ -e "${workspace}/remove-machine-failure-2" && -e "${workspace}/transport-tls/2.json" ]] || fail "step ${step}: silent failure"
      request "${uuid}"
   fi
   expect_removed "failure at step ${step}"
done

# The command side waits for the supervisor's answer.
setup
valid_workspace() { [[ "$1" == "${tmpdir}/workspace" ]]; }
provider_process() { [[ "$1" == 77 ]] && { serve_machine_removal 2 || true; }; }
printf '77\n' > "${workspace}/virtual-datacenter.pid"
if remove_datacenter_machine "${workspace}" 2 0xa3 2>"${tmpdir}/refused"; then fail "command accepted a foreign UUID"; fi
grep -q "failed at identity" "${tmpdir}/refused" || fail "command hid the reason"
remove_datacenter_machine "${workspace}" 2 "${uuid}" || fail "command did not finish"
expect_removed "command"
remove_datacenter_machine "${workspace}" 2 "${uuid}" || fail "repeated command"
if remove_datacenter_machine "${workspace}" 2 "2" 2>/dev/null; then fail "command accepted a malformed UUID"; fi

printf 'virtual datacenter machine removal unit passed (%s steps)\n' "${total}"
