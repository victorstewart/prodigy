#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"

if [[ -z "${PRODIGY_BIN}" || ! -x "${PRODIGY_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy"
   exit 2
fi

deps=(stat timeout mktemp strace rg)
for cmd in "${deps[@]}"
do
   if ! command -v "${cmd}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${cmd}"
      exit 77
   fi
done

self_netns_ino="$(stat -Lc '%i' /proc/self/ns/net)"
pid1_netns_ino="$(stat -Lc '%i' /proc/1/ns/net)"
tmpdir="$(mktemp -d)"
stderr_log="${tmpdir}/stderr.log"
stdout_log="${tmpdir}/stdout.log"
state_db="${tmpdir}/state.tidesdb"
trap 'rm -rf "${tmpdir}"' EXIT
boot_json_path="${tmpdir}/boot.json"
(umask 077; printf '%s' '{"bootstrapPeers":[{"isBrain":true,"addresses":[{"address":"127.0.0.1","cidr":0}]}],"nodeRole":"brain","controlSocketPath":"/run/prodigy/control.sock"}' >"${boot_json_path}")

# Each case must refuse before any bpf(): the inode matches the current
# namespace, or the isolation proof is missing (unset) or empty.
run_case() {
   local name="$1"
   shift
   local run_prefix=(
      env -u PRODIGY_HOST_NETNS_INO
      "$@"
      "PRODIGY_DEV_MODE=1"
      "PRODIGY_BOOTSTRAP_BRAIN_COUNT=1"
      "PRODIGY_STATE_DB=${state_db}"
   )

   set +e
   timeout --preserve-status -k 1s 8s \
      "${run_prefix[@]}" \
      strace -f -e bpf -qq \
      "${PRODIGY_BIN}" --isolated --netdev=lo "--boot-json-path=${boot_json_path}" \
      >"${stdout_log}" 2>"${stderr_log}"
   local status="$?"
   set -e

   if [[ "${status}" -eq 0 ]]
   then
      echo "FAIL(${name}): prodigy succeeded in host/current netns safety test"
      sed -n '1,120p' "${stderr_log}"
      exit 1
   fi

   if [[ "${status}" -eq 124 ]]
   then
      echo "FAIL(${name}): prodigy did not fail closed quickly (timed out)"
      sed -n '1,120p' "${stderr_log}"
      exit 1
   fi

   if rg -q "bpf\\(" "${stderr_log}"
   then
      echo "FAIL(${name}): observed bpf() syscall before fail-closed exit"
      sed -n '1,120p' "${stderr_log}"
      exit 1
   fi

   if ! rg -q "refusing dev run:" "${stderr_log}"
   then
      echo "FAIL(${name}): expected fail-closed refusal message was not emitted"
      sed -n '1,120p' "${stderr_log}"
      exit 1
   fi
   echo "PASS(${name}): fail-closed abort without bpf()"
}

run_case host-inode-matches "PRODIGY_HOST_NETNS_INO=${self_netns_ino}"
run_case host-inode-unset
run_case host-inode-empty "PRODIGY_HOST_NETNS_INO="

echo "PASS: fail-closed abort in host/current netns or without isolation proof, without bpf()"
