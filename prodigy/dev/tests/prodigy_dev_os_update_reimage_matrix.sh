#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HARNESS="${SCRIPT_DIR}/prodigy_dev_netns_harness.sh"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership"
   exit 2
fi

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for netns OS update matrix"
   exit 77
fi

for path in "${PRODIGY_BIN}" "${MOTHERSHIP_BIN}" "${HARNESS}"
do
   if [[ ! -x "${path}" ]]
   then
      echo "FAIL: required executable is not available: ${path}"
      exit 1
   fi
done

deps=(awk btrfs mkfs.btrfs mount umount stat timeout ip rg)
for cmd in "${deps[@]}"
do
   if ! command -v "${cmd}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${cmd}"
      exit 77
   fi
done

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"

tmpdir="$(mktemp -d)"
failed_cases=0
total_cases=0

cleanup()
{
   if [[ "${failed_cases}" -ne 0 ]]
   then
      echo "DEBUG: preserved tmpdir ${tmpdir}"
   else
      rm -rf "${tmpdir}"
   fi
}
trap cleanup EXIT

run_case()
{
   local case_name="$1"
   shift

   # PRODIGY_DEV_OS_UPDATE_CASE_FILTER (an extended regex) runs matching cases only.
   [[ -z "${PRODIGY_DEV_OS_UPDATE_CASE_FILTER:-}" || "${case_name}" =~ ${PRODIGY_DEV_OS_UPDATE_CASE_FILTER} ]] || return 0
   total_cases=$((total_cases + 1))
   local case_log="${tmpdir}/${case_name}.log"
   echo "=== OS_UPDATE_CASE ${case_name} ==="

   if "$@" >"${case_log}" 2>&1
   then
      echo "OS_UPDATE_CASE_PASS ${case_name}"
      return
   fi

   echo "OS_UPDATE_CASE_FAIL ${case_name}"
   sed -n '1,260p' "${case_log}"
   failed_cases=$((failed_cases + 1))
}

# Prodigy's diagnostic log lines are compiled out of ordinary builds, so the
# cases observe outcomes instead: the provider's record of each OS update
# reboot and the Mothership cluster report.
#
# Every case asks Mothership, through createCluster test.osUpdate, to give each
# fake machine the "portablelinux" VERSION_ID=1 identity and the Brains a 1 s
# update cadence.  A successful update command rewrites its machine's private
# os-release and then asks the provider to reboot that machine, as a real
# distribution's command would reboot its host.
reboot_update_command='printf "ID=%s\nVERSION_ID=%s\n" "$PRODIGY_CURRENT_OS_ID" "$PRODIGY_TARGET_OS_VERSION_ID" > "$PRODIGY_DEV_OS_RELEASE_PATH" && : > "$PRODIGY_VDC_MACHINE_REBOOT_REQUEST_PATH"'

run_os_update_harness()
{
   local target_os_id="$1"
   local target_version="$2"
   local command="$3"
   shift 3
   timeout --preserve-status "${PRODIGY_DEV_OS_UPDATE_CASE_TIMEOUT_SECONDS:-260}s" \
   env \
      PRODIGY_DEV_ALLOW_BPF_ATTACH="${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" \
      PRODIGY_DEV_CONFIGURE_TARGET_OS_ID="${target_os_id}" \
      PRODIGY_DEV_CONFIGURE_TARGET_OS_VERSION_ID="${target_version}" \
      PRODIGY_DEV_CONFIGURE_OS_UPDATE_COMMAND="${command}" \
      PRODIGY_DEV_CONFIGURE_OS_UPDATES_ENABLED=1 \
      PRODIGY_DEV_CONFIGURE_MAX_OS_DRAINS=1 \
      PRODIGY_DEV_CONFIGURE_MACHINE_UPDATE_CADENCE_MINS=1 \
      "${HARNESS}" "${PRODIGY_BIN}" \
         --brains=3 \
         --machines=3 \
         --mothership-bin="${MOTHERSHIP_BIN}" \
         --test-os-release-id=portablelinux \
         --test-os-release-version-id=1 \
         --test-os-update-cadence-ms=1000 \
         --expect-master-available=1 \
         "$@"
}

run_successful_reimage_case()
{
   local target_version="$2"
   shift 2
   run_os_update_harness portablelinux "${target_version}" "${reboot_update_command}" \
      --duration=180 \
      --expect-os-update-recovery=1 \
      --expect-peer-recovery=1 \
      --expect-full-brain-registration=1 \
      --expect-os-update-reboots=3 \
      "$@"
}

run_dead_command_case()
{
   # The command never reboots its machine. The Brain's 2 s reboot deadline
   # must end the rollout and leave every machine in service.
   run_os_update_harness portablelinux deadline true \
      --duration=70 \
      --test-os-update-command-reboot-deadline-ms=2000 \
      --expect-peer-recovery=1 \
      --expect-full-brain-registration=1 \
      --expect-os-update-reboots=0
}

run_missing_policy_case()
{
   # A policy for another distribution leaves the portablelinux fleet
   # uncovered, which disables every update.
   run_os_update_harness ubuntu 24.04 true \
      --duration=45 \
      --expect-peer-recovery=1 \
      --expect-full-brain-registration=1 \
      --expect-os-update-reboots=0
}

run_case "successful_reimage_rollout" run_successful_reimage_case "successful_reimage_rollout" "2"

run_case "successful_reimage_with_master_crash" run_successful_reimage_case "successful_reimage_with_master_crash" "3" \
   --fault-mode=crash \
   --fault-targets=master \
   --fault-start=6 \
   --fault-duration=4 \
   --post-fault-window=25 \
   --expect-master-change=1 \
   --expect-peer-recovery=1

run_case "dead_update_command_keeps_every_machine" run_dead_command_case
run_case "missing_distro_policy_disables_all_updates" run_missing_policy_case

echo "OS_UPDATE_REIMAGE_RUNTIME_SUMMARY total=${total_cases} failed=${failed_cases}"

if [[ "${failed_cases}" -ne 0 ]]
then
   exit 1
fi

echo "OS_UPDATE_REIMAGE_MATRIX_PASS"
