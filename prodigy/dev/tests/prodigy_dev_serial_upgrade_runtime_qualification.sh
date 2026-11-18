#!/usr/bin/env bash
set -Eeuo pipefail

clean_adjacent=0
if [[ "${1:-}" == --clean-adjacent ]]
then
   clean_adjacent=1
   source_prodigy="${2:-}"; source_mothership="${3:-}"; source_bundle="${4:-}"
   target_bundle="${5:-}"; adjacent_source_version="${6:-}"; adjacent_target_version="${7:-}"
   operation_id="${8:-}"
   [[ "$#" == 8 ]] || { echo "usage: $0 --clean-adjacent SOURCE_PRODIGY SOURCE_MOTHERSHIP SOURCE_BUNDLE TARGET_BUNDLE SOURCE_VERSION TARGET_VERSION OPERATION_ID" >&2; exit 2; }
   application_plan=; application_artifact=; case_name=clean-adjacent
else
   source_prodigy="${1:-}"; source_mothership="${2:-}"; target_bundle="${3:-}"
   source_bundle="${4:-}"; application_plan="${5:-}"; application_artifact="${6:-}"
   operation_id="${7:-}"; case_name="${8:-serial-normal}"
   [[ "${case_name}" != clean-adjacent ]] || { echo "FAIL: clean-adjacent must use the --clean-adjacent form" >&2; exit 2; }
   adjacent_source_version=; adjacent_target_version=; adjacent_source_digest=; adjacent_target_digest=
fi
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
launcher="${PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER:-${script_dir}/prodigy_dev_test_cluster.sh}"

if [[ -z "${source_prodigy}" || -z "${source_mothership}" || -z "${target_bundle}" ||
      -z "${source_bundle}" || -z "${operation_id}" || ( "${clean_adjacent}" == 0 && ( -z "${application_plan}" || -z "${application_artifact}" ) ) ]]
then
   echo "usage: $0 SOURCE_PRODIGY SOURCE_MOTHERSHIP TARGET_BUNDLE SOURCE_BUNDLE APP_PLAN APP_ARTIFACT OPERATION_ID [serial-normal|follower-link-reconnect]" >&2
   exit 2
fi

for path in "${source_prodigy}" "${source_mothership}" "${target_bundle}" "${source_bundle}" "${launcher}"
do
   [[ -r "${path}" ]] || { echo "FAIL: required path is unreadable: ${path}" >&2; exit 2; }
done
if [[ "${clean_adjacent}" == 0 ]]
then
   for path in "${application_plan}" "${application_artifact}"; do [[ -r "${path}" ]] || { echo "FAIL: required path is unreadable: ${path}" >&2; exit 2; }; done
fi
[[ -x "${source_prodigy}" && -x "${source_mothership}" && -x "${launcher}" ]] ||
   { echo "FAIL: source executables and launcher must be executable" >&2; exit 2; }
[[ "$(readlink -f "$(dirname "${source_mothership}")/prodigy")" == "$(readlink -f "${source_prodigy}")" ]] ||
   { echo "FAIL: source Prodigy and Mothership must be a release pair" >&2; exit 2; }
# Mothership owns canonical encoding validation; the driver only checks shape.
[[ "${operation_id}" =~ ^0x[0-9a-f]{1,32}$ && ! "${operation_id}" =~ ^0x0+$ ]] ||
   { echo "FAIL: operation ID must be nonzero lower-case 0x hex" >&2; exit 2; }

case "${case_name}" in
   serial-normal)
      ;;
   clean-adjacent)
      [[ "${adjacent_source_version}" =~ ^[0-9]+$ && "${adjacent_target_version}" =~ ^[0-9]+$ && "${adjacent_target_version}" -eq $((adjacent_source_version+1)) ]] || { echo "FAIL: clean-adjacent versions must be adjacent" >&2; exit 2; }
      adjacent_source_digest="$(sha256sum "${source_bundle}" | awk '{print $1}')"
      adjacent_target_digest="$(sha256sum "${target_bundle}" | awk '{print $1}')"
      [[ "${adjacent_source_digest}" =~ ^[0-9a-f]{64}$ && "${adjacent_target_digest}" =~ ^[0-9a-f]{64}$ && "${adjacent_source_digest}" != "${adjacent_target_digest}" ]] || { echo "FAIL: clean-adjacent requires distinct bundle hashes" >&2; exit 2; }
      ;;
   follower-link-reconnect)
      # No typed per-member rollout receipt exists yet.  Calling the existing
      # fault command by a timing guess would not be a qualification result.
      echo "SKIP: follower-link-reconnect requires a typed per-member rollout receipt report" >&2
      exit 77
      ;;
   *)
      echo "FAIL: unsupported scenario: ${case_name}" >&2
      exit 2
      ;;
esac

launcher_args=(
   "--mothership-bin=${source_mothership}"
   --machines=3 --brains=3
   "--mothership-plan-upgrade-target-bundle=${target_bundle}"
   "--mothership-plan-upgrade-source-bundle=${source_bundle}"
   "--mothership-plan-upgrade-operation-id=${operation_id}"
   "--mothership-update-prodigy-input=${target_bundle}"
   --update-continuity-probe-interval-ms=250
   --update-continuity-max-failures=0 --update-command-timeout=240
   --expect-master-available=1 --expect-full-brain-registration=1
)
if [[ "${clean_adjacent}" == 1 ]]
then
   # createCluster receives this source image before planUpgrade; no application
   # plan, ping, or continuity workload exists in a clean-adjacent qualification.
   # Allow the bounded 240-second update command plus the bounded 120-second
   # target-receipt poll to complete before the generic update budget is checked.
   launcher_args+=(
      --adjacent-clean=1 "--test-initial-bundle=${source_bundle}"
      "--adjacent-source-version=${adjacent_source_version}" "--adjacent-target-version=${adjacent_target_version}"
      "--adjacent-source-digest=${adjacent_source_digest}" "--adjacent-target-digest=${adjacent_target_digest}"
      --update-continuity-probe=0 --update-order-budget-ms=390000
   )
else
   launcher_args+=(
      "--deploy-plan-json=${application_plan}"
      "--deploy-container-zstd=${application_artifact}"
      --deploy-report-application=SerialUpgradeApp
      --deploy-report-min-healthy=1 --deploy-report-min-target=1 --deploy-report-min-deployed=1
      --deploy-ping-port=19090 --deploy-ping-payload=ping --deploy-ping-expect=pong
      --update-continuity-probe=1
   )
fi

if [[ "${clean_adjacent}" == 0 ]]; then
   exec "${launcher}" "${source_prodigy}" "${launcher_args[@]}"
fi
receipt_log="$(mktemp)"
trap 'rm -f -- "${receipt_log}"' EXIT
"${launcher}" "${source_prodigy}" "${launcher_args[@]}" | tee "${receipt_log}"
expected="operation=${operation_id} sourceVersion=${adjacent_source_version} sourceBundle=${adjacent_source_digest} targetVersion=${adjacent_target_version} targetBundle=${adjacent_target_digest} readyBrains=3 masters=1"
[[ "$(rg -c "^CLEAN_VERSION_TRANSITION cluster=0x[0-9a-f]+ ${expected}$" "${receipt_log}" || true)" == 1 ]] ||
   { echo "FAIL: missing or ambiguous completed three-Brain transition receipt" >&2; exit 1; }
