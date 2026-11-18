#!/usr/bin/env bash
set -Eeuo pipefail

prodigy_bin="${1:-}"
shift || true

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

if [[ -z "${prodigy_bin}" || ! -x "${prodigy_bin}" ]]
then
   echo "usage: $0 /path/to/prodigy [Mothership test-cluster options]" >&2
   exit 2
fi

[[ "${EUID}" -eq 0 ]] || {
   echo "SKIP: Mothership test clusters require root" >&2
   exit 77
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd "${script_dir}/../../.." && pwd -P)"
mkdir -p "${repo_root}/.run"

runner_mode=oneshot
runtime_qualification=
ordinary_observer_mothership=
two_cluster_coexistence=0
workspace_root=
manifest_path=
machines=3
brains=3
test_machine_logical_cores="${PRODIGY_DEV_TEST_MACHINE_LOGICAL_CORES:-8}"
test_machine_memory_mb="${PRODIGY_DEV_TEST_MACHINE_MEMORY_MB:-16384}"
test_machine_storage_mb="${PRODIGY_DEV_TEST_MACHINE_STORAGE_MB:-262144}"
duration=10
brain_bootstrap_family="${PRODIGY_DEV_BRAIN_BOOTSTRAP_FAMILY:-ipv4}"
internal_transport_profile=tls
inter_container_mtu=9000
enable_fake_ipv4_boundary="${PRODIGY_DEV_ENABLE_FAKE_IPV4_BOUNDARY:-0}"
mothership_bin=
mothership_autoscale_interval_seconds=180
mothership_update_prodigy_input=
mothership_update_start=2
mothership_plan_upgrade_target_bundle=
mothership_plan_upgrade_source_bundle=
mothership_plan_upgrade_operation_id=
update_continuity_probe=0
update_continuity_probe_interval_ms=250
update_continuity_max_failures=0
update_fault_receipt=
update_command_timeout=240
adjacent_clean=0
adjacent_source_version=
adjacent_target_version=
adjacent_source_digest=
adjacent_target_digest=
test_initial_bundle=
os_update_restart_on_command="${PRODIGY_DEV_OS_UPDATE_RESTART_ON_COMMAND:-0}"
os_update_command_timeout=90
os_update_rollout_timeout=
master_index=0
fault_mode=link
fault_targets=
fault_start=2
fault_start_on_ready=0
fault_duration=0
fault_cycles=0
fault_down=1
fault_up=1
post_fault_window=8
fault_master_change_budget_ms="${PRODIGY_DEV_FAULT_MASTER_CHANGE_BUDGET_MS:-9000}"
update_master_change_budget_ms="${PRODIGY_DEV_UPDATE_MASTER_CHANGE_BUDGET_MS:-15000}"
update_order_budget_ms="${PRODIGY_DEV_UPDATE_ORDER_BUDGET_MS:-15000}"
expect_master_available=-1
expect_master_change=-1
expect_master_change_during_fault=-1
expect_peer_recovery=-1
expect_full_brain_registration=0
deploy_plan_json=
deploy_container_zstd=
deploy_expect_accept=1
deploy_expect_text=
deploy_second_plan_json=
deploy_second_container_zstd=
deploy_second_start=0
deploy_second_expect_accept=1
deploy_second_expect_text=
deploy_second_container_log_receipt=
deploy_third_plan_json=
deploy_third_container_zstd=
deploy_third_start=0
deploy_third_expect_accept=1
deploy_third_expect_text=
deploy_fourth_plan_json=
deploy_fourth_container_zstd=
deploy_fourth_start=0
deploy_fourth_expect_accept=1
deploy_fourth_expect_text=
deploy_fourth_container_log_receipt=
deploy_ping_port=0
deploy_ping_payload=ping
deploy_ping_expect=pong
deploy_ping_all=0
deploy_ping_after_fault=0
deploy_skip_probe=0
deploy_report_application=
deploy_report_version_id=0
deploy_report_version_min=0
deploy_report_attempts=180
deploy_report_min_healthy=0
deploy_report_max_healthy_min=0
deploy_report_final_healthy_min=0
deploy_report_final_healthy_max=-1
deploy_report_min_target=0
deploy_report_max_target_min=0
deploy_report_final_target_max=-1
deploy_report_min_deployed=0
deploy_report_max_deployed_min=0
deploy_report_final_deployed_max=-1
deploy_report_min_shard_groups=0
deploy_report_max_shard_groups_min=0
deploy_report_final_shard_groups_max=-1
deploy_report_max_crashes_max=-1
deploy_report_runtime_cores_min=0
deploy_report_runtime_memory_min_mb=0
deploy_report_runtime_storage_min_mb=0
deploy_report_runtime_cores_max_min=0
deploy_report_runtime_memory_max_min_mb=0
deploy_report_runtime_storage_max_min_mb=0
deploy_report_require_scaler=
deploy_report_require_scaler_value_min=0
deploy_report_traffic_burst=1
deploy_report_success_hold_ms="${PRODIGY_DEV_DEPLOY_REPORT_SUCCESS_HOLD_MS:-2500}"
deploy_report_floor_min_runtime_ms="${PRODIGY_DEV_DEPLOY_REPORT_FLOOR_MIN_RUNTIME_MS:-0}"
deploy_report_poll_interval_ms="${PRODIGY_DEV_DEPLOY_REPORT_POLL_INTERVAL_MS:-300}"
deploy_mesh_mode=
deploy_mesh_require_all=0
declare -a required_log_substrings=()

while [[ $# -gt 0 ]]
do
   case "$1" in
      --runtime-qualification=*)
         runtime_qualification="${1#*=}"
         ;;
      --internal-transport-profile=*)
         internal_transport_profile="${1#*=}"
         [[ "${internal_transport_profile}" == tls || "${internal_transport_profile}" == aegis-x25519-v1 ]] || fail "unsupported internal transport profile"
         ;;
      --ordinary-observer-mothership=*)
         ordinary_observer_mothership="${1#*=}"
         ;;
      --two-cluster-coexistence=*)
         two_cluster_coexistence="${1#*=}"
         ;;
      --require-brain-log-substring=*)
         required_log_substrings+=("${1#*=}")
         ;;
      --tunnel-ebpf=*|--host-ingress-ebpf=*|--host-egress-ebpf=*|--fake-ipv4-boundary-ebpf=*|--private-ipv4-prefix=*|--switchboard-gateway-index=*)
         fail "runtime-owned artifact and network overrides are no longer harness options: ${1%%=*}"
         ;;
      --mothership-plan-upgrade-target-bundle=*|--mothership-plan-upgrade-source-bundle=*|--mothership-plan-upgrade-operation-id=*|--update-continuity-probe=*|--update-continuity-probe-interval-ms=*|--update-continuity-max-failures=*|--update-fault-receipt=*|--update-command-timeout=*)
         key="${1%%=*}"
         key="${key#--}"
         key="${key//-/_}"
         printf -v "${key}" '%s' "${1#*=}"
         ;;
      --adjacent-clean=*|--adjacent-source-version=*|--adjacent-target-version=*|--adjacent-source-digest=*|--adjacent-target-digest=*|--test-initial-bundle=*)
         key="${1%%=*}"; key="${key#--}"; key="${key//-/_}"; printf -v "${key}" '%s' "${1#*=}"
         ;;
      --runner-mode=*|--workspace-root=*|--manifest-path=*|--machines=*|--brains=*|--test-machine-logical-cores=*|--test-machine-memory-mb=*|--test-machine-storage-mb=*|--duration=*|--brain-bootstrap-family=*|--inter-container-mtu=*|--enable-fake-ipv4-boundary=*|--mothership-bin=*|--mothership-autoscale-interval-seconds=*|--mothership-update-prodigy-input=*|--mothership-update-start=*|--os-update-restart-on-command=*|--os-update-command-timeout=*|--os-update-rollout-timeout=*|--master-index=*|--fault-mode=*|--fault-targets=*|--fault-start=*|--fault-start-on-ready=*|--fault-duration=*|--fault-cycles=*|--fault-down=*|--fault-up=*|--post-fault-window=*|--fault-master-change-budget-ms=*|--update-master-change-budget-ms=*|--update-order-budget-ms=*|--expect-master-available=*|--expect-master-change=*|--expect-master-change-during-fault=*|--expect-peer-recovery=*|--expect-full-brain-registration=*|--deploy-plan-json=*|--deploy-container-zstd=*|--deploy-expect-accept=*|--deploy-expect-text=*|--deploy-second-plan-json=*|--deploy-second-container-zstd=*|--deploy-second-start=*|--deploy-second-expect-accept=*|--deploy-second-expect-text=*|--deploy-second-container-log-receipt=*|--deploy-third-plan-json=*|--deploy-third-container-zstd=*|--deploy-third-start=*|--deploy-third-expect-accept=*|--deploy-third-expect-text=*|--deploy-fourth-plan-json=*|--deploy-fourth-container-zstd=*|--deploy-fourth-start=*|--deploy-fourth-expect-accept=*|--deploy-fourth-expect-text=*|--deploy-fourth-container-log-receipt=*|--deploy-ping-port=*|--deploy-ping-payload=*|--deploy-ping-expect=*|--deploy-ping-all=*|--deploy-ping-after-fault=*|--deploy-skip-probe=*|--deploy-report-application=*|--deploy-report-version-id=*|--deploy-report-version-min=*|--deploy-report-attempts=*|--deploy-report-min-healthy=*|--deploy-report-max-healthy-min=*|--deploy-report-final-healthy-min=*|--deploy-report-final-healthy-max=*|--deploy-report-min-target=*|--deploy-report-max-target-min=*|--deploy-report-final-target-max=*|--deploy-report-min-deployed=*|--deploy-report-max-deployed-min=*|--deploy-report-final-deployed-max=*|--deploy-report-min-shard-groups=*|--deploy-report-max-shard-groups-min=*|--deploy-report-final-shard-groups-max=*|--deploy-report-max-crashes-max=*|--deploy-report-runtime-cores-min=*|--deploy-report-runtime-memory-min-mb=*|--deploy-report-runtime-storage-min-mb=*|--deploy-report-runtime-cores-max-min=*|--deploy-report-runtime-memory-max-min-mb=*|--deploy-report-runtime-storage-max-min-mb=*|--deploy-report-require-scaler=*|--deploy-report-require-scaler-value-min=*|--deploy-report-traffic-burst=*|--deploy-report-success-hold-ms=*|--deploy-report-floor-min-runtime-ms=*|--deploy-report-poll-interval-ms=*|--deploy-mesh-mode=*|--deploy-mesh-require-all=*)
         key="${1%%=*}"
         key="${key#--}"
         key="${key//-/_}"
         printf -v "${key}" '%s' "${1#*=}"
         ;;
      *)
         echo "unknown argument: $1" >&2
         exit 2
         ;;
   esac
   shift
done

for command in jq mktemp rg sed timeout
do
   command -v "${command}" >/dev/null || {
      echo "SKIP: missing required command: ${command}" >&2
      exit 77
   }
done

unsigned()
{
   [[ "$1" =~ ^[0-9]+$ ]]
}

boolean()
{
   [[ "$1" == 0 || "$1" == 1 ]]
}

for value in "${machines}" "${brains}" "${test_machine_logical_cores}" "${test_machine_memory_mb}" "${test_machine_storage_mb}" "${duration}" "${inter_container_mtu}" "${mothership_autoscale_interval_seconds}" "${update_command_timeout}" "${update_continuity_probe_interval_ms}" "${update_continuity_max_failures}" "${fault_start}" "${fault_duration}" "${fault_cycles}" "${fault_down}" "${fault_up}" "${post_fault_window}" "${deploy_fourth_start}" "${deploy_ping_port}" "${deploy_report_attempts}" "${deploy_report_poll_interval_ms}"
do
   unsigned "${value}" || fail "numeric option is invalid: ${value}"
done
[[ "${machines}" -ge 1 && "${machines}" -le 128 && "${brains}" -ge 1 && "${brains}" -le "${machines}" ]] || fail "machines/brains shape is invalid"
[[ "${runner_mode}" == oneshot || "${runner_mode}" == persistent ]] || fail "runner mode must be oneshot or persistent"
[[ "${brain_bootstrap_family}" =~ ^(ipv4|private6|public6|multihome6)$ ]] || fail "brain bootstrap family is invalid"
[[ "${fault_mode}" =~ ^(link|crash|flap)$ ]] || fail "fault mode is invalid"
for value in "${two_cluster_coexistence}" "${enable_fake_ipv4_boundary}" "${update_continuity_probe}" "${fault_start_on_ready}" "${expect_full_brain_registration}" "${deploy_expect_accept}" "${deploy_second_expect_accept}" "${deploy_third_expect_accept}" "${deploy_fourth_expect_accept}" "${deploy_ping_all}" "${deploy_ping_after_fault}" "${deploy_skip_probe}" "${deploy_report_version_min}" "${deploy_mesh_require_all}" "${os_update_restart_on_command}"
do
   boolean "${value}" || fail "boolean option is invalid: ${value}"
done
boolean "${adjacent_clean}" || fail "adjacent-clean must be 0 or 1"
if [[ "${adjacent_clean}" == 1 ]]
then
   [[ "${machines}" == 3 && "${brains}" == 3 ]] || fail "clean-adjacent requires exactly three Brain machines"
   [[ "${adjacent_source_version}" =~ ^[0-9]+$ && "${adjacent_target_version}" =~ ^[0-9]+$ &&
      "${adjacent_target_version}" -eq $((adjacent_source_version + 1)) ]] || fail "clean-adjacent versions must be adjacent"
   [[ "${adjacent_source_digest}" =~ ^[0-9a-f]{64}$ && "${adjacent_target_digest}" =~ ^[0-9a-f]{64}$ &&
      "${adjacent_source_digest}" != "${adjacent_target_digest}" ]] || fail "clean-adjacent requires distinct canonical bundle hashes"
   [[ -r "${test_initial_bundle}" && -n "${mothership_plan_upgrade_target_bundle}" &&
      -n "${mothership_plan_upgrade_source_bundle}" && -n "${mothership_update_prodigy_input}" ]] ||
      fail "clean-adjacent requires source bootstrap and admitted source/target bundles"
   [[ "${update_continuity_probe}" == 0 && -z "${deploy_plan_json}" && -z "${deploy_container_zstd}" &&
      -z "${deploy_report_application}" && "${deploy_ping_port}" == 0 ]] ||
      fail "clean-adjacent must not configure an application probe"
fi
if [[ -n "${update_fault_receipt}" ]]
then
   fail "receipt-gated update faults require the typed per-member rollout receipt report; descriptive clusterReport updateStage is not a receipt"
fi
if [[ -n "${mothership_plan_upgrade_target_bundle}" || -n "${mothership_plan_upgrade_source_bundle}" || -n "${mothership_plan_upgrade_operation_id}" ]]
then
   [[ -n "${mothership_plan_upgrade_target_bundle}" && -n "${mothership_plan_upgrade_source_bundle}" && -n "${mothership_plan_upgrade_operation_id}" ]] ||
      fail "planUpgrade requires target bundle, source bundle, and canonical operation ID"
fi
if [[ -n "${mothership_update_prodigy_input}" ]]
then
   [[ "${mothership_plan_upgrade_operation_id}" =~ ^0x[0-9a-f]{1,32}$ &&
      ! "${mothership_plan_upgrade_operation_id}" =~ ^0x0+$ ]] ||
      fail "updateProdigy requires a nonzero lower-case 0x hex operation ID"
fi
if [[ "${update_continuity_probe}" == 1 ]]
then
   [[ -n "${mothership_update_prodigy_input}" ]] || fail "concurrent update probes require --mothership-update-prodigy-input"
   [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 ]] || fail "concurrent update probes require an enabled deployment probe"
   [[ -n "${deploy_report_application}" ]] || fail "concurrent update probes require --deploy-report-application"
fi
if [[ "${enable_fake_ipv4_boundary}" == 1 && "${PRODIGY_DEV_ALLOW_BPF_ATTACH:-0}" != 1 ]]
then
   fail "fake IPv4 boundary requires explicitly authorized BPF attachment"
fi

prodigy_bin="$(readlink -f "${prodigy_bin}")"
if [[ -z "${mothership_bin}" ]]
then
   mothership_bin="$(dirname "${prodigy_bin}")/mothership"
fi
mothership_bin="$(readlink -f "${mothership_bin}")"
[[ -x "${mothership_bin}" ]] || fail "Mothership binary is not executable: ${mothership_bin}"
[[ -x "$(dirname "${mothership_bin}")/prodigy" ]] || fail "Mothership has no sibling Prodigy binary"
[[ "$(readlink -f "$(dirname "${mothership_bin}")/prodigy")" == "${prodigy_bin}" ]] || fail "Mothership and requested Prodigy must be sibling release artifacts"
if [[ -n "${runtime_qualification}" ]]
then
   export PRODIGY_DEV_ENABLE_FAKE_IPV4_BOUNDARY="${enable_fake_ipv4_boundary}"
   export PRODIGY_DEV_TEST_MACHINE_LOGICAL_CORES="${test_machine_logical_cores}"
   export PRODIGY_DEV_TEST_MACHINE_MEMORY_MB="${test_machine_memory_mb}"
   export PRODIGY_DEV_TEST_MACHINE_STORAGE_MB="${test_machine_storage_mb}"
   case "${runtime_qualification}" in
      ordinary)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         ordinary_args=()
         if [[ -n "${ordinary_observer_mothership}" ]]; then
            [[ -x "${ordinary_observer_mothership}" ]] || fail "ordinary observer is not executable"
            ordinary_args+=(--observer-mothership "${ordinary_observer_mothership}")
         fi
         exec bash "${script_dir}/prodigy_dev_ordinary_qualification.sh" "${prodigy_bin}" "${mothership_bin}" \
            "$(dirname "${prodigy_bin}")/prodigy_pingpong_container" "${ordinary_args[@]}"
         ;;
      stateful-topology)
         exec bash "${script_dir}/prodigy_dev_stateful_topology_upgrade_matrix.sh" "${prodigy_bin}" "${mothership_bin}" "$(dirname "${prodigy_bin}")/prodigy_pingpong_container_noport"
         ;;
      os-update)
         exec bash "${script_dir}/prodigy_dev_os_update_reimage_matrix.sh" "${prodigy_bin}" "${mothership_bin}"
         ;;
      stateless-placement)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         exec "${script_dir}/prodigy_dev_placement_runtime_qualification.sh" "${prodigy_bin}" "${mothership_bin}" "${deploy_container_zstd}" "${deploy_plan_json}"
         ;;
      retained-follower)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         exec bash "${script_dir}/prodigy_dev_storage_multidrive_resize_smoke.sh" "${prodigy_bin}" "${mothership_bin}" \
            "$(dirname "${prodigy_bin}")/prodigy_pingpong_container" follower-retained 0 \
            "$(dirname "${prodigy_bin}")/prodigy.$(uname -m).bundle.tar.zst"
         ;;
      pair-admission|pair-admission-master-crash|pair-admission-cold|pair-admission-source-crash)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         pair_admission_mode="admission"
         [[ "${runtime_qualification}" == pair-admission-master-crash ]] && pair_admission_mode="admission-master-crash"
         [[ "${runtime_qualification}" == pair-admission-cold ]] && pair_admission_mode="admission-cold"
         [[ "${runtime_qualification}" == pair-admission-source-crash ]] && pair_admission_mode="admission-source-crash"
         exec bash "${script_dir}/prodigy_dev_pair_endpoint_qualification.sh" "${prodigy_bin}" "${mothership_bin}" \
            "$(dirname "${prodigy_bin}")/prodigy_pingpong_container" "${pair_admission_mode}"
         ;;
      cousin-stateless-transfer|cousin-stateless-transfer-master-crash|cousin-stateless-transfer-cold|cousin-stateless-transfer-source-crash)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         export PRODIGY_DEV_COUSIN_PROBE_BIN="$(dirname "${prodigy_bin}")/prodigy_cousin_session_probe_container"
         g5_mode=g5
         [[ "${runtime_qualification}" == cousin-stateless-transfer-master-crash ]] && g5_mode=g5-master-crash
         [[ "${runtime_qualification}" == cousin-stateless-transfer-cold ]] && g5_mode=g5-cold
         [[ "${runtime_qualification}" == cousin-stateless-transfer-source-crash ]] && g5_mode=g5-source-crash
         exec timeout 2400 bash "${script_dir}/prodigy_dev_pair_endpoint_qualification.sh" \
            "${prodigy_bin}" "${mothership_bin}" "$(dirname "${prodigy_bin}")/prodigy_pingpong_container" "${g5_mode}"
         ;;
      pair-enrollment)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         exec timeout 900 bash "${script_dir}/prodigy_dev_pair_enrollment_qualification.sh" "${prodigy_bin}" "${mothership_bin}"
         ;;
      cousin-multicluster)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         export PRODIGY_DEV_COUSIN_PROBE_BIN="$(dirname "${prodigy_bin}")/prodigy_cousin_session_probe_container"
         exec timeout 1800 bash "${script_dir}/prodigy_dev_cousin_multicluster_qualification.sh" "${prodigy_bin}" "${mothership_bin}"
         ;;
      cousin-faults)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         export PRODIGY_DEV_COUSIN_PROBE_BIN="$(dirname "${prodigy_bin}")/prodigy_cousin_session_probe_container"
         exec timeout 2400 bash "${script_dir}/prodigy_dev_cousin_fault_qualification.sh" "${prodigy_bin}" "${mothership_bin}"
         ;;
      cousin-source-horizontal|cousin-source-vertical)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         export PRODIGY_DEV_COUSIN_PROBE_BIN="$(dirname "${prodigy_bin}")/prodigy_cousin_session_probe_container"
         export PRODIGY_DEV_COUSIN_SESSION_ONLY=1 PRODIGY_DEV_COUSIN_FAULT_SOURCE=1
         export PRODIGY_DEV_COUSIN_LIFECYCLE=source-horizontal-destination-vertical
         [[ ${runtime_qualification} != cousin-source-vertical ]] || export PRODIGY_DEV_COUSIN_LIFECYCLE=source-vertical-destination-horizontal
         exec timeout 900 bash "${script_dir}/prodigy_dev_pair_enrollment_qualification.sh" "${prodigy_bin}" "${mothership_bin}"
         ;;
      pair-endpoint)
         [[ "${two_cluster_coexistence}" == 0 ]] || fail "runtime qualification selects one scenario"
         exec bash "${script_dir}/prodigy_dev_pair_endpoint_qualification.sh" "${prodigy_bin}" "${mothership_bin}" \
            "$(dirname "${prodigy_bin}")/prodigy_pingpong_container"
         ;;
      *) fail "unknown runtime qualification scenario: ${runtime_qualification}" ;;
   esac
fi
if [[ "${two_cluster_coexistence}" == 1 ]]
then
   exec "${script_dir}/prodigy_dev_two_cluster_coexistence.sh" "${prodigy_bin}" "${mothership_bin}"
fi

tmpdir="$(mktemp -d "${repo_root}/.run/prodigy-dev-harness.XXXXXX")"
provider_tmp=
if [[ -n "${mothership_update_prodigy_input}" ]]
then
   # Each simulated machine sees the provider workspace at this same absolute
   # path. The bundle installer rotates and retires /root/prodigy as one tree.
   if [[ -z "${workspace_root}" ]]
   then
      provider_tmp="$(mktemp -d /tmp/prodigy-dev-provider.XXXXXX)"
      workspace_root="${provider_tmp}/workspace"
   fi
   case "$(realpath -m -- "${workspace_root}")" in
      /root/prodigy|/root/prodigy/*|/root/prodigy.prev|/root/prodigy.prev/*|/root/prodigy.new|/root/prodigy.new/*)
         fail "upgrade provider workspace overlaps a machine installation"
         ;;
   esac
elif [[ -z "${workspace_root}" ]]
then
   workspace_root="${tmpdir}/workspace"
fi
[[ "${workspace_root}" == /* ]] || fail "workspace root must be absolute"
provider_manifest="${workspace_root}/test-cluster-manifest.json"
if [[ -z "${manifest_path}" ]]
then
   manifest_path="${provider_manifest}"
fi
cluster_name="harness-$$-${RANDOM}"
if [[ "${adjacent_clean}" == 1 ]]; then
   export XDG_DATA_HOME="${tmpdir}/xdg"
   export PRODIGY_MOTHERSHIP_TIDESDB_PATH="${tmpdir}/mothership.tidesdb"
else
   export PRODIGY_MOTHERSHIP_TIDESDB_PATH="${PRODIGY_MOTHERSHIP_TIDESDB_PATH:-${tmpdir}/mothership.tidesdb}"
fi
create_log="${tmpdir}/create.log"
cluster_created=0
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
update_command_pid=

copy_observation_logs()
{
   [[ -s "${provider_manifest}" ]] || return 0
   mkdir -p "${tmpdir}/logs"
   while IFS=$'\t' read -r index role log_path
   do
      [[ -r "${log_path}" ]] || continue
      cp -p "${log_path}" "${tmpdir}/logs/machine${index}.${role}.stdout.log"
   done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog] | @tsv' "${provider_manifest}")
   cp -p "${provider_manifest}" "${tmpdir}/test-cluster-manifest.json" 2>/dev/null || true
}

cleanup()
{
   local status="$?"
   local preserve_tmp="${keep_tmp}"
   local cleanup_failure=
   local remove_status=0
   local observation_logs_copied=0
   trap - EXIT HUP INT TERM
   set +e
   [[ "${status}" -eq 0 ]] || preserve_tmp=1
   if [[ -n "${update_command_pid}" ]] && kill -0 "${update_command_pid}" >/dev/null 2>&1
   then
      kill "${update_command_pid}" >/dev/null 2>&1 || true
      wait "${update_command_pid}" >/dev/null 2>&1 || true
   fi

   preserve_observation_logs()
   {
      [[ "${observation_logs_copied}" == 1 ]] && return
      copy_observation_logs
      observation_logs_copied=1
   }

   if [[ "${preserve_tmp}" == 1 ]]
   then
      preserve_observation_logs
   fi
   if [[ "${cluster_created}" == 1 ]]
   then
      "${mothership_bin}" removeCluster "${cluster_name}" >"${tmpdir}/remove.log" 2>&1 || remove_status="$?"
      if [[ "${remove_status}" -ne 0 ]]
      then
         cleanup_failure="removeCluster exited with status ${remove_status}"
      elif ! rg -q '(^|[[:space:]])removeCluster success=1([[:space:]]|$)' "${tmpdir}/remove.log"
      then
         cleanup_failure="removeCluster did not report exact success receipt"
      fi
      if [[ -n "${cleanup_failure}" ]]
      then
         preserve_tmp=1
         preserve_observation_logs
      fi
   fi
   if [[ -n "${provider_tmp}" ]]
   then
      rmdir "${provider_tmp}" 2>/dev/null || echo "DEBUG: retained provider workspace ${workspace_root}" >&2
   fi
   if [[ "${manifest_path}" != "${provider_manifest}" && -L "${manifest_path}" ]]
   then
      rm -f "${manifest_path}"
   fi
   if [[ "${preserve_tmp}" == 1 ]]
   then
      echo "DEBUG: preserved tmpdir ${tmpdir}"
   else
      rm -rf "${tmpdir}"
   fi
   if [[ -n "${cleanup_failure}" ]]
   then
      echo "FAIL: ${cleanup_failure}" >&2
      [[ "${status}" -ne 0 ]] || status=1
   fi
   exit "${status}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

policies="${PRODIGY_DEV_CONFIGURE_OS_UPDATE_POLICIES_JSON:-[]}"
if [[ "${policies}" == '[]' && -n "${PRODIGY_DEV_CONFIGURE_TARGET_OS_ID:-}" && -n "${PRODIGY_DEV_CONFIGURE_TARGET_OS_VERSION_ID:-}" && -n "${PRODIGY_DEV_CONFIGURE_OS_UPDATE_COMMAND:-}" ]]
then
   policies="$(jq -nc \
      --arg osID "${PRODIGY_DEV_CONFIGURE_TARGET_OS_ID}" \
      --arg target "${PRODIGY_DEV_CONFIGURE_TARGET_OS_VERSION_ID}" \
      --arg command "${PRODIGY_DEV_CONFIGURE_OS_UPDATE_COMMAND}" \
      --arg include "${PRODIGY_DEV_CONFIGURE_INCLUDE_VMS_IN_OS_UPDATES:-1}" \
      '[{osID:$osID,targetVersionID:$target,command:$command,includeVMs:($include == "1")}]')"
fi
jq -e 'type == "array"' <<< "${policies}" >/dev/null || fail "OS update policies JSON is invalid"

create_request="$(jq -nc \
   --arg name "${cluster_name}" \
   --arg workspace "${workspace_root}" \
   --arg family "${brain_bootstrap_family}" \
   --arg transport "${internal_transport_profile}" \
   --arg fake "${enable_fake_ipv4_boundary}" \
   --arg enabled "${PRODIGY_DEV_CONFIGURE_OS_UPDATES_ENABLED:-0}" \
   --argjson machines "${machines}" \
   --argjson brains "${brains}" \
   --argjson cores "${test_machine_logical_cores}" \
   --argjson memory "${test_machine_memory_mb}" \
   --argjson storage "${test_machine_storage_mb}" \
   --argjson mtu "${inter_container_mtu}" \
   --argjson autoscale "${mothership_autoscale_interval_seconds}" \
   --argjson policies "${policies}" \
   --argjson drains "${PRODIGY_DEV_CONFIGURE_MAX_OS_DRAINS:-1}" \
   --argjson cadence "${PRODIGY_DEV_CONFIGURE_MACHINE_UPDATE_CADENCE_MINS:-15}" \
   '{
      name:$name,
      deploymentMode:"test",
      internalTransportProfile:$transport,
      nBrains:$brains,
      autoscaleIntervalSeconds:$autoscale,
      machineSchemas:[{schema:"test-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],
      test:{
         workspaceRoot:$workspace,
         machineCount:$machines,
         machineLogicalCores:$cores,
         machineMemoryMB:$memory,
         machineStorageMB:$storage,
         brainBootstrapFamily:$family,
         enableFakeIpv4Boundary:($fake == "1"),
         interContainerMTU:$mtu
      },
      osUpdatePolicies:$policies,
      osUpdatesEnabled:($enabled == "1"),
      maxOSDrains:$drains,
      machineUpdateCadenceMins:$cadence
   }')"

if ! "${mothership_bin}" createCluster "${create_request}" ${test_initial_bundle:+"${test_initial_bundle}"} >"${create_log}" 2>&1
then
   if rg -q "^createCluster success=0 created=1 name=${cluster_name} failure=" "${create_log}"
   then
      cluster_created=1
   fi
   sed -n '1,260p' "${create_log}" >&2
   fail "Mothership could not create the test cluster"
fi
cluster_created=1

for _ in $(seq 1 600)
do
   [[ -s "${provider_manifest}" ]] && break
   sleep 0.1
done
[[ -s "${provider_manifest}" ]] || fail "Mothership did not publish the test-cluster manifest"
if [[ "${manifest_path}" != "${provider_manifest}" ]]
then
   mkdir -p "$(dirname "${manifest_path}")"
   ln -sfn "${provider_manifest}" "${manifest_path}"
fi

cluster_report_target="${cluster_name}"
if [[ "${adjacent_clean}" == 1 ]]; then
   timeout 8s "${mothership_bin}" printClusters >"${tmpdir}/adjacent-registry.log" || fail "could not read the created test cluster identity"
   cluster_report_target="$(awk -v name="name=${cluster_name}" '$1 == name && $2 ~ /^clusterUUID=/ {sub(/^clusterUUID=/, "", $2); print $2}' "${tmpdir}/adjacent-registry.log")"
   [[ "${cluster_report_target}" =~ ^0x[0-9a-f]{1,32}$ && ! "${cluster_report_target}" =~ ^0x0+$ ]] || fail "missing unique test cluster UUID"
fi

cluster_report()
{
   local output="$1"
   timeout 8s "${mothership_bin}" clusterReport "${cluster_report_target}" >"${output}" 2>&1
}

application_report()
{
   local application="$1"
   local output="$2"
   timeout 8s "${mothership_bin}" applicationReport "${cluster_name}" "${application}" >"${output}" 2>&1
}

container_logs()
{
   local application="$1"
   local output="$2"
   timeout 25s "${mothership_bin}" containerLogs "${cluster_name}" "${application}" >"${output}" 2>&1
}

report_healthy_count()
{
   rg -c '^[[:space:]]*Machine: state=healthy ' "$1" 2>/dev/null || true
}

report_ready_count()
{
   rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$1" 2>/dev/null || true
}

wait_cluster_healthy()
{
   local attempts="${1:-600}"
   local report="${tmpdir}/cluster-health.log"
   local healthy=0
   local ready=0
   for _ in $(seq 1 "${attempts}")
   do
      if cluster_report "${report}"
      then
         healthy="$(report_healthy_count "${report}")"
         ready="$(report_ready_count "${report}")"
         if [[ "${healthy:-0}" -ge "${machines}" && "${ready:-0}" -ge "${machines}" ]]
         then
            return 0
         fi
      fi
      sleep 0.2
   done
   sed -n '1,240p' "${report}" >&2 || true
   return 1
}

adjacent_complete_report_members()
{
   local report="$1" expected_version="$2" expected_digest="$3" output="$4"
   # ClusterStatusReport has no cluster UUID field: clusterReport's configured
   # target names the stored cluster, while this validates all reported member
   # UUIDs and every machine-local status line in one authenticated response.
   awk -v expected_machines="${machines}" -v expected_version="${expected_version}" -v expected_digest="${expected_digest}" '
      function finish_machine() {
         if (!in_machine) return
         if (!healthy_brain || identity_lines != 1 || lifecycle_lines != 1 || maintenance_lines != 1 ||
             inventory_lines != 1 || machine_uuid == "" || !ready || !target_bundle) invalid = 1
         if (machine_uuid != "") {
            if (++uuid_count[machine_uuid] != 1) invalid = 1
         }
      }
      /^nMachines: / {
         ++machine_count_lines
         if ($0 == "nMachines: " expected_machines) declared_machine_count = 1
         next
      }
      /^[[:space:]]*Machine: / {
         finish_machine()
         ++machine_blocks; in_machine = 1
         healthy_brain = ($0 ~ /^[[:space:]]*Machine: state=healthy role=brain([[:space:]]|$)/)
         machine_uuid = ""; ready = 0; target_bundle = 0
         identity_lines = lifecycle_lines = maintenance_lines = inventory_lines = 0
         next
      }
      /^[[:space:]]*identity uuid=/ {
         ++identity_lines
         identity_text = $0
         sub(/^[[:space:]]*identity uuid=/, "", identity_text)
         sub(/[[:space:]].*$/, "", identity_text)
         if (identity_text ~ /^0x[0-9a-f]+$/ && identity_text !~ /^0x0+$/ && length(identity_text) <= 34) {
            sub(/^0x0*/, "0x", identity_text); machine_uuid = identity_text
         }
         else invalid = 1
         next
      }
      /^[[:space:]]*lifecycle / {
         ++lifecycle_lines
         master_text = $0
         sub(/^.*currentMaster=/, "", master_text)
         sub(/[[:space:]].*$/, "", master_text)
         if ($0 ~ /controlPlaneReachable=1([[:space:]]|$)/ &&
             $0 ~ /runtimeReady=1([[:space:]]|$)/ && (master_text == "0" || master_text == "1")) {
            ready = 1; masters += master_text
         } else invalid = 1
         next
      }
      /^[[:space:]]*maintenance / {
         ++maintenance_lines
         if ($0 ~ ("runningProdigyVersion=" expected_version "([[:space:]]|$)") &&
             $0 ~ ("approvedBundleSHA256=" expected_digest "([[:space:]]|$)")) target_bundle = 1
         else invalid = 1
         next
      }
      /^[[:space:]]*collectedAtMs=/ {
         ++inventory_lines
         if ($0 !~ /[[:space:]]inventoryComplete=1([[:space:]]|$)/) invalid = 1
         next
      }
      END {
         finish_machine()
         if (machine_count_lines != 1 || !declared_machine_count || machine_blocks != expected_machines ||
             length(uuid_count) != expected_machines || masters != 1 || invalid) exit 1
         for (uuid in uuid_count) print uuid
      }
   ' "${report}" | sort -u >"${output}"
}

wait_adjacent_complete_report()
{
   local expected_version="$1" expected_digest="$2" expected_members="$3" receipt="$4"
   local deadline=$((SECONDS + 120)) report="${tmpdir}/adjacent-report-candidate.log" members="${tmpdir}/adjacent-report-candidate-members"
   while (( SECONDS < deadline ))
   do
      if cluster_report "${report}" && adjacent_complete_report_members "${report}" "${expected_version}" "${expected_digest}" "${members}"
      then
         if [[ -z "${expected_members}" ]] || cmp "${expected_members}" "${members}" >/dev/null
         then
            cp "${report}" "${receipt}"
            cp "${members}" "${receipt%.log}-members"
            return 0
         fi
      fi
      sleep 0.2
   done
   sed -n '1,240p' "${report}" >&2 || true
   return 1
}

initial_report="${tmpdir}/cluster-initial.log"
if [[ "${adjacent_clean}" == 1 ]]
then
   [[ -r "${test_initial_bundle}" ]] || fail "clean-adjacent requires a readable source bootstrap bundle"
   [[ "$(sha256sum "${test_initial_bundle}" | awk '{print $1}')" == "${adjacent_source_digest}" ]] || fail "clean-adjacent source bundle hash does not match bootstrap input"
   [[ "${adjacent_target_version}" -eq $((adjacent_source_version + 1)) && "${adjacent_source_digest}" != "${adjacent_target_digest}" ]] || fail "clean-adjacent release identities are invalid"
   wait_adjacent_complete_report "${adjacent_source_version}" "${adjacent_source_digest}" "" "${initial_report}" || fail "clean-adjacent source fleet did not produce one complete exact report"
   cp "${initial_report%.log}-members" "${tmpdir}/adjacent-source-members"
else
   wait_cluster_healthy || fail "test cluster did not become healthy"
   cluster_report "${initial_report}" || fail "initial cluster report failed"
fi

master_index_from_report()
{
   awk '
      /^[[:space:]]*Machine:/ {
         machine = 0
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value))
            machine = value[1] - 9
      }
      /^[[:space:]]*lifecycle / && /currentMaster=1/ {
         if (machine > 0) {
            print machine
            exit
         }
      }
   ' "$1"
}

brain_indices_from_report()
{
   awk '
      /^[[:space:]]*Machine:/ && /role=brain/ {
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value))
            print value[1] - 9
      }
   ' "$1" | sort -n
}

deployed_indices_from_report()
{
   awk '
      /^[[:space:]]*Machine:/ {
         machine = 0
         if (match($0, /10[.]0[.]0[.]([0-9]+)/, value))
            machine = value[1] - 9
      }
      /^[[:space:]]*placement / && /containers=[^ ]/ {
         if (machine > 0) print machine
      }
   ' "$1" | sort -nu
}

initial_master="$(master_index_from_report "${initial_report}")"
[[ -n "${initial_master}" ]] || fail "cluster has no single reported master"
echo "MOTHERSHIP_BOOTSTRAP success cluster=${cluster_name} masterIndex=${initial_master} machines=${machines} brains=${brains}"

if [[ "${runner_mode}" == persistent ]]
then
   while true
   do
      sleep 0.5
   done
fi

application_name_for_plan()
{
   local plan="$1"
   local value
   value="$(jq -r '.config.applicationID // empty' "${plan}")"
   case "${value}" in
      '${application:'*'}'|'${app:'*'}')
         value="${value#*:}"
         echo "${value%\}}"
         return
         ;;
   esac
   case "${value}" in
      1) echo DNS ;;
      2) echo Pulse ;;
      3) echo Hot ;;
      4) echo Cold ;;
      5) echo Radar ;;
      6) echo Nametag ;;
      7) echo Telnyx ;;
      8) echo AppleNotifs ;;
      10) echo Truth ;;
      *)
         if [[ "${value}" =~ ^[1-9][0-9]*$ ]]
         then
            echo "HarnessApp.${value}"
         else
            echo "HarnessApp.$(basename "${plan}" | tr -cd 'A-Za-z0-9._-')"
         fi
         ;;
   esac
}

resolved_plan=
resolved_application=
prepare_plan()
{
   local plan="$1"
   local label="$2"
   [[ -r "${plan}" ]] || fail "deployment plan is not readable: ${plan}"
   jq -e 'type == "object" and (.config | type == "object")' "${plan}" >/dev/null || fail "deployment plan is invalid: ${plan}"
   resolved_application="$(application_name_for_plan "${plan}")"
   local requested
   requested="$(jq -r '.config.applicationID | select(type == "number") // empty' "${plan}")"
   local request
   request="$(jq -nc --arg name "${resolved_application}" --arg requested "${requested}" \
      '{applicationName:$name} + (if $requested == "" then {} else {requestedApplicationID:($requested|tonumber)} end)')"
   local reserve_log="${tmpdir}/reserve-application-${label}.log"
   local reserved=
   for _ in $(seq 1 "${PRODIGY_DEV_RESERVE_ATTEMPTS:-8}")
   do
      if "${mothership_bin}" reserveApplicationID "${cluster_name}" "${request}" >"${reserve_log}" 2>&1 &&
         rg -q 'reserveApplicationID success=1' "${reserve_log}"
      then
         reserved="$(rg -m1 -o 'appID=[0-9]+' "${reserve_log}" | sed 's/appID=//')"
         break
      fi
      sleep 0.2
   done
   [[ "${reserved}" =~ ^[1-9][0-9]*$ ]] || {
      sed -n '1,180p' "${reserve_log}" >&2
      fail "application ID reservation failed for ${plan}"
   }

   resolved_plan="${tmpdir}/plan-${label}.json"
   jq --argjson applicationID "${reserved}" '
      .config.applicationID = $applicationID
      | if ((.tls? | type) == "object" and (.tls | has("applicationID"))) then .tls.applicationID = $applicationID else . end
      | if ((.apiCredentials? | type) == "object" and (.apiCredentials | has("applicationID"))) then .apiCredentials.applicationID = $applicationID else . end
   ' "${plan}" >"${resolved_plan}"

   local kind=stateless
   if [[ "$(jq -r '.isStateful // false' "${plan}")" == true || "$(jq -r '.config.type // ""' "${plan}")" == ApplicationType::stateful ]]
   then
      kind=stateful
   fi
   local ref
   while IFS= read -r ref
   do
      [[ -n "${ref}" ]] || continue
      local body="${ref#*:}"
      body="${body%\}}"
      [[ "${body}" == */* ]] || fail "invalid symbolic service reference: ${ref}"
      local app="${body%%/*}"
      local service="${body#*/}"
      service="${service%.group[0-9]*}"
      local service_request
      if [[ "${app}" == "${resolved_application}" ]]
      then
         service_request="$(jq -nc --arg app "${app}" --arg service "${service}" --arg kind "${kind}" --argjson appID "${reserved}" \
            '{applicationName:$app,applicationID:$appID,serviceName:$service,kind:$kind}')"
      else
         service_request="$(jq -nc --arg app "${app}" --arg service "${service}" --arg kind "${kind}" \
            '{applicationName:$app,serviceName:$service,kind:$kind}')"
      fi
      local service_log="${tmpdir}/reserve-service-${label}-$(tr '/ ' '__' <<< "${body}").log"
      if ! "${mothership_bin}" reserveServiceID "${cluster_name}" "${service_request}" >"${service_log}" 2>&1 ||
         ! rg -q 'reserveServiceID success=1' "${service_log}"
      then
         sed -n '1,180p' "${service_log}" >&2
         fail "service ID reservation failed for ${body}"
      fi
   done < <(jq -r '.. | objects | .service? // empty | select(type == "string") | select(test("^\\$\\{(service|svc):[^}]+\\}$"))' "${plan}")
}

deploy_one()
{
   local label="$1"
   local plan="$2"
   local blob="$3"
   local expect_accept="$4"
   local expect_text="$5"
   [[ -r "${blob}" ]] || fail "container artifact is not readable: ${blob}"
   prepare_plan "${plan}" "${label}"
   local payload
   payload="$(jq -c . "${resolved_plan}")"
   local output="${tmpdir}/deploy-${label}.log"
   local status=0
   "${mothership_bin}" deploy "${cluster_name}" "${payload}" "${blob}" >"${output}" 2>&1 || status=$?
   if [[ "${expect_accept}" == 1 && "${status}" -ne 0 ]]
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} was rejected"
   fi
   if [[ "${expect_accept}" == 0 && "${status}" -eq 0 ]]
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} was unexpectedly accepted"
   fi
   if [[ -n "${expect_text}" ]] && ! rg -Fq "${expect_text}" "${output}"
   then
      sed -n '1,240p' "${output}" >&2
      fail "deployment ${label} output omitted expected text"
   fi
   echo "MOTHERSHIP_DEPLOY label=${label} accepted=${expect_accept} application=${resolved_application}"
}

container_log_receipt_until()
{
   local label="$1"
   local specification="$2"
   local attempts="${PRODIGY_DEV_CONTAINER_LOG_RECEIPT_ATTEMPTS:-60}"
   local application output attempt receipt_line receipt_matches receipt_index receipt_field receipt_token field_matches
   local -a receipt_parts receipt_tokens
   IFS='|' read -r -a receipt_parts <<< "${specification}"
   application="${receipt_parts[0]:-}"
   [[ "${application}" =~ ^[0-9]+$ && "${#receipt_parts[@]}" -gt 1 ]] || return 1
   # containerLogs resolves a registered name. Keep the explicit ID fence,
   # then use the same name resolved by the immediately preceding deployment.
   [[ -n "${resolved_application}" && -r "${resolved_plan}" &&
      "$(jq -r '.config.applicationID' "${resolved_plan}")" == "${application}" ]] || return 1

   for attempt in $(seq 1 "${attempts}")
   do
      output="${tmpdir}/container-receipt-${label}-${application}-${attempt}.log"
      if container_logs "${resolved_application}" "${output}"
      then
         while IFS= read -r receipt_line
         do
            receipt_matches=1
            for ((receipt_index = 1; receipt_index < ${#receipt_parts[@]}; ++receipt_index))
            do
               receipt_field="${receipt_parts[receipt_index]}"
               field_matches=0
               read -r -a receipt_tokens <<< "${receipt_line}"
               for receipt_token in "${receipt_tokens[@]}"
               do
                  if [[ -n "${receipt_field}" && ( ( "${receipt_field}" != *= && "${receipt_token}" == "${receipt_field}" ) ||
                        ( "${receipt_field}" == *= && "${receipt_token}" == "${receipt_field}"?* ) ) ]]
                  then
                     field_matches=1
                     break
                  fi
               done
               [[ "${field_matches}" == 1 ]] || { receipt_matches=0; break; }
            done
            if [[ "${receipt_matches}" == 1 ]]
            then
               echo "CONTAINER_LOG_RECEIPT_ASSERT success label=${label} application=${application}"
               return 0
            fi
         done < "${output}"
      fi
      sleep 0.2
   done
   return 1
}

if [[ -n "${deploy_plan_json}" || -n "${deploy_container_zstd}" ]]
then
   [[ -n "${deploy_plan_json}" && -n "${deploy_container_zstd}" ]] || fail "primary deployment requires both plan and container"
   deploy_one primary "${deploy_plan_json}" "${deploy_container_zstd}" "${deploy_expect_accept}" "${deploy_expect_text}"
fi
if [[ -n "${deploy_second_plan_json}" || -n "${deploy_second_container_zstd}" ]]
then
   [[ -n "${deploy_second_plan_json}" && -n "${deploy_second_container_zstd}" ]] || fail "second deployment requires both plan and container"
   sleep "${deploy_second_start}"
   deploy_one second "${deploy_second_plan_json}" "${deploy_second_container_zstd}" "${deploy_second_expect_accept}" "${deploy_second_expect_text}"
fi
if [[ -n "${deploy_second_container_log_receipt}" ]]
then
   container_log_receipt_until second "${deploy_second_container_log_receipt}" || fail "second deployment container receipt did not arrive"
fi
if [[ -n "${deploy_third_plan_json}" || -n "${deploy_third_container_zstd}" ]]
then
   [[ -n "${deploy_third_plan_json}" && -n "${deploy_third_container_zstd}" ]] || fail "third deployment requires both plan and container"
   sleep "${deploy_third_start}"
   deploy_one third "${deploy_third_plan_json}" "${deploy_third_container_zstd}" "${deploy_third_expect_accept}" "${deploy_third_expect_text}"
fi

probe_once()
{
   local require_all="$1"
   local successes=0
   local index
   for index in $(seq 1 "${machines}")
   do
      local address="10.0.0.$((9 + index))"
      if timeout 3s "${mothership_bin}" probeTestCluster "${cluster_name}" "${address}" "${deploy_ping_port}" "${deploy_ping_payload}" "${deploy_ping_expect}" 1500 0 >/dev/null 2>&1
      then
         successes=$((successes + 1))
      elif [[ "${require_all}" == 1 ]]
      then
         return 1
      fi
   done
   [[ "${successes}" -gt 0 ]]
}

probe_until_ready()
{
   local require_all="$1"
   local attempts="${PRODIGY_DEV_DEPLOY_PING_ATTEMPTS:-180}"
   for _ in $(seq 1 "${attempts}")
   do
      probe_once "${require_all}" && return 0
      sleep 0.2
   done
   return 1
}

select_deployment_block()
{
   local report="$1"
   local block="$2"
   awk -v want="${deploy_report_version_id}" -v minimum="${deploy_report_version_min}" '
      /^[[:space:]]*versionID:/ {
         version = $2 + 0
         if (selected) exit
         if (want == 0 || (minimum == 0 && version == want) || (minimum == 1 && version >= want))
            selected = 1
      }
      selected { print }
   ' "${report}" >"${block}"
   [[ -s "${block}" ]]
}

block_scalar()
{
   local key="$1"
   local block="$2"
   local value
   value="$(rg -m1 -o "${key}:[[:space:]]*[0-9]+" "${block}" 2>/dev/null | sed -E 's/.*:[[:space:]]*//' || true)"
   echo "${value:-0}"
}

scaler_satisfied()
{
   local block="$1"
   [[ -z "${deploy_report_require_scaler}" ]] && return 0
   awk -v wanted="${deploy_report_require_scaler}" -v minimum="${deploy_report_require_scaler_value_min}" '
      /^[[:space:]]*name:/ {
         name = $0
         sub(/^[[:space:]]*name:[[:space:]]*/, "", name)
      }
      /^[[:space:]]*(nvalue|value):/ && name == wanted {
         value = $0
         sub(/^[[:space:]]*(nvalue|value):[[:space:]]*/, "", value)
         if ((value + 0) >= (minimum + 0)) found = 1
      }
      END { exit(found ? 0 : 1) }
   ' "${block}"
}

runtime_resources_satisfied()
{
   local block="$1"
   local seen=0
   local max_cores=0
   local max_memory=0
   local max_storage=0
   while read -r cores memory storage
   do
      seen=1
      [[ "${cores}" -ge "${deploy_report_runtime_cores_min}" ]] || return 1
      [[ "${memory}" -ge "${deploy_report_runtime_memory_min_mb}" ]] || return 1
      [[ "${storage}" -ge "${deploy_report_runtime_storage_min_mb}" ]] || return 1
      (( cores > max_cores )) && max_cores="${cores}"
      (( memory > max_memory )) && max_memory="${memory}"
      (( storage > max_storage )) && max_storage="${storage}"
   done < <(sed -n -E 's/.*containerRuntime: cores=([0-9]+) memMB=([0-9]+) storMB=([0-9]+).*/\1 \2 \3/p' "${block}")
   if [[ "${deploy_report_runtime_cores_min}" -gt 0 || "${deploy_report_runtime_memory_min_mb}" -gt 0 || "${deploy_report_runtime_storage_min_mb}" -gt 0 || "${deploy_report_runtime_cores_max_min}" -gt 0 || "${deploy_report_runtime_memory_max_min_mb}" -gt 0 || "${deploy_report_runtime_storage_max_min_mb}" -gt 0 ]]
   then
      [[ "${seen}" == 1 ]] || return 1
   fi
   [[ "${max_cores}" -ge "${deploy_report_runtime_cores_max_min}" &&
      "${max_memory}" -ge "${deploy_report_runtime_memory_max_min_mb}" &&
      "${max_storage}" -ge "${deploy_report_runtime_storage_max_min_mb}" ]]
}

wait_application_report()
{
   [[ -n "${deploy_report_application}" ]] || return 0
   local phase="${1:-initial}"
   local report="${tmpdir}/application-report.log"
   local block="${tmpdir}/application-deployment.log"
   if [[ "${phase}" != initial ]]
   then
      report="${tmpdir}/application-${phase}-report.log"
      block="${tmpdir}/application-${phase}-deployment.log"
   fi
   # Retain the observed transition peaks when requiring fresh recovery health.
   local peak_healthy="${application_report_peak_healthy:-0}"
   local peak_target="${application_report_peak_target:-0}"
   local peak_deployed="${application_report_peak_deployed:-0}"
   local peak_shards="${application_report_peak_shards:-0}"
   local started="$(date +%s%3N)"
   local stable_since=0
   local attempt
   for attempt in $(seq 1 "${deploy_report_attempts}")
   do
      if application_report "${deploy_report_application}" "${report}" && select_deployment_block "${report}" "${block}"
      then
         if rg -q '^[[:space:]]*state: DeploymentState::failed$' "${block}"
         then
            sed -n '1,260p' "${report}" >&2
            return 1
         fi
         local healthy target deployed shards crashes
         healthy="$(block_scalar nHealthy "${block}")"
         target="$(block_scalar nTarget "${block}")"
         deployed="$(block_scalar nDeployed "${block}")"
         shards="$(block_scalar nShardGroups "${block}")"
         crashes="$(block_scalar nCrashes "${block}")"
         (( healthy > peak_healthy )) && peak_healthy="${healthy}"
         (( target > peak_target )) && peak_target="${target}"
         (( deployed > peak_deployed )) && peak_deployed="${deployed}"
         (( shards > peak_shards )) && peak_shards="${shards}"

         local current_ok=1
         [[ "${healthy}" -ge "${deploy_report_min_healthy}" ]] || current_ok=0
         [[ "${target}" -ge "${deploy_report_min_target}" ]] || current_ok=0
         [[ "${deployed}" -ge "${deploy_report_min_deployed}" ]] || current_ok=0
         [[ "${shards}" -ge "${deploy_report_min_shard_groups}" ]] || current_ok=0
         [[ "${peak_healthy}" -ge "${deploy_report_max_healthy_min}" ]] || current_ok=0
         [[ "${peak_target}" -ge "${deploy_report_max_target_min}" ]] || current_ok=0
         [[ "${peak_deployed}" -ge "${deploy_report_max_deployed_min}" ]] || current_ok=0
         [[ "${peak_shards}" -ge "${deploy_report_max_shard_groups_min}" ]] || current_ok=0
         [[ "${healthy}" -ge "${deploy_report_final_healthy_min}" ]] || current_ok=0
         [[ "${deploy_report_final_healthy_max}" == -1 || "${healthy}" -le "${deploy_report_final_healthy_max}" ]] || current_ok=0
         [[ "${deploy_report_final_target_max}" == -1 || "${target}" -le "${deploy_report_final_target_max}" ]] || current_ok=0
         [[ "${deploy_report_final_deployed_max}" == -1 || "${deployed}" -le "${deploy_report_final_deployed_max}" ]] || current_ok=0
         [[ "${deploy_report_final_shard_groups_max}" == -1 || "${shards}" -le "${deploy_report_final_shard_groups_max}" ]] || current_ok=0
         [[ "${deploy_report_max_crashes_max}" == -1 || "${crashes}" -le "${deploy_report_max_crashes_max}" ]] || current_ok=0
         runtime_resources_satisfied "${block}" || current_ok=0
         scaler_satisfied "${block}" || current_ok=0

         local now elapsed stable
         now="$(date +%s%3N)"
         elapsed=$((now - started))
         if [[ "${current_ok}" == 1 && "${elapsed}" -ge "${deploy_report_floor_min_runtime_ms}" ]]
         then
            [[ "${stable_since}" -gt 0 ]] || stable_since="${now}"
            stable=$((now - stable_since))
            if [[ "${stable}" -ge "${deploy_report_success_hold_ms}" ]]
            then
               application_report_peak_healthy="${peak_healthy}"
               application_report_peak_target="${peak_target}"
               application_report_peak_deployed="${peak_deployed}"
               application_report_peak_shards="${peak_shards}"
               echo "APPLICATION_REPORT_ASSERT success application=${deploy_report_application} phase=${phase} healthy=${healthy} target=${target} deployed=${deployed} shards=${shards} crashes=${crashes}"
               return 0
            fi
         else
            stable_since=0
         fi
      else
         # A missing observation breaks the continuous healthy hold window.
         stable_since=0
      fi

      if [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 && ( "${deploy_report_traffic_burst}" -gt 1 || -n "${deploy_report_require_scaler}" ) ]]
      then
         for _ in $(seq 1 "${deploy_report_traffic_burst}")
         do
            probe_once 0 || true
         done
      fi
      printf -v poll_sleep '%d.%03d' "$((deploy_report_poll_interval_ms / 1000))" "$((deploy_report_poll_interval_ms % 1000))"
      sleep "${poll_sleep}"
   done
   sed -n '1,260p' "${report}" >&2 || true
   return 1
}

if wait_application_report
then
   if [[ -n "${deploy_report_application}" ]]
   then
      container_logs "${deploy_report_application}" "${tmpdir}/container-logs.log" || fail "Mothership could not read container logs through the production control path"
      rg -q '^container=.* state=(running|failed) ' "${tmpdir}/container-logs.log" || fail "Mothership returned no container log entries"
      echo "MOTHERSHIP_CONTAINER_LOGS success application=${deploy_report_application}"
   fi
else
   if [[ -n "${deploy_report_application}" ]]
   then
      container_logs "${deploy_report_application}" "${tmpdir}/container-logs.log" || true
      sed -n '1,260p' "${tmpdir}/container-logs.log" >&2 || true
   fi
   fail "application report constraints were not satisfied"
fi

if [[ -n "${deploy_fourth_plan_json}" || -n "${deploy_fourth_container_zstd}" ]]
then
   [[ -n "${deploy_fourth_plan_json}" && -n "${deploy_fourth_container_zstd}" ]] || fail "fourth deployment requires both plan and container"
   sleep "${deploy_fourth_start}"
   deploy_one fourth "${deploy_fourth_plan_json}" "${deploy_fourth_container_zstd}" "${deploy_fourth_expect_accept}" "${deploy_fourth_expect_text}"
fi
if [[ -n "${deploy_fourth_container_log_receipt}" ]]
then
   container_log_receipt_until fourth "${deploy_fourth_container_log_receipt}" || fail "fourth deployment container receipt did not arrive"
fi

if [[ "${deploy_ping_port}" -gt 0 && "${deploy_skip_probe}" == 0 && "${PRODIGY_DEV_DEPLOY_SKIP_FINAL_PING:-0}" != 1 && "${deploy_ping_after_fault}" == 0 ]]
then
   probe_until_ready "${deploy_ping_all}" || fail "deployment probe did not become ready"
   echo "DEPLOY_PING success port=${deploy_ping_port}"
fi

run_update_admission()
{
   [[ -n "${mothership_plan_upgrade_target_bundle}" ]] || return 0
   local output="${tmpdir}/plan-upgrade.log"
   if ! "${mothership_bin}" planUpgrade "${cluster_name}" \
      "${mothership_plan_upgrade_target_bundle}" \
      "${mothership_plan_upgrade_source_bundle}" \
      "${mothership_plan_upgrade_operation_id}" >"${output}" 2>&1
   then
      sed -n '1,240p' "${output}" >&2
      fail "planUpgrade rejected the source/target admission"
   fi
   rg -q 'planUpgrade success=1 eligible=1' "${output}" || {
      sed -n '1,240p' "${output}" >&2
      fail "planUpgrade did not persist an eligible admission"
   }
   echo "MOTHERSHIP_UPDATE_ADMISSION success operationID=${mothership_plan_upgrade_operation_id}"
}

run_update_continuity_sample()
{
   local sample="$1"
   local report="${tmpdir}/update-application-${sample}.log"
   if probe_once "${deploy_ping_all}"
   then
      update_continuity_successes=$((update_continuity_successes + 1))
   else
      update_continuity_failures=$((update_continuity_failures + 1))
   fi
   if ! application_report "${deploy_report_application}" "${report}" || rg -q '^[[:space:]]*state: DeploymentState::failed$' "${report}"
   then
      update_continuity_failures=$((update_continuity_failures + 1))
   fi
}

if [[ -n "${mothership_update_prodigy_input}" ]]
then
   run_update_admission
   sleep "${mothership_update_start}"
   update_before="$(date +%s%3N)"
   if [[ "${update_continuity_probe}" == 1 ]]
   then
      update_continuity_successes=0
      update_continuity_failures=0
      update_continuity_sample=0
      timeout --preserve-status "${update_command_timeout}"s \
         "${mothership_bin}" updateProdigy "${cluster_name}" "${mothership_update_prodigy_input}" "${mothership_plan_upgrade_operation_id}" >"${tmpdir}/update.log" 2>&1 &
      update_command_pid="$!"
      while kill -0 "${update_command_pid}" >/dev/null 2>&1
      do
         update_continuity_sample=$((update_continuity_sample + 1))
         run_update_continuity_sample "${update_continuity_sample}"
         printf -v update_probe_sleep '%d.%03d' "$((update_continuity_probe_interval_ms / 1000))" "$((update_continuity_probe_interval_ms % 1000))"
         sleep "${update_probe_sleep}"
      done
      update_status=0
      wait "${update_command_pid}" || update_status="$?"
      update_command_pid=
      if [[ "${update_status}" -ne 0 ]]
      then
         sed -n '1,240p' "${tmpdir}/update.log" >&2
         fail "updateProdigy failed"
      fi
      [[ "${update_continuity_successes}" -gt 0 ]] || fail "no successful application probe occurred while updateProdigy was in progress"
      [[ "${update_continuity_failures}" -le "${update_continuity_max_failures}" ]] ||
         fail "application continuity failures exceeded update budget: ${update_continuity_failures}/${update_continuity_max_failures}"
      echo "UPDATE_CONTINUITY success=${update_continuity_successes} failures=${update_continuity_failures}"
   else
      timeout --preserve-status "${update_command_timeout}"s \
         "${mothership_bin}" updateProdigy "${cluster_name}" "${mothership_update_prodigy_input}" "${mothership_plan_upgrade_operation_id}" >"${tmpdir}/update.log" 2>&1 || {
         sed -n '1,240p' "${tmpdir}/update.log" >&2
         fail "updateProdigy failed"
      }
   fi
   if [[ "${adjacent_clean}" == 1 ]]
   then
      wait_adjacent_complete_report "${adjacent_target_version}" "${adjacent_target_digest}" \
         "${tmpdir}/adjacent-source-members" "${tmpdir}/adjacent-target-receipt.log" ||
         fail "clean-adjacent target fleet did not produce one complete exact report"
      echo "CLEAN_VERSION_TRANSITION cluster=${cluster_report_target} operation=${mothership_plan_upgrade_operation_id} sourceVersion=${adjacent_source_version} sourceBundle=${adjacent_source_digest} targetVersion=${adjacent_target_version} targetBundle=${adjacent_target_digest} readyBrains=3 masters=1"
   else
      wait_cluster_healthy || fail "cluster did not recover after updateProdigy"
   fi
   update_after="$(date +%s%3N)"
   [[ $((update_after - update_before)) -le "${update_order_budget_ms}" || "${update_order_budget_ms}" -eq 0 ]] || fail "updateProdigy exceeded its completion budget"
fi

emit_spin_snapshot()
{
   local pairs=
   local index
   for index in $(seq 1 "${machines}")
   do
      local log_path
      log_path="$(jq -r --argjson index "${index}" '.nodes[] | select(.index == $index) | .stdoutLog' "${provider_manifest}")"
      local count=0
      if [[ -r "${log_path}" ]]
      then
         count="$(rg -c -F 'neuron spinContainer deploymentID=' "${log_path}" 2>/dev/null || true)"
      fi
      [[ -z "${pairs}" ]] || pairs+=,
      pairs+="${index}:${count:-0}"
   done
   echo "DEPLOY_SPIN_SNAPSHOT hosts=${machines} counts=${pairs}"
}

resolve_fault_targets()
{
   local specification="$1"
   local report="${tmpdir}/fault-target-report.log"
   cluster_report "${report}" || return 1
   local master
   master="$(master_index_from_report "${report}")"
   case "${specification}" in
      master)
         [[ -n "${master}" ]] || return 1
         echo "${master}"
         ;;
      follower1|follower2)
         local wanted=1
         [[ "${specification}" == follower1 ]] || wanted=2
         mapfile -t followers < <(brain_indices_from_report "${report}" | awk -v master="${master}" '$1 != master')
         [[ "${#followers[@]}" -ge "${wanted}" ]] || return 1
         echo "${followers[$((wanted - 1))]}"
         ;;
      deployed)
         local deployed
         deployed="$(deployed_indices_from_report "${report}" | paste -sd, -)"
         [[ -n "${deployed}" ]] || return 1
         echo "${deployed}"
         ;;
      *)
         [[ "${specification}" =~ ^[0-9]+(,[0-9]+)*$ ]] || return 1
         local index
         IFS=, read -r -a indices <<< "${specification}"
         for index in "${indices[@]}"
         do
            [[ "${index}" -ge 1 && "${index}" -le "${machines}" ]] || return 1
         done
         echo "${specification}"
         ;;
   esac
}

if [[ -n "${fault_targets}" ]]
then
   sleep "${fault_start}"
   fault_report="${tmpdir}/fault-baseline.log"
   cluster_report "${fault_report}" || fail "could not report cluster before fault"
   fault_baseline_master="$(master_index_from_report "${fault_report}")"
   resolved_fault_targets="$(resolve_fault_targets "${fault_targets}")" || fail "could not resolve fault targets: ${fault_targets}"
   emit_spin_snapshot
   echo "FAULT_BASELINE index=${fault_baseline_master}"
   echo "FAULT_PLAN mode=${fault_mode} targets=${resolved_fault_targets} duration=${fault_duration}s"
   duration_ms=$((fault_duration * 1000))
   down_ms=$((fault_down * 1000))
   up_ms=$((fault_up * 1000))
   fault_log="${tmpdir}/fault.log"
   fault_started="$(date +%s%3N)"
   "${mothership_bin}" faultTestCluster "${cluster_name}" "${fault_mode}" "${resolved_fault_targets}" "${duration_ms}" "${fault_cycles}" "${down_ms}" "${up_ms}" >"${fault_log}" 2>&1 &
   fault_pid="$!"
   echo "FAULT_APPLIED mode=${fault_mode} targets=${resolved_fault_targets}"
   sleep 0.2
   fault_changed=0
   fault_none=0
   first_change_ms=0
   monitor_deadline=$((fault_started + (fault_duration > 0 ? fault_duration * 1000 : post_fault_window * 1000)))
   while kill -0 "${fault_pid}" >/dev/null 2>&1 || [[ "$(date +%s%3N)" -lt "${monitor_deadline}" ]]
   do
      sample="${tmpdir}/fault-sample.log"
      if cluster_report "${sample}"
      then
         sample_master="$(master_index_from_report "${sample}")"
         if [[ -z "${sample_master}" ]]
         then
            fault_none=1
         elif [[ "${sample_master}" != "${fault_baseline_master}" ]]
         then
            fault_changed=1
            [[ "${first_change_ms}" -gt 0 ]] || first_change_ms="$(date +%s%3N)"
         fi
      else
         fault_none=1
      fi
      sleep 0.1
   done
   wait "${fault_pid}" || {
      sed -n '1,200p' "${fault_log}" >&2
      fail "Mothership fault operation failed"
   }
   sed -n '1,80p' "${fault_log}"

   if [[ "${fault_duration}" -gt 0 ]]
   then
      wait_cluster_healthy || fail "cluster did not recover after transient fault"
   elif [[ "${post_fault_window}" -gt 0 ]]
   then
      sleep 0.2
   fi
   final_fault_report="${tmpdir}/fault-final.log"
   final_master=
   if cluster_report "${final_fault_report}"
   then
      final_master="$(master_index_from_report "${final_fault_report}")"
   fi
   echo "FAULT_RESULT index=${final_master:-0} changed=${fault_changed} unavailable=${fault_none}"

   if [[ "${expect_master_available}" == 1 && -z "${final_master}" ]]
   then
      fail "expected a master after fault"
   elif [[ "${expect_master_available}" == 0 && "${fault_none}" != 1 && -n "${final_master}" ]]
   then
      fail "expected no master during the fault"
   fi
   if [[ "${expect_master_change}" == 1 && ( -z "${final_master}" || "${final_master}" == "${fault_baseline_master}" ) ]]
   then
      fail "expected master change after fault"
   elif [[ "${expect_master_change}" == 0 && -n "${final_master}" && "${final_master}" != "${fault_baseline_master}" ]]
   then
      fail "expected master stability after fault"
   fi
   if [[ "${expect_master_change_during_fault}" == 1 && "${fault_changed}" != 1 ]]
   then
      fail "expected master change during fault"
   elif [[ "${expect_master_change_during_fault}" == 0 && "${fault_changed}" != 0 ]]
   then
      fail "unexpected master change during fault"
   fi
   if [[ "${first_change_ms}" -gt 0 && "${fault_master_change_budget_ms}" -gt 0 && $((first_change_ms - fault_started)) -gt "${fault_master_change_budget_ms}" ]]
   then
      fail "master failover exceeded its latency budget"
   fi
   if [[ "${expect_peer_recovery}" == 1 && "${fault_duration}" -gt 0 ]]
   then
      wait_cluster_healthy || fail "expected peer recovery after fault"
   fi
   if [[ "${fault_duration}" -gt 0 && -n "${deploy_report_application}" ]]
   then
      wait_application_report post-fault || fail "application did not satisfy its report constraints after fault recovery"
   fi
   if [[ "${deploy_ping_after_fault}" == 1 && "${deploy_skip_probe}" == 0 && "${deploy_ping_port}" -gt 0 ]]
   then
      probe_until_ready "${deploy_ping_all}" || fail "post-fault deployment probe did not recover"
      echo "POST_FAULT_DEPLOY_PING success port=${deploy_ping_port}"
   fi
fi

if [[ -n "${deploy_mesh_mode}" ]]
then
   [[ "${deploy_ping_port}" -gt 0 ]] || fail "mesh assertions require an application protocol probe"
   probe_until_ready "${deploy_mesh_require_all}" || fail "mesh application protocol assertion failed"
   echo "DEPLOY_MESH_ASSERT success mode=${deploy_mesh_mode}"
fi

if [[ "${expect_full_brain_registration}" == 1 ]]
then
   final_registration_report="${tmpdir}/full-registration.log"
   cluster_report "${final_registration_report}" || fail "full registration report failed"
   registered="$(rg -c '^[[:space:]]*Machine: state=healthy role=brain ' "${final_registration_report}" 2>/dev/null || true)"
   [[ "${registered:-0}" -ge "${brains}" ]] || fail "not all brains are registered"
fi

if [[ "${os_update_restart_on_command}" == 1 ]]
then
   wait_cluster_healthy || fail "cluster did not recover from its configured OS update"
fi

for substring in "${required_log_substrings[@]}"
do
   found=0
   for _ in $(seq 1 "${PRODIGY_DEV_REQUIRE_BRAIN_LOG_ATTEMPTS:-180}")
   do
      while IFS= read -r log_path
      do
         if [[ -r "${log_path}" ]] && rg -Fq "${substring}" "${log_path}"
         then
            found=1
            break
         fi
      done < <(jq -r '.nodes[] | select(.role == "brain") | .stdoutLog' "${provider_manifest}")
      [[ "${found}" == 0 ]] || break
      sleep 0.2
   done
   [[ "${found}" == 1 ]] || fail "brain logs omitted required substring: ${substring}"
   echo "BRAIN_LOG_ASSERT success substring='${substring}'"
done

final_report="${tmpdir}/cluster-final.log"
final_master=
if cluster_report "${final_report}"
then
   final_master="$(master_index_from_report "${final_report}")"
elif [[ "${expect_master_available}" != 0 ]]
then
   fail "final cluster report failed"
fi
if [[ "${expect_master_available}" == 1 && -z "${final_master}" ]]
then
   fail "final cluster report has no master"
fi
echo "PRODIGY_DEV_HARNESS_PASS cluster=${cluster_name} masterIndex=${final_master:-0}"
