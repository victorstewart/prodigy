#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
TASK_PROBE_BIN="${3:-}"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" || -z "${TASK_PROBE_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership /path/to/prodigy_task_probe_container"
   exit 2
fi

if [[ "${PRODIGY_DEV_ALLOW_TASK_CONTAINER_SMOKE:-0}" != "1" ]]
then
   echo "SKIP: task container smoke touches runtime namespaces/cgroups; set PRODIGY_DEV_ALLOW_TASK_CONTAINER_SMOKE=1 only inside an authorized disposable boundary"
   exit 77
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/prodigy_dev_discombobulator_artifact_helpers.sh"
SCRIPT_SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
prodigy_dev_reexec_in_private_mount_namespace_once PRODIGY_DEV_TASK_CONTAINER_SMOKE_MOUNT_NS_READY bash "${SCRIPT_SELF}" "$@"

if [[ "$(id -u)" -ne 0 ]]
then
   echo "SKIP: requires root for isolated task container smoke"
   exit 77
fi

for cmd in awk btrfs cargo mount zstd timeout ip nsenter python3 rg
do
   if ! command -v "${cmd}" >/dev/null 2>&1
   then
      echo "SKIP: missing required command: ${cmd}"
      exit 77
   fi
done

PRODIGY_BIN="$(readlink -f "${PRODIGY_BIN}" 2>/dev/null || printf '%s' "${PRODIGY_BIN}")"
MOTHERSHIP_BIN="$(readlink -f "${MOTHERSHIP_BIN}" 2>/dev/null || printf '%s' "${MOTHERSHIP_BIN}")"
TASK_PROBE_BIN="$(readlink -f "${TASK_PROBE_BIN}" 2>/dev/null || printf '%s' "${TASK_PROBE_BIN}")"
target_arch="$(prodigy_dev_detect_target_arch)"

tmpdir="$(mktemp -d)"
# Mothership derives and owns the test workspace; read it back after createCluster.
workspace_root=""
manifest_path=""
cluster_name="task-container-$(date -u +%Y%m%d-%H%M%S)"
mothership_db_path="${tmpdir}/mothership-task-container.tidesdb"
keep_tmp="${PRODIGY_DEV_KEEP_TMP:-0}"
cluster_created=0

fail()
{
   echo "FAIL: $1"
   [[ $# -gt 1 ]] && sed -n "1,${3:-200}p" "$2" || true
   exit 1
}

cleanup()
{
   set +e
   if [[ "${keep_tmp}" -eq 1 && -d "${workspace_root}" ]]
   then
      cp -a "${workspace_root}" "${tmpdir}/workspace-evidence"
   fi
   if [[ "${cluster_created}" -eq 1 ]]
   then
      env \
         PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
         "${MOTHERSHIP_BIN}" removeCluster "${cluster_name}" \
         >"${tmpdir}/remove_cluster.log" 2>&1 || true
   fi
   [[ "${keep_tmp}" -eq 1 ]] && echo "KEEP_TMP: ${tmpdir}" || rm -rf "${tmpdir}"
}
trap cleanup EXIT

run_mothership()
{
   env \
      PRODIGY_MOTHERSHIP_TIDESDB_PATH="${mothership_db_path}" \
      "${MOTHERSHIP_BIN}" "$@"
}


create_request="$(cat <<EOF
{
  "name": "${cluster_name}",
  "deploymentMode": "test",
  "nBrains": 1,
  "machineSchemas": [{"schema": "bootstrap", "kind": "vm", "vmImageURI": "test://task-container"}],
  "test": {
    "machineCount": 1,
    "storageDeviceCount": 1,
    "storageDeviceMB": 512,
    "brainBootstrapFamily": "ipv4",
    "enableFakeIpv4Boundary": false
  }
}
EOF
)"
run_mothership createCluster "${create_request}" >"${tmpdir}/create_cluster.log" 2>&1 || fail "createCluster failed" "${tmpdir}/create_cluster.log"
cluster_created=1

if ! workspace_root="$(prodigy_dev_resolve_managed_test_workspace "${tmpdir}/create_cluster.log")"
then
   echo "FAIL: createCluster did not report its Mothership-managed test workspace"
   sed -n '1,200p' "${tmpdir}/create_cluster.log" || true
   exit 1
fi
manifest_path="${workspace_root}/test-cluster-manifest.json"

timeout 60s bash -c 'while [[ ! -s "$0" ]]; do sleep 0.1; done' "${manifest_path}" || fail "test cluster manifest did not become ready" "${tmpdir}/create_cluster.log"

reserve_app()
{
   local name="$1"
   local id="$2"
   local json
   json="$(printf '{"applicationName":"%s","requestedApplicationID":%u}' "${name}" "${id}")"
   run_mothership reserveApplicationID "${cluster_name}" "${json}" >"${tmpdir}/reserve-${name}.log" 2>&1 ||
      fail "reserveApplicationID ${name} failed" "${tmpdir}/reserve-${name}.log"
}

build_artifact()
{
   local label="$1"
   local env_lines="$2"
   local project_dir="${tmpdir}/${label}-artifact"
   local file="${project_dir}/${label}.DiscombobuFile"
   local blob="${tmpdir}/${label}.container.zst"
   mkdir -p "${project_dir}"
   {
      printf 'FROM scratch for %s\n' "${target_arch}"
      printf '%s\n' "${env_lines}"
      printf 'COPY {bin} ./%s /root/task_probe_container\n' "$(basename "${TASK_PROBE_BIN}")"
      printf 'SURVIVE /root/task_probe_container\n'
   } >"${file}"
   prodigy_dev_write_common_prodigy_assets "${file}"
   printf 'EXECUTE ["/root/task_probe_container"]\n' >>"${file}"
   prodigy_dev_run_discombobulator_build "${project_dir}" "${file}" "${blob}" "bin=$(dirname "${TASK_PROBE_BIN}")" "ebpf=$(dirname "${PRODIGY_BIN}")" ||
      fail "Discombobulator build failed for ${label}" "${project_dir}/discombobulator-build.log"
   printf '%s\n' "${blob}"
}

write_plan()
{
   local path="$1"
   local app_name="$2"
   local policy="$3"
   local memory_mb="${4:-256}"
   cat >"${path}" <<EOF
{
  "name": "${app_name}",
  "config": {
    "type": "ApplicationType::task",
    "taskExecutionPolicy": "TaskExecutionPolicy::${policy}",
    "architecture": "${target_arch}",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": ${memory_mb},
    "nLogicalCores": 1,
    "msTilHealthy": 1,
    "sTilHealthcheck": 1,
    "sTilKillable": 30
  },
  "apiCredentials": {
    "requiredCredentialNames": []
  },
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "requiresDatacenterUniqueTag": false
}
EOF
}

deploy_task()
{
   local label="$1"
   local plan="$2"
   local blob="$3"
   run_mothership deploy "${cluster_name}" "$(cat "${plan}")" "${blob}" >"${tmpdir}/deploy-${label}.log" 2>&1 ||
      fail "deploy ${label} failed" "${tmpdir}/deploy-${label}.log"
}

wait_report()
{
   local label="$1"
   local app_name="$2"
   local version_id="$3"
   local state="$4"
   local extra="$5"
   local log="${tmpdir}/task-report-${label}.log"
   for _ in $(seq 1 180)
   do
      run_mothership taskReport "${cluster_name}" "${app_name}" "${version_id}" >"${log}" 2>&1 || true
      if rg -q "taskReport found=1 .* state=${state} " "${log}" && rg -q "${extra}" "${log}"
      then
         return 0
      fi
      sleep 0.25
   done
   run_mothership applicationReport "${cluster_name}" "${app_name}" >"${tmpdir}/application-report-${label}.log" 2>&1 || true
   run_mothership clusterReport "${cluster_name}" >"${tmpdir}/cluster-report-${label}.log" 2>&1 || true
   fail "taskReport ${label} did not reach ${state} with ${extra}" "${log}"
}

success_blob="$(build_artifact task-success 'ENV PRODIGY_TASK_PROBE_RESULT=task-success-result')"
failure_blob="$(build_artifact task-failure $'ENV PRODIGY_TASK_PROBE_RESULT=task-failure-result\nENV PRODIGY_TASK_PROBE_EXIT_CODE=7')"
retry_blob="$(build_artifact task-retry 'ENV PRODIGY_TASK_PROBE_SUCCEED_ON_ATTEMPT=2')"
exhausted_blob="$(build_artifact task-exhausted $'ENV PRODIGY_TASK_PROBE_RESULT=task-exhausted-result\nENV PRODIGY_TASK_PROBE_EXIT_CODE=9')"

success_name="task-success-${cluster_name}"
failure_name="task-failure-${cluster_name}"
retry_name="task-retry-${cluster_name}"
exhausted_name="task-exhausted-${cluster_name}"
reserve_app "${success_name}" 62010
reserve_app "${failure_name}" 62011
reserve_app "${retry_name}" 62012
reserve_app "${exhausted_name}" 62013

# Mothership assigns every version. A release is its artifact plus its plan:
# resubmitting exactly the latest release keeps its version and never runs the
# task again, and a changed plan is a new release that runs as version 2. The
# first version's terminal report must survive both unchanged.
first_version=1
changed_version=2

success_expect='attempt=1.*started=1.*succeeded=1.*failed=0.*resultBytes=[1-9]'
failure_expect='attempt=1.*started=1.*succeeded=0.*failed=1.*resultBytes=[1-9]'
retry_expect='attempt=2.*started=2.*succeeded=1.*failed=1.*resultBytes=[1-9]'
exhausted_expect='attempt=3.*started=3.*succeeded=0.*failed=3.*resultBytes=[1-9]'

run_case()
{
   local label="$1" app_name="$2" policy="$3" blob="$4" state="$5" expect="$6"
   local plan="${tmpdir}/${label}.plan.json"
   local changed_plan="${tmpdir}/${label}.changed.plan.json"
   write_plan "${plan}" "${app_name}" "${policy}"
   write_plan "${changed_plan}" "${app_name}" "${policy}" 272

   deploy_task "${label}" "${plan}" "${blob}"
   wait_report "${label}" "${app_name}" "${first_version}" "${state}" "${expect}"
   rg "^taskReport found=1 " "${tmpdir}/task-report-${label}.log" >"${tmpdir}/${label}.terminal"

   deploy_task "resubmit-${label}" "${plan}" "${blob}"
   rg -q "deploy assigned .* versionID=${first_version} .* newVersion=0" "${tmpdir}/deploy-resubmit-${label}.log" ||
      fail "resubmitting ${label} did not keep its version" "${tmpdir}/deploy-resubmit-${label}.log"
   expect_unchanged "${label}" "${app_name}"

   deploy_task "changed-${label}" "${changed_plan}" "${blob}"
   rg -q "deploy assigned .* versionID=${changed_version} .* newVersion=1" "${tmpdir}/deploy-changed-${label}.log" ||
      fail "a changed ${label} plan did not get a new version" "${tmpdir}/deploy-changed-${label}.log"
   wait_report "changed-${label}" "${app_name}" "${changed_version}" "${state}" "${expect}"
   expect_unchanged "${label}" "${app_name}"
}

# The finished first version still reports exactly what it reported when it
# ended: same attempts, times and result.
expect_unchanged()
{
   local label="$1" app_name="$2"
   run_mothership taskReport "${cluster_name}" "${app_name}" "${first_version}" >"${tmpdir}/task-report-${label}-again.log" 2>&1 || true
   rg "^taskReport found=1 " "${tmpdir}/task-report-${label}-again.log" >"${tmpdir}/${label}.again" || true
   cmp -s "${tmpdir}/${label}.terminal" "${tmpdir}/${label}.again" ||
      fail "${label} version ${first_version} report changed" "${tmpdir}/task-report-${label}-again.log"
}

run_case success "${success_name}" runOnce "${success_blob}" succeeded "${success_expect}"
run_case failure "${failure_name}" runOnce "${failure_blob}" failed "${failure_expect}"
run_case retry "${retry_name}" untilSucceeded "${retry_blob}" succeeded "${retry_expect}"
run_case exhausted "${exhausted_name}" untilSucceeded "${exhausted_blob}" failed "${exhausted_expect}"

echo "PASS: task container smoke versions=${first_version},${changed_version} success failure retry exhausted"
