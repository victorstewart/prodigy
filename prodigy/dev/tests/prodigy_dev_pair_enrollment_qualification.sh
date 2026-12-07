#!/usr/bin/env bash
# Ordinary Mothership-client test-cluster lifecycle helpers. The single-cluster
# stateful reseed qualification sources this file with
# PRODIGY_DEV_PAIR_ENROLLMENT_LIBRARY=1. The historical two-cluster
# pair-enrollment scenario left with multi-cluster support.
set -Eeuo pipefail

if [[ "${1:-}" == --validate-only && $# -eq 1 ]]; then
  bash -n "$0"
  exit 0
fi
[[ ${PRODIGY_DEV_PAIR_ENROLLMENT_LIBRARY:-0} == 1 ]] || {
  echo "usage: source with PRODIGY_DEV_PAIR_ENROLLMENT_LIBRARY=1 PRODIGY MOTHERSHIP" >&2
  exit 2
}

PRODIGY_BIN=${1:-}
MOTHERSHIP_BIN=${2:-}
[[ $# -eq 2 && -x "$PRODIGY_BIN" && -x "$MOTHERSHIP_BIN" ]] || {
  echo "usage: $0 /path/to/prodigy /path/to/mothership" >&2
  exit 2
}
[[ $EUID -eq 0 ]] || { echo "SKIP: Mothership test clusters require root" >&2; exit 77; }
for command in date jq mktemp python3 readlink rg sha256sum sleep timeout uname; do
  command -v "$command" >/dev/null || { echo "SKIP: missing $command" >&2; exit 77; }
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd -P)
TEST_DIR="$REPO_ROOT/prodigy/dev/tests"
source "$TEST_DIR/prodigy_dev_discombobulator_artifact_helpers.sh"
SELF=$(readlink -f "${BASH_SOURCE[0]}")
prodigy_dev_reexec_in_private_mount_namespace_once \
  PRODIGY_DEV_PAIR_ENROLLMENT_MOUNT_NS_READY bash "$SELF" "$@"
"$TEST_DIR/prodigy_dev_test_cluster.sh" --check-boundary

PRODIGY_BIN=$(readlink -f "$PRODIGY_BIN")
MOTHERSHIP_BIN=$(readlink -f "$MOTHERSHIP_BIN")
[[ "$(dirname "$PRODIGY_BIN")" == "$(dirname "$MOTHERSHIP_BIN")" ]] || {
  echo "FAIL: release binaries are not siblings" >&2
  exit 1
}
case "$(uname -m)" in
  x86_64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  riscv64) ARCH=riscv64 ;;
  *) echo "SKIP: unsupported architecture" >&2; exit 77 ;;
esac
BUNDLE="$(dirname "$PRODIGY_BIN")/prodigy.$ARCH.bundle.tar.zst"
[[ -r "$BUNDLE" ]] || { echo "FAIL: missing sibling bundle" >&2; exit 1; }
EXPECTED_BUNDLE_SHA256=$(sha256sum "$BUNDLE" | cut -d' ' -f1)

ROOT=$(mktemp -d "$REPO_ROOT/.run/prodigy-pair-enrollment.XXXXXX")
DB="$ROOT/mothership.tidesdb"
mkdir -p "$ROOT/receipts"
FIRST="pair-enroll-first-$$-$RANDOM"
SECOND="pair-enroll-second-$$-$RANDOM"
# Mothership derives and owns each workspace; read them back from createCluster.
FIRST_WORKSPACE=
SECOND_WORKSPACE=
FIRST_MANIFEST=
SECOND_MANIFEST=
FIRST_CREATED=0
SECOND_CREATED=0
FIRST_REMOVED=0
SECOND_REMOVED=0

new_operation() {
  python3 - <<'PY'
import secrets
value = secrets.randbits(128) or 1
print("0x" + value.to_bytes(max(1, (value.bit_length()+7)//8), "big").hex())
PY
}
OPERATION=$(new_operation)

m() {
  local label=$1 seconds=$2 log=$3
  shift 3
  local started ended status
  started=$(date +%s%3N)
  if timeout "${seconds}s" env PRODIGY_MOTHERSHIP_TIDESDB_PATH="$DB" "$MOTHERSHIP_BIN" "$@" >"$log" 2>&1; then
    status=0
  else
    status=$?
  fi
  ended=$(date +%s%3N)
  jq -nc --arg label "$label" --arg operation "$1" --argjson status "$status" \
    --argjson startedMs "$started" --argjson endedMs "$ended" \
    '{label:$label,operation:$operation,status:$status,startedMs:$startedMs,endedMs:$endedMs}' \
    >"$ROOT/receipts/$label-$started.json"
  return "$status"
}

ok() { rg -q "(^|[[:space:]])$2[[:space:]].*success=1([[:space:]]|$)" "$1"; }

copy_cluster_logs() {
  local label=$1 manifest=$2 output="$ROOT/$1-logs"
  [[ -s "$manifest" ]] || return 0
  mkdir -p "$output"
  local workspace provider_evidence
  workspace=$(dirname "$manifest")
  for provider_evidence in virtual-datacenter.log virtual-datacenter.failure machine-exits.log fault-events.log; do
    [[ ! -r "$workspace/$provider_evidence" ]] || cp -p "$workspace/$provider_evidence" "$output/$provider_evidence"
  done
  cp -p "$manifest" "$output/test-cluster-manifest.json" 2>/dev/null || true
  while IFS=$'\t' read -r index role stdout stderr; do
    [[ -r "$stdout" ]] && cp -p "$stdout" "$output/machine${index}.${role}.stdout.log" 2>/dev/null || true
    [[ -r "$stderr" ]] && cp -p "$stderr" "$output/machine${index}.${role}.stderr.log" 2>/dev/null || true
  done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog, .stderrLog] | @tsv' "$manifest" 2>/dev/null)
}

remove_cluster() {
  local name=$1 log=$2
  if m "remove-$name" 180 "$log" removeCluster "$name"; then
    ok "$log" removeCluster
  else
    rg -q "removeCluster success=0 removed=0 identity=$name failure=record not found" "$log"
  fi
}

cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  set +e
  copy_cluster_logs first "$FIRST_MANIFEST" || status=1
  copy_cluster_logs second "$SECOND_MANIFEST" || status=1
  if (( FIRST_CREATED && !FIRST_REMOVED )); then
    remove_cluster "$FIRST" "$ROOT/remove-first-cleanup.log" || status=1
  fi
  if (( SECOND_CREATED && !SECOND_REMOVED )); then
    remove_cluster "$SECOND" "$ROOT/remove-second-cleanup.log" || status=1
  fi
  [[ ! -e "$FIRST_MANIFEST" && ! -e "$SECOND_MANIFEST" ]] || status=1
  jq -nc --argjson exitCode "$status" --arg operationUUID "$OPERATION" \
    '{exitCode:$exitCode,operationUUID:$operationUUID}' >"$ROOT/result.json"
  printf 'PAIR_ENROLLMENT_EVIDENCE=%s\n' "$ROOT"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

request() {
  local name=$1
  local machine_cores=${2:-4}
  jq -nc --arg name "$name" \
    --argjson machineCores "$machine_cores" \
    '{name:$name,deploymentMode:"test",internalTransportProfile:"aegis-x25519-v1",nBrains:3,autoscaleIntervalSeconds:180,machineSchemas:[{schema:"pair-enrollment-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],test:{machineCount:3,machineLogicalCores:$machineCores,machineMemoryMB:8192,machineStorageMB:8192,brainBootstrapFamily:"ipv4",enableFakeIpv4Boundary:false,interContainerMTU:9000}}'
}

create_cluster() {
  local name=$1 log=$2 request_json
  CREATED_CLUSTER_WORKSPACE=
  CREATED_CLUSTER_MANIFEST=
  request_json=$(request "$name" "${3:-}")
  printf '%s\n' "$request_json" >"$ROOT/$name-request.json"
  m "create-$name" 180 "$log" createCluster "$request_json"
  ok "$log" createCluster
  # Mothership derives and owns the workspace; read it back from its report.
  CREATED_CLUSTER_WORKSPACE=$(prodigy_dev_resolve_managed_test_workspace "$log") || {
    echo "FAIL: createCluster did not report its Mothership-managed test workspace: $log" >&2
    return 1
  }
  CREATED_CLUSTER_MANIFEST="$CREATED_CLUSTER_WORKSPACE/test-cluster-manifest.json"
}

ready() {
  local report=$1
  [[ $(rg -c '^[[:space:]]*Machine: state=healthy role=brain ' "$report" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$report" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle .*currentMaster=1([[:space:]]|$)' "$report" || true) = 1 &&
     $(rg -c "approvedBundleSHA256=$EXPECTED_BUNDLE_SHA256 " "$report" || true) = 3 ]]
}

wait_ready() {
  local cluster=$1 label=$2
  local report="$ROOT/$label-cluster-report.log"
  local deadline=$(( $(date +%s%3N) + 120000 ))
  while (( $(date +%s%3N) < deadline )); do
    m "report-$label" 8 "$report" clusterReport "$cluster" && ready "$report" && return 0
    sleep .25
  done
  sed -n '1,220p' "$report" >&2
  return 1
}

master_identity() {
  python3 - "$1" "${2:-$FIRST_MANIFEST}" <<'PY2'
import json,pathlib,re,sys
nodes={node['ipv4']:node['index'] for node in json.loads(pathlib.Path(sys.argv[2]).read_text())['nodes']}
for block in re.findall(r'(?ms)^[ \t]*Machine:.*?(?=^[ \t]*Machine:|\Z)', pathlib.Path(sys.argv[1]).read_text()):
    identity=re.search(r'(?m)^[ \t]*identity uuid=(\S+) .*sshAddress=(\S+)',block)
    master=re.search(r'\bcurrentMaster=1(?:\s|$)',block)
    boot=re.search(r'\bbootTimeMs=([0-9]+)',block)
    if identity and master and boot and identity.group(2) in nodes:
        print(nodes[identity.group(2)],identity.group(1),boot.group(1),sep='\t')
        raise SystemExit(0)
raise SystemExit('no exact current master identity')
PY2
}
