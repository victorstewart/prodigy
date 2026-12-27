#!/usr/bin/env bash
# Opt-in: clients keep a connection through a store's in-place update, and are
# spread over its members again afterwards.
#
# One disposable test cluster runs a three-member store that is updated in
# place, and six clients that each need one member: four take part in pairing
# handovers and two act like applications on an older SDK. Every client keeps
# a request in flight. The harness is an ordinary Mothership client; what the
# clients saw comes back through `mothership containerLogs`.
#
# It passes when the store runs the new version in the same containers, no
# request of any client failed, and every member serves two clients again.
set -Eeuo pipefail

if [[ ${1:-} == --validate-only && $# == 1 ]]; then bash -n "$0"; exit; fi
[[ ${PRODIGY_DEV_CLIENT_HANDOVER_QUALIFICATION:-0} == 1 ]] || {
  echo 'SKIP: set PRODIGY_DEV_CLIENT_HANDOVER_QUALIFICATION=1 to run the disposable client handover scenario' >&2
  exit 77
}
[[ $# == 3 && -x $1 && -x $2 && -x $3 ]] || {
  echo "usage: $0 PRODIGY MOTHERSHIP CLIENT_HANDOVER_PROBE_BINARY" >&2
  exit 2
}
[[ $EUID -eq 0 ]] || { echo "SKIP: Mothership test clusters require root" >&2; exit 77; }
for command in cargo date jq mktemp python3 readlink rg sha256sum timeout uname; do
  command -v "$command" >/dev/null || { echo "SKIP: missing $command" >&2; exit 77; }
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd -P)
source "$SCRIPT_DIR/prodigy_dev_discombobulator_artifact_helpers.sh"
prodigy_dev_reexec_in_private_mount_namespace_once \
  PRODIGY_DEV_CLIENT_HANDOVER_MOUNT_NS_READY bash "$0" "$@"
"$SCRIPT_DIR/prodigy_dev_test_cluster.sh" --check-boundary

PRODIGY_BIN=$(readlink -f "$1")
MOTHERSHIP_BIN=$(readlink -f "$2")
PROBE_BIN=$(readlink -f "$3")
ARCH=$(prodigy_dev_detect_target_arch)
BUNDLE="$(dirname "$PRODIGY_BIN")/prodigy.$ARCH.bundle.tar.zst"
[[ -r "$BUNDLE" ]] || { echo "FAIL: missing sibling bundle" >&2; exit 1; }
EXPECTED_BUNDLE_SHA256=$(sha256sum "$BUNDLE" | cut -d' ' -f1)

mkdir -p "$REPO_ROOT/.run"
ROOT=$(mktemp -d "$REPO_ROOT/.run/prodigy-client-handover.XXXXXX")
DB="$ROOT/mothership.tidesdb"
CLUSTER="client-handover-$$-$RANDOM"
WORKSPACE=
MANIFEST=
CREATED=0
REMOVED=0
printf 'CLIENT_HANDOVER_EVIDENCE=%s\n' "$ROOT"

now_ms() { date +%s%3N; }
m() { # seconds log command...
  local seconds=$1 log=$2; shift 2
  timeout "${seconds}s" env PRODIGY_MOTHERSHIP_TIDESDB_PATH="$DB" "$MOTHERSHIP_BIN" "$@" >"$log" 2>&1
}
ok() { rg -q "(^|[[:space:]])$2[[:space:]].*success=1([[:space:]]|$)" "$1"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  set +e
  if [[ -s "$MANIFEST" ]]; then
    mkdir -p "$ROOT/cluster-logs"
    while IFS=$'\t' read -r index role stdout; do
      [[ -r "$stdout" ]] && cp -p "$stdout" "$ROOT/cluster-logs/machine${index}.${role}.stdout.log"
    done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog] | @tsv' "$MANIFEST" 2>/dev/null)
  fi
  if (( CREATED && !REMOVED )); then
    m 180 "$ROOT/remove-cleanup.log" removeCluster "$CLUSTER"
    ok "$ROOT/remove-cleanup.log" removeCluster || status=1
  fi
  [[ -z "$MANIFEST" || ! -e "$MANIFEST" ]] || status=1
  printf 'CLIENT_HANDOVER_EVIDENCE=%s exitCode=%s\n' "$ROOT" "$status"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- artifacts -------------------------------------------------------------
build() { # name environment-line
  local project="$ROOT/artifact-$1"
  mkdir -p "$project"
  {
    echo "FROM scratch for $ARCH"
    echo "COPY {bin} ./$(basename "$PROBE_BIN") /root/handover_probe"
    echo 'SURVIVE /root/handover_probe'
    echo "$2"
  } >"$project/Probe.DiscombobuFile"
  prodigy_dev_write_common_prodigy_assets "$project/Probe.DiscombobuFile"
  echo 'EXECUTE ["/root/handover_probe"]' >>"$project/Probe.DiscombobuFile"
  prodigy_dev_run_discombobulator_build "$project" "$project/Probe.DiscombobuFile" "$ROOT/$1.container.zst" \
    "bin=$(dirname "$PROBE_BIN")" "ebpf=$(dirname "$PRODIGY_BIN")"
}
build store1 'ENV HANDOVER_PROBE_STORE_RELEASE=1'
build store2 'ENV HANDOVER_PROBE_STORE_RELEASE=2'
build client 'ENV HANDOVER_PROBE_CLIENT=1'
build legacy 'ENV HANDOVER_PROBE_LEGACY=1'

# ---- cluster ---------------------------------------------------------------
REQUEST=$(jq -nc --arg name "$CLUSTER" \
  '{name:$name,deploymentMode:"test",internalTransportProfile:"aegis-x25519-v1",nBrains:3,autoscaleIntervalSeconds:180,machineSchemas:[{schema:"client-handover-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],test:{machineCount:3,machineLogicalCores:8,machineMemoryMB:8192,machineStorageMB:8192,storageDeviceCount:1,storageDeviceMB:1024,brainBootstrapFamily:"ipv4",enableFakeIpv4Boundary:false,interContainerMTU:9000}}')
CREATED=1
m 180 "$ROOT/create-cluster.log" createCluster "$REQUEST" || true
ok "$ROOT/create-cluster.log" createCluster || fail "createCluster did not succeed"
WORKSPACE=$(prodigy_dev_resolve_managed_test_workspace "$ROOT/create-cluster.log") ||
  fail "createCluster did not report its Mothership-managed test workspace"
MANIFEST="$WORKSPACE/test-cluster-manifest.json"

ready() {
  [[ $(rg -c '^[[:space:]]*Machine: state=healthy role=brain ' "$1" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$1" || true) = 3 &&
     $(rg -c "approvedBundleSHA256=$EXPECTED_BUNDLE_SHA256 " "$1" || true) = 3 ]]
}
wait_until() { # seconds command...
  local deadline=$(( $(now_ms) + $1 * 1000 )); shift
  while (( $(now_ms) < deadline )); do
    "$@" && return 0
    sleep 1
  done
  return 1
}
cluster_ready() { m 8 "$ROOT/report-cluster.log" clusterReport "$CLUSTER" && ready "$ROOT/report-cluster.log"; }
wait_until 120 cluster_ready || fail "cluster did not become ready"

# ---- plans -----------------------------------------------------------------
STORE_ID=$(prodigy_dev_harness_application_id 7)
CLIENT_ID=$(prodigy_dev_harness_application_id 8)
LEGACY_ID=$(prodigy_dev_harness_application_id 9)
STORE=$(prodigy_dev_harness_application_name "$STORE_ID")
if ! prodigy_dev_reserve_harness_application "$DB" "$MOTHERSHIP_BIN" "$CLUSTER" "$STORE_ID" "$ROOT/reserve-store.log" ||
   ! prodigy_dev_reserve_harness_application "$DB" "$MOTHERSHIP_BIN" "$CLUSTER" "$CLIENT_ID" "$ROOT/reserve-client.log" ||
   ! prodigy_dev_reserve_harness_application "$DB" "$MOTHERSHIP_BIN" "$CLUSTER" "$LEGACY_ID" "$ROOT/reserve-legacy.log"; then
  fail "an application ID could not be reserved"
fi
plan() { # application-id type
  jq -n --arg name "$(prodigy_dev_harness_application_name "$1")" --arg type "$2" --arg architecture "$ARCH" '
    {name:$name,
     config:{type:("ApplicationType::"+$type),architecture:$architecture,filesystemMB:64,storageMB:64,memoryMB:256,
             isolateCPUs:false,nLogicalCores:1,msTilHealthy:2000,sTilHealthcheck:3,sTilKillable:30},
     useHostNetworkNamespace:false,apiCredentials:{requiredCredentialNames:[]},minimumSubscriberCapacity:1024,
     isStateful:($type=="stateful"),canaryCount:0,canariesMustLiveForMinutes:1,
     moveConstructively:true,requiresDatacenterUniqueTag:false}'
}
plan "$STORE_ID" stateful |
  jq '.stateful={allowUpdateInPlace:true,neverShard:true,writerMode:"allMasters"}' >"$ROOT/store.json"
client_plan() { # name application-id instances
  plan "$2" stateless | jq --arg service "\${service:$STORE/clients}" --argjson count "$3" '
    .stateless={nBase:$count,maxPerRackRatio:1.0,maxPerMachineRatio:1.0,moveableDuringCompaction:false} |
    .subscriptions=[{service:$service,startAt:"ContainerState::scheduled",stopAt:"ContainerState::destroying",
                     nature:"SubscriptionNature::any"}]' >"$ROOT/$1.json"
}
client_plan client "$CLIENT_ID" 4
client_plan legacy "$LEGACY_ID" 2

deploy() { # label plan artifact; prints the deployment ID
  m 60 "$ROOT/deploy-$1.log" deploy "$CLUSTER" "@$ROOT/$2.json" "$ROOT/$3.container.zst" --submit-only ||
    { cat "$ROOT/deploy-$1.log" >&2; return 1; }
  sed -n 's/^deploy accepted=1 ready=unverified deploymentID=\([0-9]*\)$/\1/p' "$ROOT/deploy-$1.log" | rg '^[0-9]+$'
}
store_healthy() { # deployment-id
  m 15 "$ROOT/identity-$1.log" deploymentIdentity "$CLUSTER" "$1" --seed-details &&
    rg -q '^deploymentIdentitySeedDetails .*target=3 deployed=3 healthy=3 ' "$ROOT/identity-$1.log"
}
containers() { sed -n 's/^deploymentIdentitySeedMember .*containerUUID=\([0-9a-f]*\) .*/\1/p' "$1" | sort; }

# The last line of each client says which member serves it and what it lost.
spread() { # label; fails until every client is served
  m 20 "$ROOT/logs-$1-client.log" containerLogs "$CLUSTER" "$(prodigy_dev_harness_application_name "$CLIENT_ID")" 1048576 &&
  m 20 "$ROOT/logs-$1-legacy.log" containerLogs "$CLUSTER" "$(prodigy_dev_harness_application_name "$LEGACY_ID")" 1048576 &&
  python3 - "$ROOT/logs-$1-client.log" "$ROOT/logs-$1-legacy.log" >"$ROOT/spread-$1.json" <<'PY_SPREAD'
import collections,json,re,sys
clients={}
for path in sys.argv[1:]:
    for row in re.findall(r'^handover-probe client=(\S+) legacy=(\d) event=\w+ member=(\S*) requests=(\d+) failures=(\d+) handovers=(\d+)$',
                          open(path,errors='replace').read(),re.M):
        clients[row[0]]=dict(legacy=int(row[1]),member=row[2],requests=int(row[3]),failures=int(row[4]),handovers=int(row[5]))
load=collections.Counter(c['member'] for c in clients.values())
print(json.dumps(dict(load=sorted(load.values()),members=dict(load),clients=clients,
                      failures=sum(c['failures'] for c in clients.values()))))
raise SystemExit(0 if len(clients)==6 and all(c['member'] for c in clients.values()) else 1)
PY_SPREAD
}
evenly_spread() { spread "$1" && [[ $(jq -c .load "$ROOT/spread-$1.json") == '[2,2,2]' ]]; }

# ---- before the update -------------------------------------------------------
FIRST=$(deploy store1 store store1) || fail "the store was not admitted"
wait_until 120 store_healthy "$FIRST" || fail "the store did not become healthy"
deploy client client client >/dev/null || fail "the clients were not admitted"
deploy legacy legacy legacy >/dev/null || fail "the older clients were not admitted"
wait_until 120 evenly_spread before || { cat "$ROOT/spread-before.json" >&2; fail "clients did not start evenly spread"; }
[[ $(jq .failures "$ROOT/spread-before.json") == 0 ]] || fail "clients lost requests before the update"

# ---- the update ----------------------------------------------------------------
STARTED=$(now_ms)
SECOND=$(deploy store2 store store2) || fail "the store's update was not admitted"
wait_until 300 store_healthy "$SECOND" || fail "the store did not finish its update"
UPDATED=$(now_ms)
[[ $(containers "$ROOT/identity-$FIRST.log") == "$(containers "$ROOT/identity-$SECOND.log")" ]] ||
  fail "the store was not updated in its own containers"
wait_until 180 evenly_spread after || { cat "$ROOT/spread-after.json" >&2; fail "clients were not spread over the members again"; }
SPREAD=$(now_ms)
sleep 10
evenly_spread settled || fail "clients moved again after they were evenly spread"
m 20 "$ROOT/logs-store.log" containerLogs "$CLUSTER" "$STORE" 1048576 || true
jq -e '.failures == 0' "$ROOT/spread-settled.json" >/dev/null ||
  { cat "$ROOT/spread-settled.json" >&2; fail "a client lost a request"; }
jq -e '[.clients[] | select(.legacy == 0) | .handovers] | add >= 4' "$ROOT/spread-settled.json" >/dev/null ||
  fail "the clients did not take part in the handovers"

m 180 "$ROOT/remove.log" removeCluster "$CLUSTER" || true
ok "$ROOT/remove.log" removeCluster || fail "removeCluster failed"
REMOVED=1
[[ ! -e "$MANIFEST" ]] || fail "test cluster workspace remained after removeCluster"
jq -r --argjson updated $((UPDATED - STARTED)) --argjson spread $((SPREAD - UPDATED)) \
  '"clientHandover qualified requests=\([.clients[].requests] | add) failures=\(.failures) handovers=\([.clients[].handovers] | add) updateMs=\($updated) spreadMs=\($spread)"' \
  "$ROOT/spread-settled.json"
