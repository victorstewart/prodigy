#!/usr/bin/env bash
# Opt-in Mothership-owned stateful in-place restart qualification.
#
# One disposable test cluster runs a three-member stateful deployment. The
# harness is an ordinary Mothership client: it creates and removes the cluster,
# deploys a Discombobulator-built app, and requests faults only through
# `mothership faultTestCluster`. Its only other access is read-only
# observation of the container processes Prodigy created (/proc stat, cgroup
# and mountinfo) to prove which process and storage subvolume serve a member.
#
#  1. kill: SIGKILL member A's process, then member B's while A is still down.
#     Both must restart in place: same container UUID, same machine, same
#     storage subvolume, new process. The third member must stay untouched.
#  2. crash: a 20 s whole-machine crash (issued under a 20 s client timeout,
#     as an interrupted operator would) must bring that machine's member back
#     in place with its own storage, with no replacement scheduled elsewhere.
set -Eeuo pipefail

if [[ ${1:-} == --validate-only && $# == 1 ]]; then bash -n "$0"; exit; fi
[[ ${PRODIGY_DEV_STATEFUL_INPLACE_RESTART_QUALIFICATION:-0} == 1 ]] || {
  echo 'SKIP: set PRODIGY_DEV_STATEFUL_INPLACE_RESTART_QUALIFICATION=1 to run the disposable in-place restart scenario' >&2
  exit 77
}
[[ $# == 3 && -x $1 && -x $2 && -r $3 ]] || {
  echo "usage: $0 PRODIGY MOTHERSHIP APP_CONTAINER_ZST" >&2
  exit 2
}
[[ $EUID -eq 0 ]] || { echo "SKIP: Mothership test clusters require root" >&2; exit 77; }
for command in date jq mktemp python3 readlink rg sha256sum timeout uname; do
  command -v "$command" >/dev/null || { echo "SKIP: missing $command" >&2; exit 77; }
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd -P)
source "$SCRIPT_DIR/prodigy_dev_discombobulator_artifact_helpers.sh"
prodigy_dev_reexec_in_private_mount_namespace_once \
  PRODIGY_DEV_STATEFUL_INPLACE_MOUNT_NS_READY bash "$0" "$@"
"$SCRIPT_DIR/prodigy_dev_test_cluster.sh" --check-boundary

PRODIGY_BIN=$(readlink -f "$1")
MOTHERSHIP_BIN=$(readlink -f "$2")
APP_ARTIFACT=$(readlink -f "$3")
case "$(uname -m)" in
  x86_64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) echo "SKIP: unsupported architecture" >&2; exit 77 ;;
esac
BUNDLE="$(dirname "$PRODIGY_BIN")/prodigy.$ARCH.bundle.tar.zst"
[[ -r "$BUNDLE" ]] || { echo "FAIL: missing sibling bundle" >&2; exit 1; }
EXPECTED_BUNDLE_SHA256=$(sha256sum "$BUNDLE" | cut -d' ' -f1)

mkdir -p "$REPO_ROOT/.run"
ROOT=$(mktemp -d "$REPO_ROOT/.run/prodigy-stateful-inplace.XXXXXX")
DB="$ROOT/mothership.tidesdb"
mkdir -p "$ROOT/receipts" "$ROOT/observations"
CLUSTER="stateful-inplace-$$-$RANDOM"
WORKSPACE=
MANIFEST=
CREATED=0
REMOVED=0
printf 'STATEFUL_INPLACE_EVIDENCE=%s\n' "$ROOT"

now_ms() { date +%s%3N; }

m() {
  local label=$1 seconds=$2 log=$3
  shift 3
  local started ended status
  started=$(now_ms)
  if timeout "${seconds}s" env PRODIGY_MOTHERSHIP_TIDESDB_PATH="$DB" "$MOTHERSHIP_BIN" "$@" >"$log" 2>&1; then
    status=0
  else
    status=$?
  fi
  ended=$(now_ms)
  jq -nc --arg label "$label" --arg operation "$1" --argjson status "$status" \
    --argjson startedMs "$started" --argjson endedMs "$ended" \
    '{label:$label,operation:$operation,status:$status,startedMs:$startedMs,endedMs:$endedMs}' \
    >"$ROOT/receipts/$label-$started.json"
  return "$status"
}

ok() { rg -q "(^|[[:space:]])$2[[:space:]].*success=1([[:space:]]|$)" "$1"; }

copy_cluster_logs() {
  local output="$ROOT/cluster-logs"
  [[ -s "$MANIFEST" ]] || return 0
  mkdir -p "$output"
  local provider_evidence
  for provider_evidence in virtual-datacenter.log virtual-datacenter.failure machine-exits.log fault-events.log; do
    [[ ! -r "$WORKSPACE/$provider_evidence" ]] || cp -p "$WORKSPACE/$provider_evidence" "$output/$provider_evidence"
  done
  cp -p "$MANIFEST" "$output/test-cluster-manifest.json" 2>/dev/null || true
  while IFS=$'\t' read -r index role stdout; do
    [[ -r "$stdout" ]] && cp -p "$stdout" "$output/machine${index}.${role}.stdout.log" 2>/dev/null || true
  done < <(jq -r '.nodes[] | [.index, .role, .stdoutLog] | @tsv' "$MANIFEST" 2>/dev/null)
}

cleanup() {
  local status=$?
  trap - EXIT HUP INT TERM
  set +e
  copy_cluster_logs || status=1
  if (( CREATED && !REMOVED )); then
    if m remove-cleanup 180 "$ROOT/remove-cleanup.log" removeCluster "$CLUSTER"; then
      ok "$ROOT/remove-cleanup.log" removeCluster || status=1
    else
      rg -q 'removeCluster success=0 removed=0 .*failure=record not found' "$ROOT/remove-cleanup.log" || status=1
    fi
  fi
  [[ -z "$MANIFEST" || ! -e "$MANIFEST" ]] || status=1
  jq -nc --argjson exitCode "$status" '{exitCode:$exitCode}' >"$ROOT/result.json"
  printf 'STATEFUL_INPLACE_EVIDENCE=%s exitCode=%s\n' "$ROOT" "$status"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "FAIL: $*" >&2; exit 1; }

# ---- cluster ---------------------------------------------------------------
REQUEST=$(jq -nc --arg name "$CLUSTER" \
  '{name:$name,deploymentMode:"test",internalTransportProfile:"aegis-x25519-v1",nBrains:3,autoscaleIntervalSeconds:180,machineSchemas:[{schema:"stateful-inplace-machine",kind:"vm",vmImageURI:"test://virtual-datacenter"}],test:{machineCount:3,machineLogicalCores:4,machineMemoryMB:8192,machineStorageMB:8192,storageDeviceCount:1,storageDeviceMB:1024,brainBootstrapFamily:"ipv4",enableFakeIpv4Boundary:false,interContainerMTU:9000}}')
printf '%s\n' "$REQUEST" >"$ROOT/create-request.json"
CREATED=1
m create 180 "$ROOT/create-cluster.log" createCluster "$REQUEST" || true
ok "$ROOT/create-cluster.log" createCluster || fail "createCluster did not succeed"
WORKSPACE=$(prodigy_dev_resolve_managed_test_workspace "$ROOT/create-cluster.log") ||
  fail "createCluster did not report its Mothership-managed test workspace"
MANIFEST="$WORKSPACE/test-cluster-manifest.json"

ready() {
  local report=$1
  [[ $(rg -c '^[[:space:]]*Machine: state=healthy role=brain ' "$report" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle controlPlaneReachable=1 runtimeReady=1 ' "$report" || true) = 3 &&
     $(rg -c '^[[:space:]]*lifecycle .*currentMaster=1([[:space:]]|$)' "$report" || true) = 1 &&
     $(rg -c "approvedBundleSHA256=$EXPECTED_BUNDLE_SHA256 " "$report" || true) = 3 ]]
}
wait_ready() {
  local label=$1 deadline=$(( $(now_ms) + ${2:-120000} ))
  while (( $(now_ms) < deadline )); do
    m "report-$label" 8 "$ROOT/report-$label.log" clusterReport "$CLUSTER" && ready "$ROOT/report-$label.log" && return 0
    sleep .25
  done
  return 1
}
wait_ready initial || fail "cluster did not become ready"

# ---- deploy ----------------------------------------------------------------
APP_ID=$(prodigy_dev_harness_application_id 7)
if ! prodigy_dev_reserve_harness_application "$DB" "$MOTHERSHIP_BIN" "$CLUSTER" "$APP_ID" "$ROOT/reserve-app.log"; then
  fail "reserveApplicationID failed"
fi
cat >"$ROOT/plan.json" <<EOF
{
  "name": "$(prodigy_dev_harness_application_name "$APP_ID")",
  "config": {"type": "ApplicationType::stateful", "architecture": "$ARCH", "filesystemMB": 64,
             "storageMB": 64, "memoryMB": 256, "isolateCPUs": false, "nLogicalCores": 1,
             "msTilHealthy": 2000, "sTilHealthcheck": 3, "sTilKillable": 30},
  "useHostNetworkNamespace": false,
  "apiCredentials": {"requiredCredentialNames": []},
  "minimumSubscriberCapacity": 1024,
  "isStateful": true,
  "stateful": {"allowUpdateInPlace": true, "neverShard": true, "allMasters": false},
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
}
EOF
m deploy 120 "$ROOT/deploy.log" deploy "$CLUSTER" "@$ROOT/plan.json" "$APP_ARTIFACT" || true
rg -q 'SpinApplicationResponseCode::okay' "$ROOT/deploy.log" || fail "deploy was not admitted"
DEPLOYMENT_ID=$(( (APP_ID << 48) | 1 ))

identity() { m "identity-$1" 15 "$ROOT/identity-$1.log" deploymentIdentity "$CLUSTER" "$DEPLOYMENT_ID" --seed-details; }
healthy3() { rg -q '^deploymentIdentitySeedDetails .*target=3 deployed=3 healthy=3 ' "$1"; }
wait_healthy() {
  local label=$1 deadline=$(( $(now_ms) + ${2:-120000} )) n=0
  while (( $(now_ms) < deadline )); do
    n=$((n + 1))
    identity "$label-$n" && healthy3 "$ROOT/identity-$label-$n.log" &&
      { cp "$ROOT/identity-$label-$n.log" "$ROOT/identity-$label.log"; return 0; }
    sleep .5
  done
  return 1
}
wait_healthy deployed || fail "stateful deployment did not reach three healthy members"
m report-placement 8 "$ROOT/report-placement.log" clusterReport "$CLUSTER" || fail "clusterReport failed"

# members.json: [{container, machineUUID, index, master, shardGroup}]
python3 - "$ROOT/identity-deployed.log" "$ROOT/report-placement.log" >"$ROOT/members.json" <<'PY_MEMBERS'
import json,re,sys
identity=open(sys.argv[1]).read(); report=open(sys.argv[2]).read()
machines={}
for block in re.findall(r'(?ms)^\s*Machine:.*?(?=^\s*Machine:|\Z)',report):
    m=re.search(r'identity uuid=(0x[0-9a-f]+) .*rackUUID=([0-9]+)',block)
    if m:
        machines[int(m[1],16)]=(int(m[2]),bool(re.search(r'currentMaster=1\b',block)))
members=[]
for line in identity.splitlines():
    if not line.startswith('deploymentIdentitySeedMember '): continue
    f=dict(re.findall(r'(\w+)=(\S+)',line))
    container=int(f['containerUUID'],16); machine=int(f['machineUUID'],16)
    index,master=machines[machine]
    members.append(dict(container=container,containerHex='0x%032x'%container,machineUUID=machine,
                        index=index,master=master,shardGroup=int(f['shardGroup'])))
assert len(members)==3 and len({m['container'] for m in members})==3 and len({m['index'] for m in members})==3, members
print(json.dumps(members))
PY_MEMBERS

# Read-only: the process Prodigy runs for a member and the storage subvolume
# mounted at its /storage. Only /proc and the provider's published runtime PID
# list are read; nothing is written, entered, or signalled.
observe() {
  python3 - "$WORKSPACE" "$ROOT/members.json" <<'PY_OBSERVE'
import json,os,sys
from pathlib import Path
workspace,members_path=sys.argv[1:]
members=json.load(open(members_path))
machine_pids=Path(workspace,'virtual-datacenter.runtime').read_text().split()
ticks=os.sysconf('SC_CLK_TCK')
btime=next(int(l.split()[1]) for l in open('/proc/stat') if l.startswith('btime '))
def cgroup(pid):
    rows=Path('/proc',str(pid),'cgroup').read_text().splitlines()
    return rows[0][3:] if len(rows)==1 and rows[0].startswith('0::') else ''
def stat(pid):
    fields=Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()
    return int(fields[1]),int(fields[19])
by_cgroup={}
for proc in Path('/proc').glob('[0-9]*'):
    try: by_cgroup.setdefault(cgroup(proc.name),[]).append(int(proc.name))
    except (FileNotFoundError,ProcessLookupError,PermissionError): pass
out=[]
for member in members:
    row=dict(container=member['containerHex'],index=member['index'],machinePid=None,pid=None)
    try:
        machine_pid=int(machine_pids[member['index']-1])
        row['machinePid']=machine_pid
        row['machineStart']=stat(machine_pid)[1]
        owner=cgroup(machine_pid).rsplit('/',1)[0]
        pids=by_cgroup.get('%s/containers.slice/%d.slice/leaf'%(owner,member['container']),[])
        roots=[p for p in pids if stat(p)[0] not in set(pids)]
        if len(roots)==1:
            pid=roots[0]; start=stat(pid)[1]
            row.update(pid=pid,start=start,startEpochMs=int((btime+start/ticks)*1000))
            for line in Path('/proc',str(pid),'mountinfo').read_text().splitlines():
                pre,post=line.split(' - ',1)
                pre=pre.split(); post=post.split()
                if pre[4]=='/storage':
                    opts=dict(o.split('=',1) if '=' in o else (o,'') for o in post[2].split(','))
                    row.update(storageRoot=pre[3],storageFs=post[0],storageSource=post[1],
                               subvolid=opts.get('subvolid'),subvol=opts.get('subvol'))
    except (FileNotFoundError,ProcessLookupError,IndexError,ValueError):
        pass
    out.append(row)
print(json.dumps(dict(atMs=int(__import__('time').time()*1000),members=out)))
PY_OBSERVE
}
observe >"$ROOT/observations/baseline.json"
python3 - "$ROOT/observations/baseline.json" <<'PY_BASE' || fail "baseline storage observation is incomplete"
import json,sys
rows=json.load(open(sys.argv[1]))['members']
assert all(r.get('pid') and r.get('storageFs')=='btrfs' and r.get('subvolid') for r in rows), rows
PY_BASE

read -r A_HEX A_INDEX B_INDEX B_GROUP C_HEX CRASH_INDEX CRASH_HEX < <(python3 - "$ROOT/members.json" <<'PY_PICK'
import json,sys
members=json.load(open(sys.argv[1]))
# Kill members on the two non-master machines where possible; the third is
# the untouched witness. The crash targets a non-master machine.
order=sorted(members,key=lambda m:(m['master'],m['index']))
a,b,c=order
crash=next(m for m in order if not m['master'])
print(a['containerHex'],a['index'],b['index'],b['shardGroup'],c['containerHex'],crash['index'],crash['containerHex'])
PY_PICK
)
printf 'deployment=%s killA=%s@%s killB=shardGroup%s@%s witness=%s crash=%s@%s\n' \
  "$DEPLOYMENT_ID" "$A_HEX" "$A_INDEX" "$B_GROUP" "$B_INDEX" "$C_HEX" "$CRASH_HEX" "$CRASH_INDEX" \
  | tee "$ROOT/selection.txt"

# ---- phase 1: two overlapping container kills ---------------------------------
# A by exact UUID, B by deployment/shard-group selector on its machine. Both are
# issued together so B dies while A's restart (1 s backoff) is still pending.
m kill-a 60 "$ROOT/kill-a.log" faultTestCluster "$CLUSTER" kill "$A_INDEX" "$A_HEX" & kill_a=$!
m kill-b 60 "$ROOT/kill-b.log" faultTestCluster "$CLUSTER" kill "$B_INDEX" "$DEPLOYMENT_ID/$B_GROUP" & kill_b=$!
wait "$kill_a" || true
wait "$kill_b" || true
ok "$ROOT/kill-a.log" faultTestCluster || { cat "$ROOT/kill-a.log" >&2; fail "kill A was not applied"; }
ok "$ROOT/kill-b.log" faultTestCluster || { cat "$ROOT/kill-b.log" >&2; fail "kill B was not applied"; }
WATCHED=0
deadline=$(( $(now_ms) + 120000 ))
while (( $(now_ms) < deadline )); do
  WATCHED=$((WATCHED + 1))
  observe >"$ROOT/observations/kill-$WATCHED.json"
  if python3 - "$ROOT/observations/baseline.json" "$ROOT/observations/kill-$WATCHED.json" "$A_INDEX" "$B_INDEX" <<'PY_RESTARTED'
import json,sys
base={r['container']:r for r in json.load(open(sys.argv[1]))['members']}
now={r['container']:r for r in json.load(open(sys.argv[2]))['members']}
killed={int(sys.argv[3]),int(sys.argv[4])}
for uuid,b in base.items():
    n=now[uuid]
    if b['index'] in killed:
        if not n.get('pid') or (n['pid'],n['start'])==(b['pid'],b['start']): raise SystemExit(1)
PY_RESTARTED
  then
    break
  fi
  sleep .5
done
wait_healthy after-kill || fail "deployment did not return to three healthy members after the kills"
observe >"$ROOT/observations/after-kill.json"
python3 - "$ROOT" "$A_INDEX" "$B_INDEX" "$C_HEX" <<'PY_KILL_PROOF' | tee "$ROOT/kill-proof.txt"
import glob,json,re,sys
root,a_index,b_index,witness=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4]
base={r['container']:r for r in json.load(open(root+'/observations/baseline.json'))['members']}
after={r['container']:r for r in json.load(open(root+'/observations/after-kill.json'))['members']}
receipts={}
for name in ('kill-a','kill-b'):
    text=open(root+'/'+name+'.log').read()
    m=re.search(r'faultKill success=1 machine=(\d+) uuid=(\d+) pid=(\d+) pidStart=(\d+) signal=(\w+) exited=1 atMs=(\d+)',text)
    assert m, (name,text)
    receipts[name]=dict(index=int(m[1]),uuid='0x%032x'%int(m[2]),pid=int(m[3]),start=int(m[4]),atMs=int(m[6]),signal=m[5])
ident=open(root+'/identity-after-kill.log').read()
uuids={'0x%032x'%int(u,16) for u in re.findall(r'deploymentIdentitySeedMember .*?containerUUID=([0-9a-f]+)',ident)}
assert uuids==set(base), (uuids,set(base))
restarts={}
for name,r in receipts.items():
    b=base[r['uuid']]; n=after[r['uuid']]
    assert r['signal']=='KILL' and (r['pid'],r['start'])==(b['pid'],b['start']), (r,b)
    assert n['index']==b['index'] and n['pid'] and (n['pid'],n['start'])!=(b['pid'],b['start']), (b,n)
    assert (n['storageRoot'],n['subvolid'],n['subvol'])==(b['storageRoot'],b['subvolid'],b['subvol']), (b,n)
    restarts[name]=n['startEpochMs']
    print('inPlaceRestart member=%s machine=%d uuidSame=1 oldPid=%d newPid=%d subvolid=%s subvol=%s storageRoot=%s killedAtMs=%d restartedAtMs=%d'%(
        r['uuid'],b['index'],b['pid'],n['pid'],n['subvolid'],n['subvol'],n['storageRoot'],r['atMs'],n['startEpochMs']))
# Overlap: B was killed before A's replacement process existed, and vice versa.
assert receipts['kill-b']['atMs']<restarts['kill-a'] and receipts['kill-a']['atMs']<restarts['kill-b'], (receipts,restarts)
w0=base[witness]; w1=after[witness]
for path in sorted(glob.glob(root+'/observations/kill-*.json')):
    w=next(x for x in json.load(open(path))['members'] if x['container']==witness)
    assert (w['pid'],w['start'])==(w0['pid'],w0['start']), (path,w)
assert (w1['pid'],w1['start'],w1['subvolid'])==(w0['pid'],w0['start'],w0['subvolid']), (w0,w1)
print('overlap killB.atMs=%d < restartA.atMs=%d; killA.atMs=%d < restartB.atMs=%d'%(
    receipts['kill-b']['atMs'],restarts['kill-a'],receipts['kill-a']['atMs'],restarts['kill-b']))
print('witness member=%s pid=%d untouched=1 healthy=3 sameUUIDs=1'%(witness,w0['pid']))
PY_KILL_PROOF
[[ ${PIPESTATUS[0]} -eq 0 ]] || fail "kill phase proof failed"

# ---- phase 2: 20 s whole-machine crash ----------------------------------------
cp "$ROOT/observations/after-kill.json" "$ROOT/observations/pre-crash.json"
CRASH_STARTED=$(now_ms)
# The 20 s client timeout reproduces an interrupted operator: the machine must
# still return at the fault's own deadline.
m crash 20 "$ROOT/crash.log" faultTestCluster "$CLUSTER" crash "$CRASH_INDEX" 20000 0 0 0 || true
rg -q 'faultTestCluster admitted=1' "$ROOT/crash.log" || { cat "$ROOT/crash.log" >&2; fail "crash fault was not admitted"; }
SAMPLE=0
RECOVERED=0
deadline=$(( CRASH_STARTED + 180000 ))
while (( $(now_ms) < deadline )); do
  SAMPLE=$((SAMPLE + 1))
  identity "crash-$SAMPLE" || true
  observe >"$ROOT/observations/crash-$SAMPLE.json"
  if (( $(now_ms) - CRASH_STARTED > 25000 )) && healthy3 "$ROOT/identity-crash-$SAMPLE.log" &&
     python3 - "$ROOT/observations/pre-crash.json" "$ROOT/observations/crash-$SAMPLE.json" "$CRASH_HEX" <<'PY_BACK'
import json,sys
before={r['container']:r for r in json.load(open(sys.argv[1]))['members']}
now={r['container']:r for r in json.load(open(sys.argv[2]))['members']}
b=before[sys.argv[3]]; n=now[sys.argv[3]]
raise SystemExit(0 if n.get('pid') and n['machineStart']!=b['machineStart'] else 1)
PY_BACK
  then
    RECOVERED=1
    break
  fi
  sleep 1
done
(( RECOVERED )) || fail "crashed machine's member did not return in place"
m report-after-crash 8 "$ROOT/report-after-crash.log" clusterReport "$CLUSTER" || true
python3 - "$ROOT" "$CRASH_HEX" "$CRASH_STARTED" <<'PY_CRASH_PROOF' | tee "$ROOT/crash-proof.txt"
import glob,json,re,sys
root,member,started=sys.argv[1],sys.argv[2],int(sys.argv[3])
before={r['container']:r for r in json.load(open(root+'/observations/pre-crash.json'))['members']}
expected=set(before)
def sample_key(p): return int(re.search(r'-(\d+)\.(json|log)$',p)[1])
samples=sorted(glob.glob(root+'/identity-crash-*.log'),key=sample_key)
seen=set(); missing=0
for path in samples:
    text=open(path).read()
    uuids={'0x%032x'%int(u,16) for u in re.findall(r'deploymentIdentitySeedMember .*?containerUUID=([0-9a-f]+)',text)}
    seen|=uuids
    d=re.search(r'deploymentIdentitySeedDetails .*target=(\d+) deployed=(\d+) healthy=(\d+)',text)
    if d and int(d[3])<3: missing+=1
    if d: assert int(d[2])<=3, (path,d[0])
assert seen<=expected, ('replacement scheduled', seen-expected)
last=sorted(glob.glob(root+'/observations/crash-*.json'),key=sample_key)[-1]
now={r['container']:r for r in json.load(open(last))['members']}
b=before[member]; n=now[member]
assert n['index']==b['index'] and n['machineStart']!=b['machineStart'] and (n['pid'],n['start'])!=(b['pid'],b['start']), (b,n)
assert (n['storageRoot'],n['subvolid'],n['subvol'])==(b['storageRoot'],b['subvolid'],b['subvol']), (b,n)
print('crashInPlace member=%s machine=%d machineRebooted=1 oldPid=%d newPid=%d subvolid=%s subvol=%s restartedAfterMs=%d samplesBelowHealthy=%d uuidsSeen=%d replacements=0'%(
    member,b['index'],b['pid'],n['pid'],n['subvolid'],n['subvol'],n['startEpochMs']-started,missing,len(seen)))
PY_CRASH_PROOF
[[ ${PIPESTATUS[0]} -eq 0 ]] || fail "crash phase proof failed"

copy_cluster_logs || true
m remove 180 "$ROOT/remove.log" removeCluster "$CLUSTER" || true
ok "$ROOT/remove.log" removeCluster || fail "removeCluster failed"
REMOVED=1
[[ ! -e "$MANIFEST" ]] || fail "test cluster workspace remained after removeCluster"
echo "statefulInplace qualified kills=2 crash=1"
