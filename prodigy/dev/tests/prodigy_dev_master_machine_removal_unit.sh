#!/usr/bin/env bash
set -Eeuo pipefail

# Runs the harness's master-machine removal against a stand-in Mothership, so
# its reading of reports, receipts and traffic is checked without a cluster.
harness="${1:?harness path required}"
source "$(dirname "${harness}")/prodigy_test_signal.sh"
temporary="$(mktemp -d)"
trap 'rm -rf -- "${temporary:?}"' EXIT
awk '
   /^(report_members|master_uuid_from_report|wait_removed_from_report|remove_test_machine|start_removal_traffic|assert_removal_traffic|kill_master_during_removal|run_master_machine_removal)\(\)$/ { found++; copying=1 }
   /^removal_(traffic_requests|traffic_pid|repeat_line)=/ { print; variables++ }
   copying { print }
   copying && /^}$/ { finished++; copying=0 }
   END { exit(found == 8 && finished == 8 && variables == 3 ? 0 : 1) }
' "${harness}" >"${temporary}/functions.sh"

# The stand-in keeps the cluster in files: members, master and scenario.
mkdir "${temporary}/state"
cat >"${temporary}/mothership" <<'MOTHERSHIP'
#!/usr/bin/env bash
set -euo pipefail
state="$(dirname "$0")/state"
command="$1"; shift 2
echo "${command} $*" >>"${state}/commands"
line="mothership control request-addMachines waits for the next master"
scenario="$(<"${state}/scenario")"
case "${command}" in
   removeTestClusterMachine)
      uuid="$1"
      refuse() { echo "removeTestClusterMachine success=0 identity=unit failure=$1"; exit 1; }
      [[ "${uuid}" != 0xdead ]] || refuse "no machine of this test cluster has that UUID"
      master="$(<"${state}/master")"
      if [[ "${uuid}" == "${master}" ]]
      then
         [[ "${scenario}" != refused ]] ||
            refuse "the request removes the current master's machine, but only 1 of the 2 Brains that stay can take over; wait until a majority of them is healthy, then repeat it"
         [[ "${scenario}" == silent-hand-over ]] || echo "${line}"
         if [[ "${scenario}" == master-killed ]]; then exec sleep 20; fi
         echo 0xa2 >"${state}/master"
      fi
      grep -v "^${uuid} " "${state}/members" >"${state}/members.next" || true
      [[ "${scenario}" != removes-two ]] || sed -i.bak '$d' "${state}/members.next"
      mv "${state}/members.next" "${state}/members"
      awk '{ n++; if ($2 == "brain") b++; nodes = nodes (n > 1 ? "," : "") "{\"index\":" $3 ",\"role\":\"" $2 "\",\"pid\":1" $3 "}" }
           END { printf "{\"machineCount\":%d,\"brainCount\":%d,\"nodes\":[%s]}\n", n, b, nodes }' "${state}/members" >"${state}/manifest.json"
      echo "removeTestClusterMachine success=1 name=unit machineUUID=${uuid} machineIndex=1 machineCount=3 nBrains=2 topologyVersion=9"
      ;;
   faultTestCluster)
      [[ "$*" == "crash 1 0 0 0 0" ]]
      echo 0xa3 >"${state}/master"
      ;;
   probeTestClusterTraffic)
      python3 - "${scenario}" "$7" "$8" "$9" <<'TRAFFIC'
import json, sys, time
scenario, clients, requests, interval = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
for sequence in range(requests):
    for client in range(clients):
        start = (sequence * interval + 1000) * 1_000_000
        ok = not (client == 0 and sequence == 5)
        if scenario == "outage" and 20 <= sequence < 35: ok = False
        if scenario == "late-failure" and sequence == requests - 3: ok = False
        print(json.dumps({"type": "request", "client": client, "sequence": sequence, "scheduledNs": start, "startNs": start,
                          "endNs": start + 1_000_000, "success": ok, "outcome": "pong" if ok else "eof"}))
if scenario != "traffic-ends-early": time.sleep(3)
TRAFFIC
      ;;
esac
MOTHERSHIP
chmod +x "${temporary}/mothership"

run_case()
{
   local mode="$1" scenario="$2"
   printf '%s\n' "0xa1 brain 1" "0xa2 brain 2" "0xa3 brain 3" "0xa4 worker 4" >"${temporary}/state/members"
   echo 0xa1 >"${temporary}/state/master"
   echo "${scenario}" >"${temporary}/state/scenario"
   : >"${temporary}/state/commands"
   echo '{"machineCount":4,"brainCount":3,"nodes":[{"index":1,"role":"brain","pid":11}]}' >"${temporary}/state/manifest.json"
   (
      source "${temporary}/functions.sh"
      fail() { echo "FAIL: $*" >&2; exit 1; }
      # The harness needs rg; its patterns here are plain extended ones.
      rg() { grep -E "$@"; }
      timeout() { shift 2; "$@"; }
      sleep() { command sleep 0.05; }
      cluster_report()
      {
         local uuid role index
         while read -r uuid role index
         do
            printf 'Machine: state=healthy role=%s publicAddresses=[] privateAddresses=10.0.0.%s\n' "${role}" "$((9 + index))"
            printf '\tidentity uuid=%s source=adopted rackUUID=%s\n' "${uuid}" "${index}"
            printf '\tlifecycle controlPlaneReachable=1 runtimeReady=1 currentMaster=%s decommissioning=0\n' "$([[ "${uuid}" == "$(<"${temporary}/state/master")" ]] && echo 1 || echo 0)"
         done <"${temporary}/state/members" >"$1"
      }
      machine_index_for_uuid() { awk -v want="$2" '$1 == want { print $3 }' "${temporary}/state/members"; }
      probe_until_ready() { :; }
      wait_cluster_healthy() { :; }
      deploy_one() { [[ "$*" == "after_removal plan blob 1 " ]]; resolved_application=After; deploy_assigned_version=7; }
      wait_application_report() { [[ "${deploy_report_application}:${deploy_report_version_id}" == After:7 ]]; }
      tmpdir="${temporary}" mothership_bin="${temporary}/mothership" cluster_name=unit provider_manifest="${temporary}/state/manifest.json"
      upgrade_public_address=198.18.0.1 deploy_ping_port=19090 deploy_ping_payload=ping deploy_ping_expect=pong
      public_ingress_index=4 machines=4 brains=3 after_removal_plan_json=plan after_removal_container_zstd=blob
      remove_master_machine="${mode}" remove_master_max_outage_ms=2000
      run_master_machine_removal
   ) >"${temporary}/case.log" 2>&1
}

expect_pass() { run_case "$1" "$2" || { cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 did not pass" >&2; exit 1; }; }
expect_fail()
{
   if run_case "$1" "$2"; then cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 passed" >&2; exit 1; fi
   grep -Fq "$3" "${temporary}/case.log" || { cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 failed for another reason" >&2; exit 1; }
}

expect_pass hands-over good
grep -q '^MACHINE_REMOVAL_TRAFFIC requests=3600 failed=1 longestOutageMs=[0-9]* failedInLast10s=0 ' "${temporary}/case.log"
grep -q '^MACHINE_REMOVAL_ASSERT success mode=hands-over removed=0xa1 master=0xa2 machines=3 brains=2$' "${temporary}/case.log"
expect_pass refused refused
[[ "$(grep -c . "${temporary}/state/commands")" == 2 ]]
expect_pass master-killed master-killed
grep -q '^MACHINE_REMOVAL_MASTER_KILLED machine=1 newMaster=0xa3 stillMember=1$' "${temporary}/case.log"
expect_fail hands-over silent-hand-over "did not repeat the removal after the hand-over"
expect_fail hands-over refused "could not remove the master's machine"
expect_fail hands-over removes-two "still part of the cluster"
expect_fail hands-over outage "did not answer through the machine removal"
expect_fail hands-over late-failure "did not answer through the machine removal"
expect_fail hands-over traffic-ends-early "traffic ended before the removal"
expect_fail refused good "succeeded with too few healthy Brains"
echo MASTER_MACHINE_REMOVAL_UNIT_PASS
