#!/usr/bin/env bash
set -Eeuo pipefail

# Runs the harness's faults under public traffic against a stand-in
# Mothership, so its reading of reports, logs, fault records and client traffic
# is checked without a cluster. Time is a file: `sleep` moves it, and so does a
# stand-in fault that lasts.
harness="${1:?harness path required}"
source "$(dirname "${harness}")/prodigy_test_signal.sh"
temporary="$(mktemp -d)"
trap 'rm -rf -- "${temporary:?}"' EXIT
awk '
   /^(mothership_locked_retry|select_deployment_block|block_scalar|traffic_machines|traffic_member|start_traffic|finish_traffic|require_traffic_to_the_end|judge_traffic|fault_event_ms|inject_fault|wait_ready_without|neuron_stream_resets|run_traffic_master_crash|run_traffic_worker_link|run_traffic_drain_router_restart|run_traffic_kill_during_master_change|run_public_traffic_fault)\(\)$/ { found++; copying=1 }
   /^traffic_(request_ms|interval_ms|never_answered|not_reached|names|ended_first)=/ { print; variables++ }
   copying { print }
   copying && /^}$/ { finished++; copying=0 }
   END { exit(found == 18 && finished == 18 && variables == 6 ? 0 : 1) }
' "${harness}" >"${temporary}/functions.sh"

unit_state="${temporary}/state"
cat >"${temporary}/mothership" <<'MOTHERSHIP'
#!/usr/bin/env bash
set -euo pipefail
state="$(dirname "$0")/state"
command="$1"; shift 2
echo open >>"${state}/open"
trap 'echo done >>"${state}/done"' EXIT
echo "${command} $*" >>"${state}/commands"
scenario="$(<"${state}/scenario")"
now() { cat "${state}/clock"; }
# The provider's records are on the boot clock.
record()
{
   local boot
   boot="$(python3 -c 'import sys, time
boot = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)
print(int(sys.argv[1]) + (time.clock_gettime_ns(boot) - time.monotonic_ns()) // 1_000_000)' "$2")"
   echo "$1 $2" >>"${state}/events"
   [[ "${scenario}" == no-record ]] || echo "$3 atMs=1 monotonicMs=${boot}" >>"${state}/fault-events.log"
}
relayout() { awk "$@" "${state}/layout" >"${state}/layout.next"; mv "${state}/layout.next" "${state}/layout"; }
case "${command}" in
   faultTestCluster)
      mode="$1" index="$2"
      echo "faultTestCluster admitted=1 identity=unit mode=${mode}"
      if [[ "${scenario}" == "${mode}-refused" ]]; then echo "faultTestCluster success=0"; exit 1; fi
      began="$(now)"
      case "${mode}" in
         kill)
            [[ "$3" == 0x* && "$4" == KILL ]]
            record kill "${began}" "fault-kill runtime=1 faultKill success=1 machine=${index}"
            echo "faultKill success=1 machine=${index} uuid=1 pid=2 pidStart=3 signal=KILL exited=1 atMs=4"
            ;;
         link)
            record down "${began}" "fault-link runtime=1 link=vp${index} state=down"
            # Another machine's record must not be taken for this one.
            record other "$((began + 1))" "fault-link runtime=1 link=vp${index}1 state=down"
            echo "$((began + $3))" >"${state}/clock"
            record up "$(now)" "fault-link runtime=1 link=vp${index} state=up"
            if [[ "${scenario}" == not-ready ]]; then relayout -v m="${index}" '$1 == m { $5 = 0 } { print }'; fi
            ;;
         crash)
            record crash "${began}" "fault-crash runtime=1 machine=${index}"
            if [[ "$3" == 0 ]]
            then
               echo "$((began + 8000))" >"${state}/clock"
               [[ "${scenario}" == no-new-master ]] ||
                  relayout -v m="${index}" '$1 == m { $4 = 0; $5 = 0 } $1 == 2 { $4 = 1 } { print }'
            else
               drains="${began}"
               [[ "${scenario}" != late-drain ]] || drains=$((began + 100000))
               while [[ "$(now)" -lt $((began + $3)) ]]
               do
                  if [[ "$(now)" -gt $((drains + 9000)) && ! -e "${state}/drained" && "${scenario}" != no-drain ]]
                  then
                     touch "${state}/drained"
                     echo "brain planned stop drains deploymentID=$(<"${state}/old") containerUUID=1 successorDeploymentID=2" >>"${state}/log"
                  fi
                  sleep 0.01
               done
               id="containerUUID=1 deploymentID=$(<"${state}/old")"
               case "${scenario}" in
                  no-drain) echo "brain planned stop without drain deploymentID=$(<"${state}/old") containerUUID=1: none" ;;
                  router-refuses) echo "brain replacement TCP drain router withdrawal timed out ${id} routerFragment=5 ioGeneration=2: renewing its control stream" ;;
                  hard-end) echo "brain replacement drain ${id}: replacement drain of container 1 ended: routers never confirmed their withdrawal at the bound; stopping anyway" ;;
                  other-drain) echo "brain replacement TCP drain router withdrawal timed out containerUUID=9 deploymentID=9 routerFragment=5" ;;
               esac >>"${state}/log"
               echo "$(now)" >"${state}/returned"
               if [[ "${scenario}" == not-ready ]]; then relayout -v m="${index}" '$1 == m { $5 = 0 } { print }'; fi
            fi
            ;;
      esac
      echo "faultTestCluster success=1 identity=unit mode=${mode}"
      ;;
   probeTestClusterTraffic)
      [[ "$1 $2 $3 $5 $6 $7 $9" == "198.18.0.1 19090 member 1000 0 4 200" ]]
      began="$(now)"
      echo started >>"${state}/started"
      [[ "${scenario}" != traffic-ends-early ]] || exit 1
      # With a slow cluster the clients are over before the harness waits.
      while [[ ! -e "${state}/release" && ! ( -e "${state}/slow" && "$(now)" -gt $((began + $8 * 200)) ) ]]; do sleep 0.02; done
      python3 - "${state}" "${scenario}" "${began}" "$4" "$8" <<'TRAFFIC'
import json, sys
state, scenario, began, expected, requests = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
events = {}
for line in open(state + '/events'):
    name, at = line.split()
    events.setdefault(name, int(at))
fault = min(events.values())
up = events.get('up')
renewed = int(open(state + '/renewed').read() or 0)
lasting = expected.startswith('member ')
target = int(expected.split()[1].split('@')[0]) if lasting else None
on_worker = target == 0xc5 and up is not None
def answer(client, at, connection_age):
    """pong, unexpected (another container), or how the request failed."""
    if not lasting:
        if scenario == 'fresh-fails' and client == 2 and 0 <= at - (up + 25000 if up else fault + 6000) < 400: return 'connect'
        if up and events['down'] <= at < up + 4000 and client == 0: return 'timeout'
        return 'unexpected'
    if scenario == 'never-pinned' and client == 3: return 'unexpected'
    if on_worker:
        if events['down'] <= at < up: return 'timeout'
        if scenario == 'worker-lost' and at >= up: return 'unexpected'
        if scenario == 'worker-breaks' and renewed <= at < renewed + 400: return 'eof'
    elif scenario == 'lasting-breaks' and client == 1 and fault + 6000 <= at < fault + 6200: return 'eof'
    if 'kill' in events and at >= events['kill']:
        ready = events['kill'] + (1000 if scenario == 'ready-early' else 32000)
        if scenario == 'never-returns' or at < ready: return 'eof' if client % 2 else 'unexpected'
        if scenario == 'returned-breaks' and client == 0 and ready + 20000 <= at < ready + 20200: return 'timeout'
    return 'pong' if connection_age >= 0 else 'unexpected'
for client in range(4):
    connection, open_ = 0, False
    for sequence in range(requests - (1 if scenario == 'traffic-cut' else 0)):
        at = began + sequence * 200
        if not open_: connection += 1; open_ = True
        outcome = answer(client, at, sequence - client)
        if outcome != 'pong': open_ = False
        print(json.dumps({'type': 'request', 'client': client, 'sequence': sequence, 'scheduledNs': at * 1_000_000, 'startNs': at * 1_000_000,
                          'endNs': (at + 3) * 1_000_000, 'success': outcome == 'pong', 'outcome': outcome, 'connection': connection}))
TRAFFIC
      ;;
   *) exit 1 ;;
esac
MOTHERSHIP
chmod +x "${temporary}/mothership"

run_case()
{
   local fault="$1" scenario="${2#slow:}"
   rm -rf "${unit_state}"; mkdir "${unit_state}"
   [[ "$2" != slow:* ]] || touch "${unit_state}/slow"
   echo 1000000 >"${unit_state}/clock"
   echo "${scenario}" >"${unit_state}/scenario"
   echo 0 >"${unit_state}/renewed"
   : >"${unit_state}/log"; : >"${unit_state}/events"; : >"${unit_state}/fault-events.log"; : >"${unit_state}/commands"; : >"${unit_state}/started"; : >"${unit_state}/open"; : >"${unit_state}/done"
   # index role uuid master ready containers
   local -a layout=("1 brain 0xa1 1 1 -" "2 brain 0xa2 0 1 -" "3 brain 0xa3 0 1 0xc3" "4 worker 0xa4 0 1 0xc4" "5 worker 0xa5 0 1 0xc5" "6 worker 0xa6 0 1 -")
   [[ "${scenario}" != bad-placement ]] ||
      layout=("1 brain 0xa1 1 1 0xc1" "2 brain 0xa2 0 1 -" "3 brain 0xa3 0 1 -" "4 worker 0xa4 0 1 0xc4" "5 worker 0xa5 0 1 -" "6 worker 0xa6 0 1 -")
   [[ "${scenario}" != workers-full ]] || layout[5]="6 worker 0xa6 0 1 0xc6"
   printf '%s\n' "${layout[@]}" >"${unit_state}/layout"
   (
      source "${temporary}/functions.sh"
      fail() { echo "FAIL: $*" >&2; exit 1; }
      # The harness needs rg; its patterns here are plain extended ones.
      rg() { grep -E "$@"; }
      traffic_clock_ms() { cat "${unit_state}/clock"; }
      sleep()
      {
         local ms
         # Every client has read the clock before it moves.
         while [[ "$(wc -w <<< "${traffic_names}")" -gt "$(wc -l <"${unit_state}/started")" ]]; do command sleep 0.01; done
         case "$1" in 0.*) ms=$((${1#0.} * 100)) ;; *) ms=$(($1 * 1000)) ;; esac
         echo "$(($(<"${unit_state}/clock") + ms))" >"${unit_state}/clock.next"
         mv "${unit_state}/clock.next" "${unit_state}/clock"
      }
      # The clients finish once the harness waits for them.
      wait()
      {
         local name pid
         for name in ${traffic_names}
         do
            pid="traffic_pid_${name}"
            [[ "$1" != "${!pid}" ]] || touch "${unit_state}/release"
         done
         builtin wait "$@"
      }
      cluster_report()
      {
         local index role uuid master ready containers name pid
         if [[ -e "${unit_state}/slow" && -s "${unit_state}/events" ]]
         then
            echo "$(($(<"${unit_state}/clock") + 200000))" >"${unit_state}/clock.next"
            mv "${unit_state}/clock.next" "${unit_state}/clock"
            for name in ${traffic_names}
            do
               pid="traffic_pid_${name}"
               while prodigy_test_signal 0 "${!pid}" >/dev/null 2>&1; do command sleep 0.02; done
            done
         fi
         while read -r index role uuid master ready containers
         do
            printf 'Machine: state=healthy role=%s publicAddresses=[] privateAddresses=10.0.0.%s\n' "${role}" "$((9 + index))"
            printf '\tidentity uuid=%s source=adopted rackUUID=%s\n' "${uuid}" "${index}"
            printf '\tlifecycle controlPlaneReachable=1 runtimeReady=%s currentMaster=%s decommissioning=0\n' "${ready}" "${master}"
            printf '\tplacement containers=%s applications=\n' "${containers#-}"
         done <"${unit_state}/layout" >"$1"
      }
      rogue_machine_logs() { cat "${unit_state}/log"; }
      container_logs()
      {
         [[ "$1" == App ]]
         [[ "${scenario}" != stream-lives ]] || return 1
         echo "$(<"${unit_state}/clock")" >"${unit_state}/renewed"
         echo "brain neuron stream reset closed machine=165 private4=1 generation=2 cause=recv result=-104 site=x:1" >>"${unit_state}/log"
      }
      deploy_one()
      {
         [[ "$*" == "traffic_successor plan blob 1 " ]]
         deploy_assigned_version=8
         echo "$(<"${unit_state}/clock")" >"${unit_state}/deployed"
      }
      application_report()
      {
         local now returned="" canary=0 base=0
         [[ "$1" == App ]]
         now="$(<"${unit_state}/clock")"
         [[ ! -s "${unit_state}/returned" ]] || returned="$(<"${unit_state}/returned")"
         {
            if [[ -z "${returned}" || "${scenario}" == old-stays || "${now}" -lt $((returned + 9000)) ]]
            then
               printf '\tversionID: 7\n\tstate: DeploymentState::decommissioning\n\tnHealthy: 1\n\tnHealthyCanary: 0\n'
               [[ "${scenario}" == no-canary || "${now}" -lt $(($(<"${unit_state}/deployed") + 6000)) ]] || canary=1
               printf '\tversionID: 8\n\tstate: DeploymentState::canaries\n\tnHealthy: %s\n\tnHealthyCanary: %s\n' "${canary}" "${canary}"
            else
               printf '\tversionID: 8\n\tstate: DeploymentState::running\n\tnHealthy: 1\n\tnHealthyCanary: 0\n'
            fi
         } >"$2"
      }
      tmpdir="${temporary}" mothership_bin="${temporary}/mothership" cluster_name=unit workspace_root="${unit_state}"
      upgrade_public_address=198.18.0.1 deploy_ping_port=19090 public_ingress_index=4 machines=6 brains=3
      resolved_application=App resolved_application_id=100 deploy_assigned_version=7 deploy_assigned_version_primary=7
      traffic_successor_plan_json=plan traffic_successor_container_zstd=blob
      echo "$(((100 << 48) | 7))" >"${unit_state}/old"
      public_traffic_fault="${fault}"
      run_public_traffic_fault
   ) >"${temporary}/case.log" 2>&1
   local status=$?
   # Whatever a failed case left waiting ends before the next one starts.
   echo 100000000 >"${unit_state}/clock"; touch "${unit_state}/release"
   while [[ "$(wc -l <"${unit_state}/done")" -lt "$(wc -l <"${unit_state}/open")" ]]; do sleep 0.02; done
   return "${status}"
}

expect_pass() { run_case "$1" "$2" || { cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 did not pass" >&2; exit 1; }; }
expect_fail()
{
   if run_case "$1" "$2"; then cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 passed" >&2; exit 1; fi
   grep -Fq "FAIL: $3" "${temporary}/case.log" || { cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 failed for another reason" >&2; exit 1; }
}
expect_line() { grep -Eq "$1" "${temporary}/case.log" || { cat "${temporary}/case.log" >&2; echo "FAIL: no line $1" >&2; exit 1; }; }
not_reached="public traffic case not reached:"

expect_pass master-crash good
expect_line '^PUBLIC_TRAFFIC name=lasting kind=lasting clients=4 requests=[1-9][0-9]* failed=0 '
expect_line '^PUBLIC_TRAFFIC name=fresh kind=fresh clients=4 requests=[1-9][0-9]* failed=0 '
expect_line '^PUBLIC_TRAFFIC_ASSERT success fault=master-crash machine=1 newMaster=2$'
grep -Fxq "faultTestCluster crash 1 0 0 0 0" "${unit_state}/commands"
# Not the container on the ingress machine.
grep -Fq "member 195@$(((100 << 48) | 7)) " "${unit_state}/commands"
expect_fail master-crash bad-placement "${not_reached} the master's machine hosts an instance"
expect_fail master-crash never-pinned "${not_reached} fewer than 4 lasting clients"
expect_fail master-crash lasting-breaks "the lasting clients: an established connection broke"
expect_fail master-crash fresh-fails "the fresh clients: a new connection was not served"
expect_fail master-crash crash-refused "Mothership could not crash the master"
expect_fail master-crash no-record "the provider recorded no crash"
expect_fail master-crash no-new-master "no other Brain leads"
expect_fail master-crash traffic-ends-early "the lasting client traffic has no complete result"
expect_fail master-crash traffic-cut "the lasting client traffic has no complete result"

expect_pass worker-link good
expect_line '^PUBLIC_TRAFFIC name=elsewhere kind=lasting clients=4 .* failed=0 '
expect_line '^PUBLIC_TRAFFIC name=worker kind=lasting clients=4 .* failed=0 '
expect_line '^PUBLIC_TRAFFIC_ASSERT success fault=worker-link machine=5 streamRenewedAfterMs=[1-9][0-9]*$'
grep -Fxq "faultTestCluster link 5 36000 0 0 0" "${unit_state}/commands"
expect_fail worker-link bad-placement "${not_reached} no worker but the ingress machine"
expect_fail worker-link stream-lives "${not_reached} the worker's control stream outlived the link fault"
expect_fail worker-link lasting-breaks "the elsewhere clients: an established connection broke"
expect_fail worker-link worker-breaks "the worker clients: an established connection broke"
expect_fail worker-link worker-lost "${not_reached} fewer than 1 worker clients"
# Clients that were over first decide nothing, unless they lost something.
expect_fail worker-link slow:good "${not_reached} the client traffic ended before the observation did: elsewhere worker fresh"
expect_fail worker-link slow:worker-breaks "the worker clients: an established connection broke"
expect_fail worker-link slow:fresh-fails "the fresh clients: a new connection was not served"
expect_fail worker-link fresh-fails "the fresh clients: a new connection was not served"
expect_fail worker-link link-refused "Mothership could not take the worker's link down"
expect_fail worker-link no-record "the provider recorded no link fault"
expect_fail worker-link not-ready "the worker did not come back"

expect_pass drain-router-restart good
expect_line '^PUBLIC_TRAFFIC_DRAIN brain planned stop drains '
expect_line '^PUBLIC_TRAFFIC_ASSERT success fault=drain-router-restart machine=6 retiredAfterReturnMs=[0-9]+$'
grep -Fxq "faultTestCluster crash 6 18000 0 0 0" "${unit_state}/commands"
# Another deployment's drain is not judged.
expect_pass drain-router-restart other-drain
expect_fail drain-router-restart workers-full "${not_reached} every worker hosts an instance"
expect_fail drain-router-restart no-canary "the successor's canary never became healthy"
expect_fail drain-router-restart late-drain "${not_reached} no drain began while the router was down"
expect_fail drain-router-restart no-drain "the old instance was stopped without a drain"
expect_fail drain-router-restart router-refuses "a router left the drain unconfirmed"
expect_fail drain-router-restart hard-end "the old instance ran into the drain's hard end"
expect_fail drain-router-restart old-stays "the old instance was not retired within 45 s"
expect_fail drain-router-restart fresh-fails "the fresh clients: a new connection was not served"
expect_fail drain-router-restart crash-refused "Mothership could not crash and return the router"
expect_fail drain-router-restart not-ready "the router did not come back"

expect_pass kill-during-master-change good
expect_line '^PUBLIC_TRAFFIC name=restarted kind=returned clients=4 .* failed=0 .* firstReturnMs=3[0-9]{4} '
expect_line '^PUBLIC_TRAFFIC_ASSERT success fault=kill-during-master-change container=0xc4 '
[[ "$(grep '^faultTestCluster ' "${unit_state}/commands")" == $'faultTestCluster kill 4 0xc4 KILL\nfaultTestCluster crash 1 0 0 0 0' ]]
expect_fail kill-during-master-change never-returns "the restarted clients: a new connection never reached the restarted container"
expect_fail kill-during-master-change returned-breaks "the restarted clients: a new connection to the restarted container broke"
expect_fail kill-during-master-change ready-early "${not_reached} the new process served before the new master had connected"
expect_fail kill-during-master-change kill-refused "Mothership could not kill the container's process"
expect_fail kill-during-master-change crash-refused "Mothership could not crash the master"
expect_fail kill-during-master-change no-new-master "no other Brain leads"
echo PUBLIC_TRAFFIC_FAULT_UNIT_PASS
