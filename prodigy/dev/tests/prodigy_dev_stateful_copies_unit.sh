#!/usr/bin/env bash
set -Eeuo pipefail

# Runs the harness's checks of the data that lost stateful members leave
# against a stand-in cluster, so its reading of the reports is checked without
# one. `sleep` moves the clock, which is a file.
harness="${1:?harness path required}"
temporary="$(mktemp -d)"
trap 'rm -rf -- "${temporary:?}"' EXIT
awk '
   /^(traffic_machines|stateful_copy|wait_stateful_copy|run_stateful_copies|delete_stateful_copy)\(\)$/ { found++; copying=1 }
   copying { print }
   copying && /^}$/ { finished++; copying=0 }
   END { exit(found == 5 && finished == 5 ? 0 : 1) }
' "${harness}" >"${temporary}/functions.sh"

state="${temporary}/state"
cat >"${temporary}/mothership" <<'MOTHERSHIP'
#!/usr/bin/env bash
set -euo pipefail
state="$(dirname "$0")/state"
[[ "$1 $2" == "deleteStatefulCopy unit" ]]
echo "$*" >>"${state}/commands"
if [[ "${5:-}" != acceptLastCopy && "$(<"${state}/scenario")" != deletes-unasked ]]
then
   echo "deleteStatefulCopy success=0 failure=this may be the last copy of its data"
   exit 1
fi
echo "$4" >>"${state}/deleted"
[[ "$(<"${state}/scenario")" != deletes-both ]] || printf '%s\n' 0xc3 0xc4 >>"${state}/deleted"
echo "deleteStatefulCopy success=1"
MOTHERSHIP
chmod +x "${temporary}/mothership"

run_case()
{
   local mode="$1" scenario="$2"
   rm -rf "${state}"; mkdir "${state}"
   echo 0 >"${state}/clock"; echo "${scenario}" >"${state}/scenario"
   : >"${state}/deleted"; : >"${state}/commands"; : >"${state}/log"; : >"${state}/faults"
   # index role uuid master ready containers
   local -a layout=("1 brain 0xa1 1 1 -" "2 brain 0xa2 0 1 -" "3 brain 0xa3 0 1 0xc3" "4 worker 0xa4 0 1 0xc4" "5 worker 0xa5 0 1 0xc5" "6 worker 0xa6 0 1 -")
   [[ "${scenario}" != one-member ]] || layout=("1 brain 0xa1 1 1 0xc1" "2 brain 0xa2 0 1 -" "3 brain 0xa3 0 1 -")
   printf '%s\n' "${layout[@]}" >"${state}/layout"
   (
      source "${temporary}/functions.sh"
      fail() { echo "FAIL: $*" >&2; exit 1; }
      timeout() { shift; "$@"; }
      sleep() { echo "$(($(<"${state}/clock") + ${1%.*}))" >"${state}/clock.next"; mv "${state}/clock.next" "${state}/clock"; }
      inject_fault()
      {
         echo "$*" >>"${state}/faults"
         [[ "${scenario}" != kill-refused ]] || { echo refused >"${tmpdir}/traffic-fault.log"; return 1; }
         echo "faultKill success=1 container=$3 exited=1 " >"${tmpdir}/traffic-fault.log"
      }
      rogue_machine_logs() { cat "${state}/log"; }
      wait_application_report() { [[ "${scenario}" != not-whole ]]; }
      cluster_report()
      {
         local index role uuid master ready containers now
         now="$(<"${state}/clock")"
         [[ "${scenario}" != unavailable || "${now}" -lt 10 ]] || { echo "statefulCopies unavailable: unit" >"$1"; return 0; }
         while read -r index role uuid master ready containers
         do
            printf 'Machine: state=healthy role=%s publicAddresses=[] privateAddresses=10.0.0.%s\n' "${role}" "$((9 + index))"
            printf '\tidentity uuid=%s source=adopted rackUUID=%s\n' "${uuid}" "${index}"
            printf '\tlifecycle controlPlaneReachable=1 runtimeReady=%s currentMaster=%s decommissioning=0\n' "${ready}" "${master}"
            printf '\tplacement containers=%s applications=\n' "${containers#-}"
            grep -q "^kill ${index} ${containers} KILL$" "${state}/faults" && [[ "${now}" -ge 2 && "${scenario}" != not-listed ]] || continue
            ! grep -qx "${containers}" "${state}/deleted" || continue
            if [[ "${now}" -lt 4 ]]
            then
               printf '\tstatefulCopy container=%s application=App deploymentID=7 shardGroup=0 storageMB=64 since=unknown state=notListed reason="its machine has not listed it yet"\n' "${containers}"
            elif [[ "${mode}" == one-lost && "${scenario}" != stays && "${now}" -ge 30 ]] ||
                 [[ "${scenario}" == goes-later && "${now}" -ge 80 ]]
            then
               [[ "${scenario}" == no-log ]] || echo "neuron deletes the stateful copy uuid=$((containers)) deploymentID=7 shardGroup=0" >>"${state}/log"
            else
               printf '\tstatefulCopy container=%s application=App deploymentID=7 shardGroup=0 storageMB=64 since=unknown state=kept reason="its shard group lost a majority of its members"\n' "${containers}"
            fi
         done <"${state}/layout" >"$1"
      }
      tmpdir="${temporary}" mothership_bin="${temporary}/mothership" cluster_name=unit stateful_copies="${mode}"
      run_stateful_copies
   ) >"${temporary}/case.log" 2>&1
}

expect_pass() { run_case "$1" "$2" || { cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 did not pass" >&2; exit 1; }; }
expect_fail()
{
   if run_case "$1" "$2"; then cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 passed" >&2; exit 1; fi
   grep -Fq "FAIL: $3" "${temporary}/case.log" || { cat "${temporary}/case.log" >&2; echo "FAIL: $1/$2 failed for another reason" >&2; exit 1; }
}

expect_pass one-lost good
[[ "$(<"${state}/faults")" == "kill 3 0xc3 KILL" ]]
[[ ! -s "${state}/commands" ]]
expect_fail one-lost not-listed "the data of 0xc3 is not listed after its member ended"
expect_fail one-lost stays "the data stays although its shard group is whole"
expect_fail one-lost unavailable "the data stays although its shard group is whole"
expect_fail one-lost no-log "no machine deleted the data that the master named"
expect_fail one-lost not-whole "the application is not whole"
expect_fail one-lost kill-refused "Mothership could not kill the member's process"

expect_pass majority-lost good
[[ "$(<"${state}/faults")" == $'kill 3 0xc3 KILL\nkill 4 0xc4 KILL' ]]
[[ "$(wc -l <"${state}/commands")" -eq 2 && "$(wc -l <"${state}/deleted")" -eq 1 ]]
expect_fail majority-lost one-member "the cluster does not run enough members"
expect_fail majority-lost goes-later "the data of 0xc3 did not stay"
expect_fail majority-lost deletes-unasked "the last copy was deleted without the explicit word"
expect_fail majority-lost deletes-both "deleting one copy took the other too"
echo STATEFUL_COPIES_UNIT_PASS
