#!/usr/bin/env bash
set -Eeuo pipefail

subject="${1:-}"
[[ -x "${subject}" ]] || { echo "usage: $0 /path/to/prodigy_dev_serial_upgrade_runtime_qualification.sh" >&2; exit 2; }
harness="$(dirname "${subject}")/prodigy_dev_netns_harness.sh"
[[ -r "${harness}" ]] || { echo "missing serial-upgrade harness: ${harness}" >&2; exit 2; }
work="$(mktemp -d /tmp/prodigy-serial-upgrade-driver-unit.XXXXXX)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/source"
for name in prodigy mothership
do
   cat > "${work}/source/${name}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
   chmod +x "${work}/source/${name}"
done
for name in source.bundle target.bundle app.plan.json app.container.zst
do
   : > "${work}/${name}"
done
printf source >"${work}/source.bundle"
printf target >"${work}/target.bundle"
cat > "${work}/launcher" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$MOCK_ARGS"
if [[ "${MOCK_SUPPRESS_RECEIPT:-0}" == 0 ]] && grep -Fxq -- '--adjacent-clean=1' "$MOCK_ARGS"; then
   value() { sed -n "s/^--$1=//p" "$MOCK_ARGS"; }
   echo "CLEAN_VERSION_TRANSITION cluster=0x1 operation=$(value mothership-plan-upgrade-operation-id) sourceVersion=$(value adjacent-source-version) sourceBundle=$(value adjacent-source-digest) targetVersion=$(value adjacent-target-version) targetBundle=$(value adjacent-target-digest) readyBrains=3 masters=1"
fi
EOF
chmod +x "${work}/launcher"
args="${work}/args"
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 serial-normal
grep -Fx -- "--mothership-update-prodigy-input=${work}/target.bundle" "${args}"
grep -Fx -- "--mothership-plan-upgrade-source-bundle=${work}/source.bundle" "${args}"
grep -Fx -- '--mothership-plan-upgrade-operation-id=0x01' "${args}"
grep -Fx -- "--update-continuity-probe=1" "${args}"
grep -Fx -- "--update-continuity-max-failures=0" "${args}"
! rg -Fq -- '--test-initial-bundle=' "${args}"
[[ "$(rg -F -c -- '"${mothership_bin}" updateProdigy "${cluster_name}" "${mothership_update_prodigy_input}" "${mothership_plan_upgrade_operation_id}"' "${harness}")" == 2 ]]
rg -Fq 'fail "updateProdigy requires a nonzero lower-case 0x hex operation ID"' "${harness}"
set +e
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 follower-link-reconnect >"${work}/skip.log" 2>&1
status="$?"
set -e
[[ "${status}" == 77 ]]
grep -Fq 'typed per-member rollout receipt report' "${work}/skip.log"
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   --clean-adjacent "${work}/source/prodigy" "${work}/source/mothership" "${work}/source.bundle" "${work}/target.bundle" 110 111 0x02
grep -Fx -- "--test-initial-bundle=${work}/source.bundle" "${args}"
grep -Fx -- '--adjacent-clean=1' "${args}"
grep -Fx -- '--adjacent-source-version=110' "${args}"
grep -Fx -- '--adjacent-target-version=111' "${args}"
grep -Fx -- "--adjacent-source-digest=$(sha256sum "${work}/source.bundle" | awk '{print $1}')" "${args}"
grep -Fx -- "--adjacent-target-digest=$(sha256sum "${work}/target.bundle" | awk '{print $1}')" "${args}"
grep -Fx -- '--update-continuity-probe=0' "${args}"
if env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" MOCK_SUPPRESS_RECEIPT=1 "${subject}" \
   --clean-adjacent "${work}/source/prodigy" "${work}/source/mothership" "${work}/source.bundle" "${work}/target.bundle" 110 111 0x02 >"${work}/missing-receipt.log" 2>&1; then exit 1; fi
grep -Fq 'missing or ambiguous completed three-Brain transition receipt' "${work}/missing-receipt.log"
grep -Fx -- '--update-order-budget-ms=390000' "${args}"
! rg -q -- '--deploy-plan-json=|--deploy-container-zstd=|--deploy-ping-port=' "${args}"
set +e
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   --clean-adjacent "${work}/source/prodigy" "${work}/source/mothership" "${work}/source.bundle" "${work}/target.bundle" 110 112 0x02 >"${work}/adjacent-negative.log" 2>&1
status="$?"
set -e
[[ "${status}" == 2 ]]
grep -Fq 'clean-adjacent versions must be adjacent' "${work}/adjacent-negative.log"
set +e
env PRODIGY_DEV_SERIAL_UPGRADE_LAUNCHER="${work}/launcher" MOCK_ARGS="${args}" "${subject}" \
   "${work}/source/prodigy" "${work}/source/mothership" "${work}/target.bundle" "${work}/source.bundle" \
   "${work}/app.plan.json" "${work}/app.container.zst" 0x01 clean-adjacent >"${work}/legacy-clean-negative.log" 2>&1
status="$?"
set -e
[[ "${status}" == 2 ]]
grep -Fq 'clean-adjacent must use the --clean-adjacent form' "${work}/legacy-clean-negative.log"

# Extract the production receipt parser rather than reproducing its rules in
# this contract test.  The cases model reports seen while a serial update is
# all-old, mixed, and finally complete in one sample.
sed -n '/^adjacent_complete_report_members()/,/^wait_adjacent_complete_report()/p' "${harness}" | sed '$d' >"${work}/adjacent-receipt-parser.sh"
cat >"${work}/adjacent-receipt-unit.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
machines=3
source "$1"
make_report() {
   local output=$1 first=$2 second=$3 third=$4 version=$5 digest=$6
   {
      echo 'hasTopology: 1'; echo 'topologyMachines: 3'; echo 'nMachines: 3'
      for row in "$first" "$second" "$third"; do
         IFS=: read -r uuid row_version master <<<"$row"
         printf '    Machine: state=healthy role=brain publicAddresses=::1 privateAddresses=fd00::1\n'
         printf '        identity uuid=%s source=owned backing=owned lifetime=owned provider= region= zone= rackUUID=0 sshAddress=fd00::1 sshPort=22\n' "$uuid"
         printf '        lifecycle controlPlaneReachable=1 runtimeReady=1 currentMaster=%s decommissioning=0 rebooting=0 updatingOS=0 hardwareFailure=0\n' "$master"
         printf '        maintenance runningProdigyVersion=%s approvedBundleSHA256=%s updateStage=idle stagedBundleSHA256=\n' "$row_version" "$digest"
         printf '        collectedAtMs=1000 inventoryComplete=1 benchmarksComplete=0\n'
      done
   } >"$output"
}
old_digest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
new_digest=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
make_report "$2/all-old.log" 0x1:110:1 0x2:110:0 0x3:110:0 110 "$old_digest"
if adjacent_complete_report_members "$2/all-old.log" 111 "$new_digest" "$2/all-old.members"; then exit 1; fi
make_report "$2/partial.log" 0x1:111:1 0x2:110:0 0x3:110:0 110 "$old_digest"
if adjacent_complete_report_members "$2/partial.log" 111 "$new_digest" "$2/partial.members"; then exit 1; fi
make_report "$2/target.log" 0x01:111:1 0x02:111:0 0x03:111:0 111 "$new_digest"
adjacent_complete_report_members "$2/target.log" 111 "$new_digest" "$2/target.members"
[[ "$(tr '\n' ' ' <"$2/target.members")" == '0x1 0x2 0x3 ' ]]
sed 's/inventoryComplete=1/inventoryComplete=0/' "$2/target.log" >"$2/incomplete.log"
if adjacent_complete_report_members "$2/incomplete.log" 111 "$new_digest" "$2/incomplete.members"; then exit 1; fi
EOF
chmod +x "${work}/adjacent-receipt-unit.sh"
"${work}/adjacent-receipt-unit.sh" "${work}/adjacent-receipt-parser.sh" "${work}"
echo 'PASS: serial upgrade driver preserves Mothership-only admission and validates no-app clean-adjacent contracts'
