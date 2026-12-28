# Machine removal and recovery

**Result** — Done. Reproduced all eight bugs against the base. The final Linux suites pass. An unmarked former compaction donor still requires a separate design decision.

**Branch** — prodigy `codex/prodigy-drain-bugs`, base `0e3aa5958d53128a0fab3860ccb63ddbd760c509`, last code commit `08367c52`.

## Findings and changes

| Case | Earliest verified origin | Change |
|---|---|---|
| 1 | d75ab352 2026-04-11 already removed topology before settlement. 83926dd2 2026-12-26 explicitly excluded rented records. | e0d561bc retains created machines through the topology merge and recovers recorded ownership before settlement. The old zero-delete expectation represented a leak. |
| 2 | d75ab352 2026-04-11 fresh purchase ordering, 94f1ed92 2026-10-14 resumed purchase. | 1c138f55 checks projected counts early and keeps late validation. fa23afd9 discounts departing machines in the recovered projection. |
| 3 | 3419be26 2026-08-01 copied only the cloud ID. Schema budgets arrived in 3ddfdffe 2026-12-12. | 1c138f55 copies the complete billing identity on create and merge. Legacy records without schema remain uncounted. Growth already counts retirement once by schema. Updated the hold guidance and docs for retained data. |
| 4 | d75ab352 2026-04-11 deficit-only recovery. a289ae96 2026-12-27 in-memory replacement link. | 4cb51087 recovers a surplus on a leaving host only with enough healthy peers, keeping durable moves separate. |
| 5 | b876670a 2026-12-13 refused resize, 9084b8f5 2026-12-26 drain. | a0f428b3 requests a single destination through managed supply and repeats without the permanent latch. |
| 6 | 9084b8f5 2026-12-26 discarded the preparation result. | e27dc0e8 keeps a per-machine store refusal, logs changes and reports the hold. |
| 7 | d75ab352 2026-04-11 lacked a final check. 36d6d3ea 2026-12-26 added the master-only guard. | c9ae253d checks surviving readiness and OS updates on fresh, resumed and retirement paths. |
| 8 | d75ab352 2026-04-11 already drained without a gate. 1fc1c57b and 29ff846c 2026-12-09 added the lost-machine guard and recovery predicate. | 37a26c27 waits for recovery, leaves members indexed and relies on drain polling to revisit. |

The root revision has no parent for earlier attribution. Dates checked against history. Cases 2 and 3 accidentally shared the first commit for 2. I preserved published history.

## Merge review

Compared base functions with `claude/project-thread-f41l5u` at `71360731e69cdb9559bde2bad24f3d6377237114`. Differing existing bodies include Brain pendingMachineSupply, requestManagedSupply and addMachines, ApplicationDeployment loadStress and MachineCapacityDemand report formatting, and testConcurrentStatefulBudgetHolds. Check the adjacent requestStatefulScaleCapacity, demand fields and TestBrain additions as well. The other branch adds a case immediately after testMasterHandsOffBeforeItsOwnRemoval. New helpers here include validateAddMachinesBrainCount, both brainRemovalReady forms, requestMemberMoveCapacity (base, Brain, deployment and double), clearMemberMoveCapacity, reportMemberDrainHolds, retireRecoveredDrainSurplus, drainResumedDeployment and the test memberRelocation override. New scenarios cover both recovered surpluses and voluntary drain after promotion.

## Checks

macOS arm64. `container list --quiet | wc -l` printed `1`. Another session owned the Linux slot. `git diff --check 0e3aa595 HEAD` exited 0 with no output. The following scratch checks only test source structure and field assignments. Paths are relative. Ran `bash .run/checks.sh {1..8}` on the base and branch.

```text
case 1
FAIL retain created members through topology merge
FAIL allow legacy created records
FAIL consult recorded ownership for inventory objects
PASS stage before operation removal
exit 1
case 2
fresh pre-journal FAIL
resume pre-dispatch FAIL
late check PASS
exit 1
case 3
FAIL missing retirement copies: retiredMachineIdentity.cloud.schema, retiredMachineIdentity.kind, retiredMachineIdentity.cloud.providerMachineType, retiredMachineIdentity.vmImageURI, mergeRetiredMachineIdentity.cloud.schema, mergeRetiredMachineIdentity.kind, mergeRetiredMachineIdentity.cloud.providerMachineType, mergeRetiredMachineIdentity.vmImageURI
exit 1
case 4
source contract Stateless recovery schedules surplus stop FAIL
source contract Stateful recovery schedules surplus stop FAIL
exit 1
case 5
FAIL drain and refusal use member demand
FAIL repeat without a latch
FAIL one member through managed supply
FAIL avoid shard quote
FAIL exclude outgoing machines from incoming inventory only on moves
FAIL separate budget reporting
exit 1
case 6
Traceback (most recent call last):
  File ".run/bug6/check.py", line 4, in <module>
    assert not re.search(r'\(void\)\s*thisBrain->prepareMemberRelocations', body), "discarded member relocation refusal"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: discarded member relocation refusal
exit 1
case 7
live ready check before topology persistence FAIL
resume ready check before topology persistence FAIL
retirement ready check before topology persistence FAIL
exit 1
case 8
Traceback (most recent call last):
  File ".run/bug8/order.py", line 10, in <module>
    assert 'lifecycleAwaitingPromotionResume()' in prefix and 'armDeploymentRecoveryRecheck()' in prefix, 'voluntary drain reaches scheduling without recovery gate'
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: voluntary drain reaches scheduling without recovery gate
exit 1
--- branch ---
case 1
PASS retain created members through topology merge
PASS allow legacy created records
PASS consult recorded ownership for inventory objects
PASS stage before operation removal
exit 0
case 2
fresh pre-journal PASS
resume pre-dispatch PASS
late check PASS
exit 0
case 3
PASS retirement source contract (8 field assignments)
exit 0
case 4
source contract Stateless recovery schedules surplus stop PASS
source contract Stateful recovery schedules surplus stop PASS
exit 0
case 5
PASS drain and refusal use member demand
PASS repeat without a latch
PASS one member through managed supply
PASS avoid shard quote
PASS exclude outgoing machines from incoming inventory only on moves
PASS separate budget reporting
exit 0
case 6
PASS: member relocation refusal handled
exit 0
case 7
live ready check before topology persistence PASS
resume ready check before topology persistence PASS
retirement ready check before topology persistence PASS
exit 0
case 8
voluntary drain checks recovery before scheduling and keeps the indexed retry
exit 0
```

<details><summary>Scratch checks for reproduction</summary>

The first file is .run/checks.sh. Split the Python files at their path comments.

```text
#!/bin/bash
set -u
dir="$PWD/.run"
check() {
 case "$1" in
 1) python3 "$dir/bug1/contract.py";;
 2) python3 "$dir/bug2/order.py" < prodigy/brain/brain.h;;
 5) python3 "$dir/bug5/routing.py";;
 8) python3 "$dir/bug8/order.py" .;;
 *) python3 "$dir/bug$1/check.py";;
 esac
}
for i in "$@"; do echo "case $i"; check "$i"; echo "exit $?"; done
# .run/bug1/contract.py
from pathlib import Path
s=Path('prodigy/brain/brain.h').read_text()
merge=s.split('bool mergePendingAddMachinesTopology(')[1]
record=s.split('bool recordedMachineCanRetire(')[1].split('\n  }')[0]
settle=s.split('void settlePendingAddMachinesOperationAsync(')[1].split('\n  }')[0]
checks={'retain created members through topology merge':'!retirementDeletesProviderMachine(existing)' in merge,
'allow legacy created records':'if (retirementDeletesProviderMachine(record) ||' not in record,
'consult recorded ownership for inventory objects':'retirementDeletesProviderMachine(removedMachine)' in settle,
'stage before operation removal':settle.index('stageMachineDecommission')<settle.index('stagePendingAddMachinesOperationRemoval')<settle.index('commitMachineRetirementJournalAsync')}
for name,ok in checks.items(): print('PASS' if ok else 'FAIL',name)
raise SystemExit(int(not all(checks.values())))
# .run/bug2/order.py
import sys
source = sys.stdin.read()
fresh = source.split("void addMachines(Mothership",1)[1]
resume = source.split("void resumePendingAddMachinesOperationAsync(",1)[1]
def checked(block):
    return any(x in block for x in ("clusterTopologyBrainCountSatisfiesQuorum(", "validateAddMachinesBrainCount("))
checks = {
"fresh pre-journal": checked(fresh.split("journalAddMachinesOperation(",1)[0]),
"resume pre-dispatch": checked(resume.split("bindPurchaseDispatch(",1)[0]),
"late check": checked(fresh.split("iaas->spinMachinesForCall(",1)[1].split("const bool journalWasNew",1)[0])
}
for k,v in checks.items(): print(k, "PASS" if v else "FAIL")
exit(int(not all(checks.values())))
# .run/bug3/check.py
from pathlib import Path
import sys
source = Path("prodigy/brain/brain.h").read_text()
missing = []
for function, rhs in [
    ("static ClusterMachine retiredMachineIdentity(", ["candidate.slug","candidate.bareMetal","candidate.type","candidate.currentImageURI"]),
    ("static bool mergeRetiredMachineIdentity(", ["candidateIdentity.cloud.schema","candidateIdentity.kind","candidateIdentity.cloud.providerMachineType","candidateIdentity.vmImageURI"])
]:
    body = source.split(function,1)[1].split("\n  }",1)[0]
    for name, value in zip(["cloud.schema","kind","cloud.providerMachineType","vmImageURI"], rhs):
        if "identity."+name+" = "+value not in body:
            missing.append(function.split()[-1][:-1]+"."+name)
if missing:
    sys.exit("FAIL missing retirement copies: "+", ".join(missing))
print("PASS retirement source contract (8 field assignments)")
# .run/bug4/check.py
from pathlib import Path
code=Path("prodigy/brain/deployments.h").read_text()
recovery=code.split("void recoverAfterReboot(void)",1)[1].split("bool restoredRunningAwaitsWormholeRoutes",1)[0]
failed=False
for kind in ("Stateless","Stateful"):
    stop="schedule"+kind+"Destruction("
    ok=stop in recovery or ("retireRecoveredDrainSurplus()" in recovery and stop in code.split("void retireRecoveredDrainSurplus(void)")[-1].split("\n  }")[0])
    print("source contract",kind,"recovery schedules surplus stop", "PASS" if ok else "FAIL")
    failed |= not ok
raise SystemExit(int(failed))
# .run/bug5/routing.py
from pathlib import Path
d = Path('prodigy/brain/deployments.h').read_text()
b = Path('prodigy/brain/brain.h').read_text()
routes = d[d.index('  void relocateDrainedMembers'):d.index('  void recoverScalerEvaluationTime')]
tests = {
 'drain and refusal use member demand':routes.count('requestMemberMoveCapacity()') == 2 and 'requestStatefulScaleCapacity' not in routes,
 'repeat without a latch':'!member->drainAwaitingCapacity' not in routes and 'shortfallRequested' not in routes,
 'one member through managed supply':'ApplicationLifetime::base, 1, 1, true, true' in b,
 'avoid shard quote':'if (scaling && !memberMove)' in b,
 'exclude outgoing machines from incoming inventory only on moves':'pendingMachineSupply(topology, schema.schema, memberMove)' in b and 'memberMove && (machine->state == MachineState::decommissioning' in b,
 'separate budget reporting':' purpose=move' in d and 'Purpose::move' in b
}
for name, ok in tests.items(): print('PASS' if ok else 'FAIL', name)
raise SystemExit(not all(tests.values()))
# .run/bug6/check.py
from pathlib import Path
import re
body = Path('prodigy/brain/deployments.h').read_text().split('void relocateDrainedMembers(')[1].split('\n  }')[0]
assert not re.search(r'\(void\)\s*thisBrain->prepareMemberRelocations', body), "discarded member relocation refusal"
assert "prepareMemberRelocations" in body and "drain" in body and "refused" in body
print('PASS: member relocation refusal handled')
# .run/bug7/check.py
from pathlib import Path
src = Path('prodigy/brain/brain.h').read_text()
failed = False
for path, anchor in [('live', 'mergePendingAddMachinesTopology(*pendingOperation, &startedMachines'), ('resume', 'mergePendingAddMachinesTopology(operation, mergedTopology, failure) == false'), ('retirement', 'void reconcileRetiredMachineAuthoritativeTopology(void)')]:
    start = src.index(anchor)
    end = src.index('persistAuthoritativeClusterTopologyAsync(', start)
    ok = 'brainRemovalReady(' in src[start:end]
    print(path, 'ready check before topology persistence', 'PASS' if ok else 'FAIL')
    failed |= not ok
raise SystemExit(int(failed))
# .run/bug8/order.py
from pathlib import Path
import sys
root=Path(sys.argv[1])/'prodigy/brain'
b=(root/'brain.h').read_text()
d=(root/'deployments.h').read_text()
call=b[b.index('  void drainMachine(Machine *machine)'):b.index('  void evacuateFailedMachineContainers(')]
if '->drainResumedDeployment(machine)' in call:
    call=d[d.index('  void drainResumedDeployment('):d.index('  void drainMachine(Machine *machine, bool failed')]
prefix=call[:call.index('drainMachine(machine, false)')]
assert 'lifecycleAwaitingPromotionResume()' in prefix and 'armDeploymentRecoveryRecheck()' in prefix, 'voluntary drain reaches scheduling without recovery gate'
assert 'if (machine->indexedContainerCount() > 0 && statefulDrainRefusal(machine, false).size() == 0) drainMachine(machine);' in b
print('voluntary drain checks recovery before scheduling and keeps the indexed retry')
```
</details>

## Not done and open questions

No provider calls or live cluster. The remaining question concerns former compaction donors, as described below.

## Linux verification

On Linux 7.1.3-appledev aarch64, Clang 22.1.6, root in a disposable Apple Container with six CPUs and 24 GiB. Each original revision used a separate source archive under `$B/src` and a separate build. The following commands use `$B=/root/build/<label>` for the corresponding output label. The local package cache was seeded from the runner. Ninja ran with a memory guard. Each test used a fresh mount and network namespace, checked against the guest parent, with private temporary mounts and loopback up.

```sh
export CC=clang CXX=clang++ CMAKE_BUILD_PARALLEL_LEVEL=6 CARGO_BUILD_JOBS=6 MAKEFLAGS=-j6 DEPOS_LINUX_ISOLATION=host
cmake -S "$B/src/prodigy/dev" -B "$B/build" -GNinja \
  -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics \
  -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$B/lb" -DDEPOS_ROOT="$B/depos-root" \
  -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$B/release-depofiles" \
  -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Release -DPROJECT_ENABLE_TESTS=ON \
  -DPRODIGY_DEV_BASICS_SOURCE_MODE=RELEASE
# In each test namespace, from "$B/build", with the unit name in $unit.
# A suffix after ".unit" or "_unit" gives PRODIGY_TEST_ONLY. Otherwise it was unset.
bash "$B/src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$B/build/$unit"
```

```sh
suite="prodigy_deployments_unit prodigy_brain_replication_credentials_unit prodigy_mothership_pricing_unit prodigy_brain_machine_lifecycle_unit prodigy_brain_master_uuid_unit prodigy_brain_retirement_authority_ack_unit"
# b2base 0e3aa595
ninja -C "$B/build" -j6 -k0 $suite prodigy_pingpong_container_artifact prodigy_plan_admission_unit
# After pristine tests, on a temporary copy, then restore both test sources
python3 drainproof.py /root/build/b2base/src /root/build/b2/src
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit prodigy_brain_replication_credentials_unit
# b2 1793fbbe
ninja -C "$B/build" -j6 -k0 $suite prodigy_pingpong_container_artifact
# First two fixture changes, then after each replication fixture change
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit prodigy_brain_replication_credentials_unit
ninja -C "$B/build" -j6 -k0 prodigy_brain_replication_credentials_unit
# Repeated proof 3 on the base after correcting the fixture, then restored the tests
python3 drainproof.py /root/build/b2base/src /root/build/b2/src
ninja -C "$B/build" -j6 -k0 prodigy_brain_replication_credentials_unit
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit
# Base after checking both restored source blobs, then branch after the clock fix
touch "$B/src/prodigy/dev/tests/"prodigy_{deployments,brain_replication_credentials}_unit.cpp
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit prodigy_brain_replication_credentials_unit
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit
```

All configurations and builds exited 0. Base and branch each had their own build directory. Test-only edits rebuilt incrementally. The transport run set `PRODIGY_TEST_TRANSPORT_CREDENTIALS_ONLY=1`. The names after each prefix and any selector after the dot give the unit command above. The unit binaries linked malloc and mi_malloc at the same address.

The pristine base passed all six programs. To check old behavior, the temporary drainproof script transplanted the branch cases into the two base tests and dispatched them separately. It removed the override specifier on the move counter, omitted the new budget-format assertion that needs the new enum, and used the old direct drain dispatch for case 8. Production code stayed at base. All eight checks failed as expected. For case 3 use the corrected newproof run. The old journal still lost the type and image. The extra legacy failure in the first proof was a fixture error.

Linux exposed five fixture problems. The assertions and production safety checks stand.

- Move budget case from a0f428b3 (2026-12-27), exposed by 95d126cb (2026-12-27), fixed in 5a4592a2. An unused quote expires. Supply a member still waiting on a leaving machine.
- Retirement fixture from 40785aba (2026-12-25), exposed by c9ae253d (2026-12-27), fixed in 443353d7. No surviving Brain was runtime-ready. Both initial replication runs failed retirement checks and exited 139. Marking the running survivors ready resolved the cascade and the crash. The exact faulting instruction was not isolated.
- Legacy budget fixture from 1c138f55 (2026-12-27), fixed in e6d33d0c. Live inventory independently consumes budget. Verify that first, then remove the fixture from live inventory to measure only the journal charge.
- Dual-loss fixture from 20cf3848 (2026-12-21), exposed by c9ae253d (2026-12-27), fixed in f34f3c9c. The active master existed only in the topology. Register its healthy runtime machine too, leaving the loss and replacement assertions unchanged.

- Pre-existing crash-loop test race from 62909af4 (2026-12-26), fixed in 08367c52. The base and branch both failed the mixed-log assertion. The fixture put the unreadable bundle 69 ms in the future. The reader in `prodigy/neuron/containers.h` correctly skips future timestamps. Start the loop 69 ms earlier so the same 64 retained entries are eligible immediately. Both complete deployment reruns then passed.

The repeat run on b2base used a stale proof binary. Restoring the original file timestamps caused Ninja to report `ninja: no work to do.` The failures in that run belong to the transplanted tests. For pristine, verified both source blobs against Git, touched both files and rebuilt both programs. The unchanged base then reproduced the intermittent log failure. No other final failures. No live calls, eBPF or speed measurements.

```text
b2base prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b2base prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=353 failed=0
b2base prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=0
b2base prodigy_brain_replication_credentials_unit.machine-purchase-status exit=0
MACHINE_PURCHASE_STATUS_RESULT passed=149 failed=0
b2base prodigy_brain_replication_credentials_unit.managed-machine-demand exit=0
MANAGED_MACHINE_DEMAND_RESULT passed=232 failed=0
b2base prodigy_deployments_unit exit=0
b2base prodigy_brain_replication_credentials_unit exit=0
b2base prodigy_mothership_pricing_unit exit=0
b2base prodigy_brain_machine_lifecycle_unit exit=0
b2base prodigy_brain_master_uuid_unit exit=0
b2base prodigy_brain_retirement_authority_ack_unit exit=0
b2base prodigy_plan_admission_unit exit=0
b2base proof-prodigy_brain_replication_credentials_unit.drain-proof-1 exit=1
FAIL: resumed_settlement_records_an_unknown_machine
FAIL: resumed_settlement_of_an_unknown_machine_ends
FAIL: resumed_settlement_of_an_unknown_machine_ends
FAIL: rented_machine_remains_until_retirement_is_durable
drain-proof-1 passed=833 failed=4
b2base proof-prodigy_brain_replication_credentials_unit.drain-proof-2 exit=1
FAIL: addmachines_rejects_fourth_brain_before_journaling_or_buying
FAIL: resume_pending_addmachines_rejects_fourth_brain_before_any_purchase
drain-proof-2 passed=814 failed=2
b2base proof-prodigy_brain_replication_credentials_unit.drain-proof-3 exit=1
FAIL: retired_vm_preserves_the_managed_machine_type_and_image
FAIL: legacy_retirement_without_a_schema_is_uncharged
FAIL: retirement_merge_recovers_the_managed_machine_type_and_image
FAIL: retirement_sparse_alias_keeps_provider_type_and_image
FAIL: grow_machines_explains_a_retirement_held_for_data
drain-proof-3 passed=857 failed=5
b2base proof-prodigy_brain_replication_credentials_unit.drain-proof-7 exit=1
FAIL: removal_of_another_brain_waits_for_a_surviving_majority
FAIL: resumed_removal_waits_for_the_staying_brain_to_finish_its_update
drain-proof-7 passed=836 failed=2
b2base proof-prodigy_deployments_unit.drain-proof-4 exit=1
FAIL: recovered_stateless_drain_stops_only_the_source
FAIL: recovered_stateless_drain_keeps_the_target_serving
FAIL: recovered_stateless_drain_surplus
FAIL: recovered_store_without_a_leaving_machine_keeps_every_member
FAIL: recovered_store_waits_for_the_group_to_serve
FAIL: recovered_store_stops_only_the_leaving_member
FAIL: recovered_stateful_drain_surplus
drain-proof-4 passed=2 failed=2
b2base proof-prodigy_deployments_unit.drain-proof-5 exit=1
neverShard=0 after two drains scaleRequests=1 moveRequests=0 awaiting=1
FAIL: drain_retries_member_supply
FAIL: refused_grant_retries_member_supply
FAIL: destination_ends_member_supply_wait
neverShard=1 after two drains scaleRequests=1 moveRequests=0 awaiting=1
FAIL: never_shard_drain_retries_member_supply
FAIL: refused_grant_retries_member_supply
FAIL: destination_ends_member_supply_wait
drain-proof-5 passed=14 failed=6
b2base proof-prodigy_deployments_unit.drain-proof-6 exit=1
FAIL: drain_retries_and_reports_a_refused_member_move_once
FAIL: drain_reports_a_store_that_is_not_running
FAIL: drain_reports_a_waiting_version
FAIL: drain_reports_an_open_move
FAIL: drain_drops_the_hold_when_the_move_starts
drain-proof-6 passed=7 failed=5
b2base proof-prodigy_deployments_unit.drain-proof-8 exit=1
FAIL: promotion_holds_a_voluntary_drain_before_rebuilding_counters
FAIL: voluntary_drain_waits_for_promotion
drain-proof-8 passed=1 failed=1
b2base newproof-prodigy_brain_replication_credentials_unit.drain-proof-3 exit=1
FAIL: retired_vm_preserves_the_managed_machine_type_and_image
FAIL: retirement_merge_recovers_the_managed_machine_type_and_image
FAIL: retirement_sparse_alias_keeps_provider_type_and_image
FAIL: retirement_with_a_required_image_still_counts_after_a_sparse_alias
FAIL: grow_machines_explains_a_retirement_held_for_data
drain-proof-3 passed=858 failed=5
b2base repeat-prodigy_deployments_unit exit=1
neverShard=0 after two drains scaleRequests=1 moveRequests=0 awaiting=1
FAIL: drain_retries_member_supply
FAIL: refused_grant_retries_member_supply
FAIL: destination_ends_member_supply_wait
neverShard=1 after two drains scaleRequests=1 moveRequests=0 awaiting=1
FAIL: never_shard_drain_retries_member_supply
FAIL: refused_grant_retries_member_supply
FAIL: destination_ends_member_supply_wait
FAIL: drain_retries_and_reports_a_refused_member_move_once
FAIL: drain_reports_a_store_that_is_not_running
FAIL: drain_reports_a_waiting_version
FAIL: drain_reports_an_open_move
FAIL: drain_drops_the_hold_when_the_move_starts
FAIL: promotion_holds_a_voluntary_drain_before_rebuilding_counters
FAIL: voluntary_drain_waits_for_promotion
FAIL: recovered_stateless_drain_stops_only_the_source
FAIL: recovered_stateless_drain_keeps_the_target_serving
FAIL: recovered_stateless_drain_surplus
FAIL: recovered_store_without_a_leaving_machine_keeps_every_member
FAIL: recovered_store_waits_for_the_group_to_serve
FAIL: recovered_store_stops_only_the_leaving_member
FAIL: recovered_stateful_drain_surplus
b2base pristine-prodigy_brain_replication_credentials_unit.master-machine-loss exit=0
MASTER_MACHINE_LOSS_RESULT passed=68 failed=0
b2base pristine-prodigy_deployments_unit exit=1
FAIL: container_logs_one_unreadable_log_leaves_the_others_readable
b2 prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=532 failed=0
b2 prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: member_move_budget_is_independent_of_shard_and_resize
stateful_combined_scalers passed=385 failed=1
b2 prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=139
FAIL: transport_retirement_revokes_a_brain_after_its_durable_removal
FAIL: transport_retirement_of_a_brain_leaves_the_others_and_settles
FAIL: transport_retirement_of_a_brain_shrinks_the_electorate
FAIL: transport_retirement_of_a_brain_waits_for_a_topology_majority
FAIL: transport_repeated_brain_replacement_never_loses_the_credential_quorum
FAIL: transport_repeated_brain_replacement_leaves_only_the_live_electorate
FAIL: transport_unfinished_rotation_completes_and_releases_its_retired_voters
FAIL: transport_unfinished_enrollment_completes_without_its_retired_voters
FAIL: transport_completed_enrollment_releases_its_retired_voters
FAIL: transport_abandoned_enrollment_releases_its_retired_voters
FAIL: transport_returning_machine_fixture_records_the_removal
FAIL: transport_retirement_record_does_not_wait_for_a_machine_that_joins_again
FAIL: transport_returning_machine_stays_a_member
FAIL: transport_rotation_of_a_retired_brain_finishes_and_is_revoked
FAIL: transport_history_revokes_each_retired_brain_through_its_lifecycle
FAIL: transport_retired_brain_stream_loses_its_authority
FAIL: transport_retired_brain_leaves_the_neuron_rosters
FAIL: transport_returned_retired_brain_is_refused
FAIL: transport_retired_identity_joins_again_with_new_credentials
FAIL: retiring_brain_blocks_until_the_topology_drops_it
FAIL: retired_brain_fixture_settles
FAIL: retired_brain_releases_a_finished_worker_phase
FAIL: retired_brain_leaves_the_peer_set
FAIL: retired_brain_does_not_block_an_upgrade
FAIL: retired_brain_does_not_limit_the_snapshot
FAIL: retired_brain_is_not_observed_for_an_upgrade
FAIL: absent_survivor_still_blocks_an_upgrade
FAIL: retired_brain_stream_closes_before_its_view_leaves
FAIL: retired_brain_is_never_found_again
FAIL: retired_brain_cannot_connect
FAIL: retired_brain_is_not_dialed
FAIL: retired_brain_view_leaves_with_its_timers
b2 prodigy_deployments_unit exit=1
FAIL: member_move_budget_is_independent_of_shard_and_resize
b2 prodigy_brain_replication_credentials_unit exit=139
  Same 32 lines as prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent
b2 prodigy_mothership_pricing_unit exit=0
b2 prodigy_brain_machine_lifecycle_unit exit=0
b2 prodigy_brain_master_uuid_unit exit=0
b2 prodigy_brain_retirement_authority_ack_unit exit=0
b2 fix-prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=386 failed=0
b2 transport-prodigy_brain_replication_credentials_unit exit=0
b2 fix-prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=1
FAIL: legacy_retirement_without_a_schema_is_uncharged
b2 legacy-prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=0
b2 all-prodigy_deployments_unit exit=1
FAIL: container_logs_one_unreadable_log_leaves_the_others_readable
b2 all-prodigy_brain_replication_credentials_unit exit=1
FAIL: dual_loss_settles_brain_machine_retirement_on_promoted_master
FAIL: dual_loss_retires_second_machine_on_promoted_master
FAIL: dual_loss_settles_brain_machine_retirement_on_stable_master
FAIL: dual_loss_retires_second_machine_on_stable_master
b2 loss-prodigy_brain_replication_credentials_unit.master-machine-loss exit=0
MASTER_MACHINE_LOSS_RESULT passed=68 failed=0
b2 final-prodigy_deployments_unit exit=1
FAIL: container_logs_one_unreadable_log_leaves_the_others_readable
b2 final-prodigy_brain_replication_credentials_unit exit=0
b2 logfix-prodigy_deployments_unit exit=0
b2 verified-prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=532 failed=0
b2 verified-prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=386 failed=0
b2 verified-prodigy_deployments_unit exit=0
```

### Replication test coverage

The final replication program exited 0 with three Neuron wormhole checks skipped. The PID wrapper creates a private init inside the test's network namespace. The guard compares against that init and prints the message below. The outer runner separately verified that the test namespace differed from the guest parent. The dedicated XDP attachment fixture is outside this task's test list.

```text
SKIP: neuron wormhole checks refused (running in the host network namespace); prodigy_brain_neuron_wormholes_isolated_unit.sh runs them
```

### Follow-up on the skipped checks

On Prodigy `f39ed31c`, the dedicated runner completed the checks skipped by the general replication program. The Mac's pinned Apple guest ran Linux 7.1.3-appledev on aarch64, Clang 22.1.6, six CPUs and 24 GiB. The outer runner verified a separate network and mount namespace, mounted a private BPF filesystem and entered a PID namespace and delegated scope. The repository runner then created its own private namespaces and test interface. The two allocator symbols shared an address.

```text
$ cmake -S "$src/prodigy/dev" -B "$build" -GNinja -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$top/lb" -DPROJECT_ENABLE_TESTS=ON -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DDEPOS_ROOT="$DEPOS_ROOT" -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$top/release" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
-- Configuring done (48.8s)
$ ninja -C "$build" -j6 -k0 prodigy_brain_replication_credentials_unit
build rc=0
$ PRODIGY_DEV_ALLOW_BPF_ATTACH=1 bash "$src/prodigy/dev/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh" "$build/prodigy_brain_replication_credentials_unit"
NEURON_WORMHOLES_RESULT passed=76 failed=0
exit=0
```

## Second reading

The independent reviewer found sparse aliases overwriting billing details (1c138f55, 2026-12-27, fixed ea914234), an unrepeatable surplus stop and a test assuming the old master's compaction flag survived (4cb51087, 2026-12-27, addressed e4c9bfca), and stale capacity holds after withdrawal (a0f428b3, 2026-12-27, fixed 95d126cb). Updated tests and ran `bash .run/checks.sh {1..8} | diff -u .run/end.out -` and `git diff --check 0e3aa595`. Both exited 0 with no output.

An OS drain can be reasserted. An unmarked former compaction donor is indistinguishable from a healthy machine after a cold restart. Keep the surplus and report it in that case. Recovering that intent would need a durable donor identity. Recommend deciding that format separately.

A fresh Linux follow-up review compared the three edited test files with the build hashes and checked the base and branch logs, including the corrected case 3 proof and the log race. No further changes requested.
