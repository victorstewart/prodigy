# Machine removal and recovery

**Result** — Partly done. Source checks reproduced all eight omissions. C++ regression tests were written before the implementation but could not be built or run, so behavioral reproduction and resolution are unconfirmed.

**Branch** — prodigy `codex/prodigy-drain-bugs`, base `0e3aa5958d53128a0fab3860ccb63ddbd760c509`, last code commit `37a26c27`.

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

No Linux builds, PID namespace suites, pre-fix C++ failure proofs or comparisons to baseline failures. Recommend rerunning the affected cases against base and branch before integration. No live cluster or provider calls. No further design decision or unrelated bug identified.

## Second reading

The independent reviewer found sparse aliases overwriting billing details (1c138f55, 2026-12-27, fixed ea914234), an unrepeatable surplus stop and a test assuming the old master's compaction flag survived (4cb51087, 2026-12-27, addressed e4c9bfca), and stale capacity holds after withdrawal (a0f428b3, 2026-12-27, fixed 95d126cb, last code commit). Updated tests and ran `bash .run/checks.sh {1..8} | diff -u .run/end.out -` and `git diff --check 0e3aa595`. Both exited 0 with no output.

An OS drain can be reasserted. An unmarked former compaction donor is indistinguishable from a healthy machine after a cold restart. Keep the surplus and report it in that case. Recovering that intent would need a durable donor identity. Recommend deciding that format separately. The C++ tests remain unrun.
