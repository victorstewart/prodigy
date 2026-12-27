# Retiring a machine type

**Result** — Partly done. The command supports adopted workers. Brain replacement and rented removal are blocked on safety prerequisites. No runtime verification yet.

**Branch** — prodigy `codex/prodigy-retire-type`, actual base main `32186daf73908244e2c9a49755b4af1f204c4cc8`, last implementation `4b92575a`. Used the main fallback. The requested merge was already in the ancestry so Git produced no merge commit. No other task branch merged. Version 83, Mothership topic 99.

## What changed

- d4d11578 stores the retirement flag in a kind tag older readers reject. Unmarked records retain the original encoding.
- e1fa5577 adds the bounded request, reply and ingress checks.
- b90b33e3 fences supply, dispatch, scheduling, late launch and conflicting edits. Existing copies continue serving.
- 23eb7c52 searches assignments with the real fit gate, scalar deltas, separate storage pools and rack limits. Checks up to 100,000 candidate placements, then returns inconclusive. With complete monthly prices the score minimizes cost. The runtime schema has no prices so the live projection minimizes count. An approved deployable shape already excludes reserves and promises only one data volume.
- d58eda83 validates the snapshot, waits for versioned peers and records the mark or cancellation through authority replication. Cluster status identifies retiring machines. The remaining topology drives the next action. An empty type remains with budget zero.
- 4b92575a adds help, reference, injected tests and the Mothership loop. Recheck the plan after each confirmed empty worker, require matching topology before removal and confirm departure afterwards. Adopted machines remain at the provider. Cancellation is for an interrupted command.

## Checks

macOS arm64. Actual output follows.

```
$ git grep drainMachines origin/main -- enums
origin/main:enums/datacenter.h:  drainMachines,
origin/main:enums/datacenter.h:    case MothershipTopic::drainMachines:
origin/main:enums/datacenter.h:      return "drainMachines";
$ git merge --no-edit 0e3aa5958d53128a0fab3860ccb63ddbd760c509
Already up to date.
$ container list --quiet | wc -l
       1
$ cmake -DPRODIGY_ROOT="$PWD" -P prodigy/dev/tests/assert_version_gates_contract.cmake
-- version gates contract: 20 gates reachable by ProdigyBinaryVersion 83
$ python3 tools/verify-docs.py
PASS: 41 documentation pages; local links, anchors, JSON and shell examples; README 389 words
$ git diff --check 32186daf HEAD
```

Diff check exited 0. Another session holds the only Linux slot. Builds, pre-edit baseline, new retire-placement selector including 100 oracle comparisons, authority and CLI tests and full suites not run. No live provider or cluster used.

## Not done and recommendations

- `prodigy/types.h:2729` requires odd voting membership of at least three for additions. The requested intermediate four is illegal. Recommend explicit nonvoting catch-up and a reviewed atomic voting swap. No handoff, 3 to 4 to 3 test or majority relaxation here.
- The base can lose a rental on master change between topology removal and retirement persistence. Before enabling that path, integrate and verify the drain branch's cases 1 and 3 for ownership, deletion and budget, 2 and 7 for Brain counts and majority, and 4 through 6 and 8 for resumed drains, capacity and diagnostics. The machine type command refuses a rented target today. It does not promise successful deletion. Its conservative projection holds while a removal is outstanding.
- No automatic rollback of completed orders or removals. Stop the active invocation before cancellation. The revised command checks the mark at admission of each drain and removal. Cancellation cannot undo a removal already admitted.
- Runtime inventory with missing provider capabilities can understate possible placements. The check does not invent GPU, NIC or ingress promises. No full test Brain interruption replay or member-failure simulation yet.

## Other bugs seen

At prodigy/mothership/mothership.machine.leave.h:129–146 the ordinary drain helper accepts a structurally valid failure response without a positive empty confirmation. The retirement caller requires both success and an explicit empty state. The existing general path was left alone.

## Second reading

The independent review found a gap between checking and sending a drain or removal in 4b92575a (2026-12-27). a844d744 routes these through the master with a conditional check of the retiring worker, reusing the existing drain and membership owners. It also permits a rented worker capacity check. Execution remains blocked for rented targets and a type containing a Brain still fails the check for lack of a safe replacement sequence.

The search in 23eb7c52 (2026-12-27) could spend its entire budget enumerating interchangeable free hosts. d377298b, the final code commit, proves a lower bound for one unavoidable rental and includes a twelve-member regression. More complex cases can still be inconclusive. Repeated the documentation and gate commands above with identical output. `git diff --check 32186daf HEAD` exited 0. No C++ execution.
