# Retiring a machine type

**Result** — Partly done. Adopted worker retirement passed the Linux tests. Brain replacement and rented removal remain blocked by the membership and retirement journal requirements.

**Branch** — prodigy `codex/prodigy-retire-type`, actual base main `32186daf73908244e2c9a49755b4af1f204c4cc8`, last implementation `183c983f`. Used the main fallback. The requested merge was already in the ancestry so Git produced no merge commit. No other task branch merged. Version 83, Mothership topic 99.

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

Diff check exited 0. No live provider or cluster used.

## Not done and recommendations

- `prodigy/types.h:2729` requires odd voting membership of at least three for additions. The requested intermediate four is illegal. Recommend explicit nonvoting catch-up and a reviewed atomic voting swap. No handoff, 3 to 4 to 3 test or majority relaxation here.
- The base can lose a rental on master change between topology removal and retirement persistence. Before enabling that path, integrate and verify the drain branch's cases 1 and 3 for ownership, deletion and budget, 2 and 7 for Brain counts and majority, and 4 through 6 and 8 for resumed drains, capacity and diagnostics. The machine type command refuses a rented target today. It does not promise successful deletion. Its conservative projection holds while a removal is outstanding.
- No automatic rollback of completed orders or removals. Stop the active invocation before cancellation. The revised command checks the mark at admission of each drain and removal. Cancellation cannot undo a removal already admitted.
- Runtime inventory with missing provider capabilities can understate possible placements. The check does not invent GPU, NIC or ingress promises. The Linux test below covers restored planning and a member failure using simulated inventory.

## Other bugs seen

At prodigy/mothership/mothership.machine.leave.h:129–146 the ordinary drain helper accepts a structurally valid failure response without a positive empty confirmation. The retirement caller requires both success and an explicit empty state. The existing general path was left alone.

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
# b3base 32186daf and b3 32b89b1b
ninja -C "$B/build" -j6 -k0 $suite prodigy_pingpong_container_artifact
# After adding the adopted worker interruption case
ninja -C "$B/build" -j6 -k0 prodigy_brain_replication_credentials_unit
```

All configurations and builds exited 0. The base and branch passed all six full programs and all selected cases, including 108 placement assertions with 100 small exhaustive comparisons on the branch. In each unit, `nm -C` showed malloc and mi_malloc at the same address. No speed measurements.

183c983f adds a test of the plan on an interrupted adopted worker retirement. It serializes the marked authority state, restores it on a fresh test master, observes a lost member before the healthy count changes, verifies the second worker waits, then recovers and finishes at zero budget. It retries completion and checks that the provider received no purchase or deletion. Inventory acceptance and published departures are simulated. The separate Mothership tests use injected replies. These checks do not simulate an entire election, real network drain or provider operation.

```text
b3base prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b3base prodigy_brain_replication_credentials_unit.credential-machine-schema-mutations exit=0
b3base prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=0
b3base prodigy_mothership_pricing_unit.list-machine-purchases exit=0
b3base prodigy_deployments_unit exit=0
b3base prodigy_brain_replication_credentials_unit exit=0
b3base prodigy_mothership_pricing_unit exit=0
b3base prodigy_brain_machine_lifecycle_unit exit=0
b3base prodigy_brain_master_uuid_unit exit=0
b3base prodigy_brain_retirement_authority_ack_unit exit=0
b3 prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b3 prodigy_deployments_unit.retire-placement exit=0
retire_placement passed=108 failed=0
b3 prodigy_brain_replication_credentials_unit.credential-machine-schema-mutations exit=0
b3 prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=0
b3 prodigy_mothership_pricing_unit.list-machine-purchases exit=0
b3 prodigy_deployments_unit exit=0
b3 prodigy_brain_replication_credentials_unit exit=0
b3 prodigy_mothership_pricing_unit exit=0
b3 prodigy_brain_machine_lifecycle_unit exit=0
b3 prodigy_brain_master_uuid_unit exit=0
b3 prodigy_brain_retirement_authority_ack_unit exit=0
b3 resume-prodigy_brain_replication_credentials_unit.pending-addmachines-provisioning-intent exit=0
b3 complete-prodigy_brain_replication_credentials_unit exit=0
```

Selected output from `list-machine-purchases` on the branch

```text
PASS: retirement_step_requires_a_worker
PASS: retirement_step_names_one_worker
PASS: retirement_begin_cannot_choose_a_worker
PASS: retirement_step_requires_a_worker
PASS: retirement_step_names_one_worker
PASS: retirement_begin_cannot_choose_a_worker
PASS: retire_parses_check_with_wait
PASS: retire_forbids_unsafe_options
PASS: retire_forbids_unsafe_options
PASS: retire_forbids_unsafe_options
PASS: retire_cancel_stands_alone
PASS: retire_check_only_prints_plan
PASS: retire_cancel_does_not_require_a_viable_plan
PASS: retire_grows_waits_drains_rechecks_then_removes_only_named_worker
PASS: retire_changed_plan_stops_removal
PASS: retire_down_is_not_empty
PASS: retire_refusal_is_not_empty
PASS: retire_requires_confirmed_removal
PASS: retire_wait_for_replacements_is_bounded
```

### Replication test coverage

The final replication program exited 0 with three Neuron wormhole checks skipped. The PID wrapper creates a private init inside the test's network namespace. The guard compares against that init and prints the message below. The outer runner separately verified that the test namespace differed from the guest parent. The dedicated XDP attachment fixture is outside this task's test list.

```text
SKIP: neuron wormhole checks refused (running in the host network namespace); prodigy_brain_neuron_wormholes_isolated_unit.sh runs them
```

### Follow-up on the skipped checks

On Prodigy `d89df4f6`, the dedicated runner completed the checks skipped by the general replication program. The Mac's pinned Apple guest ran Linux 7.1.3-appledev on aarch64, Clang 22.1.6, six CPUs and 24 GiB. The outer runner verified a separate network and mount namespace, mounted a private BPF filesystem and entered a PID namespace and delegated scope. The repository runner then created its own private namespaces and test interface. The two allocator symbols shared an address.

```text
$ cmake -S "$src/prodigy/dev" -B "$build" -GNinja -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$top/lb" -DPROJECT_ENABLE_TESTS=ON -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DDEPOS_ROOT="$DEPOS_ROOT" -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$top/release" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
-- Configuring done (48.9s)
$ ninja -C "$build" -j6 -k0 prodigy_brain_replication_credentials_unit
build rc=0
$ PRODIGY_DEV_ALLOW_BPF_ATTACH=1 bash "$src/prodigy/dev/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh" "$build/prodigy_brain_replication_credentials_unit"
NEURON_WORMHOLES_RESULT passed=76 failed=0
exit=0
```

### Retirement regression controls

I used two independent scratch reversals on `d89df4f6`, retaining the tip tests and the enum names needed to compile those tests. The first undoes the admission changes in `a844d744` and the second the rental-search change in `d377298b`, both from 2026-12-27. Both selectors passed on the fixed branch in the original run above.

```text
$ ninja -C "$build" -j6 prodigy_mothership_pricing_unit
exit=0
$ PRODIGY_TEST_ONLY=list-machine-purchases bash "$src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$build/prodigy_mothership_pricing_unit"
FAIL: retirement_step_names_one_worker
FAIL: retirement_step_names_one_worker
SUMMARY: failed=2
exit=1
$ ninja -C "$build" -j6 prodigy_deployments_unit
exit=0
$ PRODIGY_TEST_ONLY=retire-placement bash "$src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$build/prodigy_deployments_unit"
FAIL: retire_proves_one_unavoidable_rental_without_enumerating_equivalent_hosts
retire_placement passed=107 failed=1
exit=1
```

The first result covers request validation for both drain and remove. It does not simulate a cancellation during admission. The requested million-run topic fuzzing step was declined and did not run.

## Second reading

The independent review found a gap between checking and sending a drain or removal in 4b92575a (2026-12-27). a844d744 routes these through the master with a conditional check of the retiring worker, reusing the existing drain and membership owners. It also permits a rented worker capacity check. Execution remains blocked for rented targets and a type containing a Brain still fails the check for lack of a safe replacement sequence.

The search in 23eb7c52 (2026-12-27) could spend its entire budget enumerating interchangeable free hosts. d377298b proves a lower bound for one unavoidable rental and includes a twelve-member regression. More complex cases can still be inconclusive. Repeated the documentation and gate commands above with identical output. `git diff --check 32186daf HEAD` exited 0.

An independent review of the Linux follow-up matched the restored-master test to its built source hash, checked focused and complete replication results and confirmed the simulated boundaries in the report. No further changes requested.

## joint membership test results · 2027-01-01

A test-only prototype at e48f4f2d passed 18 checks with the real authority
and topology types. Membership ABC remained authoritative while D caught
up as a nonvoter. Both ABC and ABD must agree before the transition. The
replacement must also be ready, since A and B alone can form both majorities.
After restart, the fixture requested fresh consent. An independent version
79 reader checked the old layout. Capability and catch-up evidence were
test inputs. No live Brain or provider was used. The active protocol still
needs durable joint agreement, retirement records and stale-voter fencing.

## Replacement after a partial publication · 2027-01-01

An offline model covered 3,405 combinations of acknowledged votes,
restarts, partial delivery and loss of at most one voter. With a
persistent promise from both majorities and the replacement ready, no
cut allowed a new majority and a stale old majority at the same time.
Forgetting promises during restart allowed 28 such cuts. Counting only
new voters allowed eight. Accepting a partial decision allowed twelve.

For example, A, B and D agree to replace C with D. If A restarts and
forgets its promise while only B and D install the change, A and C can
still elect an old leader. A replacement therefore needs durable
fencing before a vote is acknowledged. This is a bounded model, with
no live election, placement, recovery or provider claim.

## Restart and placement retirement · 2027-01-02

After a coordinator restart, 33 of 44 incomplete replacement cases regained both majorities and D's fresh consent with one machine offline. The 11 waiting for D succeeded on its return. This assumes the same proposal is known and voters retain exclusive promises. A ready E could win in 16 cases using only uncommitted original voters. Releasing promises because no outcome is visible can authorize conflicting replacements if D already voted. Keep production replacement blocked until the authority can recover and enforce the agreement.

After D returned and the leader restarted during publication, 22 of 4,950 simulated cases allowed C's immediate removal. Replaying the decision raised that to 165. All passed only after assuming successful placement repair and drain. With durable votes and current checks, no simultaneous majorities or last-copy losses occurred. A stale drain report would have erased the sole usable copy in 22 cases. Keep removal blocked. The fixture restores the retirement mark but cannot recover consent from it or establish current placement.
