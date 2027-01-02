# Moving a member to make room

**Result** — All 15 findings addressed. The fixed-fleet deadline is settled. The expanded selector passed 639 checks and the full deployment unit passed. The full replication unit exited 1 with five known failures from the assignment and no others.

**Branch** — prodigy `codex/prodigy-moves`, base `f9d60773887a095f9006aa9f2bc92050ebc841cf`, last production change `fb5b72a9`. The multi-day fixture extends `caff9d87`.

## Findings

Checked against the feature and its parent 0e3aa595. All rows below concern behavior added by f9d60773 on 2026-12-27. For 5 the prior code also lacked a way to prove whether moving another store could help. The new feature was the first to return that planner verdict.

| # | Verdict and evidence | Change |
|---|---|---|
| 1 | Confirmed. Only the requester checked credentials. | cfe28ece checks the donor at selection and admission. |
| 2, 7 | Confirmed, duplicate. An open move cleared the clock before supply. | cfe28ece keeps a total wait and gates new moves separately. 29777f31 also guards direct relocation. |
| 3 | Confirmed. Each candidate called the authority acknowledgement path. | cfe28ece checks once per plan or price search, caches owner eligibility and rechecks on prepare. |
| 4 | Confirmed. Successful admission marked only the replacement. | cfe28ece remembers the source and destination, excluding the pair when the source remains after settlement. |
| 5 | Confirmed. Skipping all members on a temporary fence returned none. | cfe28ece returns waits and refuses to infer saturation from that verdict. |
| 6 | Confirmed. Hypothetical hosts lacked other owners' policy and network exclusions. | cfe28ece adds those checks and excludes GPU requirements. |
| 8 | Confirmed. Every partial grant bypassed a blocked step. | 29777f31 gives it priority on the next firing. |
| 9 | Confirmed. Zero growth masked negative availability and an empty plan priced a machine. | cfe28ece checks all pools and requires a real move. |
| 10 | Confirmed. Only core moves honored the mark. | cfe28ece protects recent copies for an hour from other stores' size requests. |
| 11 | Confirmed. Any low CPU reading cleared demand. | 29777f31 requires low evidence for each acting rule. |
| 12 | Confirmed. The live reference changed during commit. | 29777f31 compares before grant. |
| 13 | Confirmed. The clock was sampled after early returns. | 29777f31 samples before the wait. |
| 14 | Confirmed. Each move restarted the wait for the same unsettled owner. | cfe28ece times each owner independently. |
| 15 | Confirmed. One refusal consumed an evaluation and could expire before the next one. | cfe28ece replans immediately and holds exclusions for at least an hour and two scaler pauses. |

## Verification and remaining work

macOS arm64. `git diff --check f9d60773 HEAD` exited 0 without output. The new Crowd cases model an aborted seed by closing the test relocation with its healthy source still in place. No external services used.

Recommended feature description — Move one healthy replica at a time to unblock vertical growth, retain constructive serving guarantees, price feasible moves, and preserve the 30-minute deadline for requesting capacity.

The previous full replication run predates the progress-message correction.
The latest run reached the deployment checks only. See the verification
details at the end.

### Fixed fleet with a useful move still available

On `cf804289`, I repeated the existing open-move case from
`prodigy/dev/tests/prodigy_deployments_unit.cpp:6584` in a temporary
copy of the same fixture. The three neighbours, the 8,192 MiB available
on machine 3 and the move held by neighbour 2 stayed the same. I set
`brain.iaas` to the existing `DevBrainIaaS fixedFleet` fixture. After
34 simulated minutes of high memory pressure I kept that pressure for
90 more minutes, then cleared `openMove` and ran two more minutes.
The original checks ran unchanged.

Linux x86-64, Clang 23.1.7 Release, mimalloc 3.5.1 linked first and
verified, offline with no capabilities. The first harness lacked a
private writable shared-memory directory and stopped before testing.
The rerun used private tmpfs at `/dev/shm`.

```sh
PRODIGY_TEST_ONLY=stateful-combined-scalers .run/build-dev/prodigy_deployments_unit
```

```text
FIXED_MOVE occupied_34 ready=1 groups=1 requests=0 supply=2 memory=512
FIXED_MOVE occupied_124 ready=1 groups=1 requests=0 supply=47 memory=512
FIXED_MOVE free ready=1 groups=1 requests=1 supply=47 memory=512
stateful_combined_scalers passed=612 failed=0
```

The store stayed at 512 MiB and one shard group while the slot was
occupied. It requested a move as soon as the slot cleared. The
`supply` column counts calls to the test double at lines 191–198.
It neither supplies machines nor simulates payment. No capacity
purchase or second move was attempted on a real fleet.

**Decision** — At the first evaluation at or beyond 30 minutes of continuous
pressure, report once if another move blocks a feasible relocation.
On a fixed fleet, keep waiting while that move remains feasible and
start it when the slot clears. The wait can exceed 30 minutes. An
occupied slot alone never proves vertical exhaustion. Where a provider
can add capacity, keep the existing 30-minute request deadline.

## Linux verification

On Linux 7.1.3-appledev aarch64, Clang 22.1.6, root in a disposable Apple Container with six CPUs and 24 GiB. The base and branch used separate archives in their own `$B/src` and separate builds. Each fix was rebuilt incrementally in its branch build. The following commands use `$B=/root/build/<label>` for the corresponding output label. The local package cache was seeded from the runner. Ninja ran with a memory guard. Each test used a fresh mount and network namespace, checked against the guest parent, with private temporary mounts and loopback up.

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
# b1base f9d60773 before running stateful-combined-scalers
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit
# b1base and b1 4ca77bef
ninja -C "$B/build" -j6 -k0 $suite prodigy_pingpong_container_artifact
# After the pristine suites, on the temporary base copy only
python3 movesproof.py /root/build/b1base/src /root/build/b1/src
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit
# Repeated the proof with corrected CPU initialization, then rebuilt the branch
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit
ninja -C "$B/build" -j6 -k0 prodigy_pingpong_container_artifact $suite
```

Both configurations and all builds exited 0. The proof prefix identifies the new Crowd checks transplanted into the old deployment test. The temporary script retained the old refusal API and counted calls through its per-member hook. The original base file was restored afterwards. All six original suites passed. On the old planner the added cases reported 18 failures. Pricing printed `base_pricing fits=1 roomChecks=9 storeChecks=9`. These are calls, with no timing inferred.

The corrected fixture reproduced the same 18 failures and nine calls on the old planner (updated-proof). The branch now asserts one check of the Brain and three store checks across the three moves. All 598 checks and all six suites passed at 701ebeca before the short-gap follow-up. No failures were dismissed as environmental.

- Fixture, f9d60773 (2026-12-27), exposed by cfe28ece (2026-12-27), fixed in ca5e7017 (fix prefix). The eight free cores had zero shared availability. Simulating an isolated core then took shared CPU below zero. Kept the negative-capacity guard and populated both counters with the production helper.
- Regression, cfe28ece (2026-12-27), fixed in 701ebeca (wait and final prefixes). The first fixture failure returned early, hiding `a_later_change_gets_the_whole_wait`. A scratch rerun of the same selector with a diagnostic in the test reproduced the failure, exit 1, and printed `later grew=1 moves=2 was=2 scale=1`. The prior change had remained on the clock for 5,642,000 ms of simulated time, even though the neighbor had recovered before a direct move and grant. Growth now rechecks previously timed stores even when the ordinary wait path is bypassed. A store that remains unsettled keeps its original timestamp.

```text
b1base prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=491 failed=0
b1base prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b1base prodigy_deployments_unit exit=0
b1base prodigy_brain_replication_credentials_unit exit=0
b1base prodigy_mothership_pricing_unit exit=0
b1base prodigy_brain_machine_lifecycle_unit exit=0
b1base prodigy_brain_master_uuid_unit exit=0
b1base prodigy_brain_retirement_authority_ack_unit exit=0
b1base proof-prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: pricing_checks_the_brain_once_and_each_store_once_across_three_moves
FAIL: pricing_respects_the_placement_requirements_of_other_stores
FAIL: a_copy_without_launch_credentials_cannot_make_room
FAIL: brain_wide_refusal_is_never_proof_of_saturation
FAIL: a_refused_direct_move_reaches_supply
FAIL: an_open_move_blocks_new_moves_but_cannot_block_a_purchase_forever
FAIL: three_moves_wait_only_once_for_a_store_that_never_settles
FAIL: two_failed_seeds_exclude_both_destinations_even_at_hourly_evaluations
FAIL: refusing_every_candidate_reaches_a_purchase_in_the_same_evaluation
FAIL: repeated_memory_grants_do_not_starve_a_storage_request
FAIL: a_core_step_on_an_overcommitted_machine_requires_a_real_move
FAIL: a_low_cpu_rule_does_not_cancel_a_cooling_high_rule
FAIL: an_in_place_core_grant_ends_the_previous_shortage
FAIL: cores_stay_short_through_repeated_waits_for_a_neighbour
FAIL: a_second_memory_step_cannot_send_a_recently_placed_copy_straight_back
FAIL: an_open_move_cannot_stop_a_new_group_forever
FAIL: an_open_move_does_not_restart_the_wait_for_a_group
FAIL: another_copy_moves_when_one_is_refused
stateful_combined_scalers passed=580 failed=18
b1base updated-proof-prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: pricing_checks_the_brain_once_and_each_store_once_across_three_moves
FAIL: pricing_respects_the_placement_requirements_of_other_stores
FAIL: a_copy_without_launch_credentials_cannot_make_room
FAIL: brain_wide_refusal_is_never_proof_of_saturation
FAIL: a_refused_direct_move_reaches_supply
FAIL: an_open_move_blocks_new_moves_but_cannot_block_a_purchase_forever
FAIL: three_moves_wait_only_once_for_a_store_that_never_settles
FAIL: two_failed_seeds_exclude_both_destinations_even_at_hourly_evaluations
FAIL: refusing_every_candidate_reaches_a_purchase_in_the_same_evaluation
FAIL: repeated_memory_grants_do_not_starve_a_storage_request
FAIL: a_core_step_on_an_overcommitted_machine_requires_a_real_move
FAIL: a_low_cpu_rule_does_not_cancel_a_cooling_high_rule
FAIL: an_in_place_core_grant_ends_the_previous_shortage
FAIL: cores_stay_short_through_repeated_waits_for_a_neighbour
FAIL: a_second_memory_step_cannot_send_a_recently_placed_copy_straight_back
FAIL: an_open_move_cannot_stop_a_new_group_forever
FAIL: an_open_move_does_not_restart_the_wait_for_a_group
FAIL: another_copy_moves_when_one_is_refused
stateful_combined_scalers passed=580 failed=18
b1 prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b1 prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: three_moves_wait_only_once_for_a_store_that_never_settles
FAIL: refusing_every_candidate_reaches_a_purchase_in_the_same_evaluation
FAIL: one_empty_machine_lets_a_store_on_three_full_ones_grow
FAIL: every_move_for_room_is_reported
FAIL: room_is_made_without_a_store_that_never_settles
stateful_combined_scalers passed=493 failed=5
b1 prodigy_deployments_unit exit=1
FAIL: three_moves_wait_only_once_for_a_store_that_never_settles
FAIL: refusing_every_candidate_reaches_a_purchase_in_the_same_evaluation
FAIL: one_empty_machine_lets_a_store_on_three_full_ones_grow
FAIL: every_move_for_room_is_reported
FAIL: room_is_made_without_a_store_that_never_settles
b1 prodigy_brain_replication_credentials_unit exit=0
b1 prodigy_mothership_pricing_unit exit=0
b1 prodigy_brain_machine_lifecycle_unit exit=0
b1 prodigy_brain_master_uuid_unit exit=0
b1 prodigy_brain_retirement_authority_ack_unit exit=0
b1 fix-prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: a_later_change_gets_the_whole_wait
stateful_combined_scalers passed=597 failed=1
b1 wait-prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=598 failed=0
b1 final-prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b1 final-prodigy_deployments_unit exit=0
b1 final-prodigy_brain_replication_credentials_unit exit=0
b1 final-prodigy_mothership_pricing_unit exit=0
b1 final-prodigy_brain_machine_lifecycle_unit exit=0
b1 final-prodigy_brain_master_uuid_unit exit=0
b1 final-prodigy_brain_retirement_authority_ack_unit exit=0
```

### Replication test coverage

The final replication program exited 0 with three Neuron wormhole checks skipped. The PID wrapper creates a private init inside the test's network namespace. The guard compares against that init and prints the message below. The outer runner separately verified that the test namespace differed from the guest parent. The dedicated XDP attachment fixture is outside this task's test list.

```text
SKIP: neuron wormhole checks refused (running in the host network namespace); prodigy_brain_neuron_wormholes_isolated_unit.sh runs them
```

### Follow-up on the skipped checks

On Prodigy `c99ac98e`, the dedicated runner completed the checks skipped by the general replication program. The Mac's pinned Apple guest ran Linux 7.1.3-appledev on aarch64, Clang 22.1.6, six CPUs and 24 GiB. The outer runner verified a separate network and mount namespace, mounted a private BPF filesystem and entered a PID namespace and delegated scope. The repository runner then created its own private namespaces and test interface. The two allocator symbols shared an address.

```text
$ cmake -S "$src/prodigy/dev" -B "$build" -GNinja -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$top/lb" -DPROJECT_ENABLE_TESTS=ON -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DDEPOS_ROOT="$DEPOS_ROOT" -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$top/release" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
-- Configuring done (48.1s)
$ ninja -C "$build" -j6 -k0 prodigy_brain_replication_credentials_unit
build rc=0
$ PRODIGY_DEV_ALLOW_BPF_ATTACH=1 bash "$src/prodigy/dev/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh" "$build/prodigy_brain_replication_credentials_unit"
NEURON_WORMHOLES_RESULT passed=76 failed=0
exit=0
```

## Second reading

The independent reviewer found a direct relocation refusal that skipped supply, an admission gap for drain and resize callers, and a cooldown that could expire during a slow seed. The earlier implementation commit 422f6180 addresses these f9d60773 (2026-12-27) paths and extends direct refusal and slow-seed coverage. The common admission check also protects pre-feature callers. `git diff --check` exited 0 with no output.

A fresh Linux review found that 701ebeca cleared the recovered neighbor’s timestamp but left the requester’s wait active. The original regression advanced an hour. Added a second incident inside the scaler pause, checking both a fresh wait and its deadline. The new case failed at 154100ee and on the original f9d60773 (2026-12-27) with only that case added. This corrects the attribution in 63212026. The requester’s clock already survived an in-place grant at the feature base, before cfe28ece. Fix 63212026 ends it after a full grant or direct move if no other blocker still needs it.

Used the commands above in fresh b1origin (f9d60773) and b1review (154100ee) builds. Both configurations exited 0. Rebuilt `prodigy_deployments_unit` after adding the case and again with the fix (short prefix), then the six-target suite and fixture (last prefix), all build exits 0. The reviewer also confirmed the first two tested source hashes and pointed out the incremental rebuilds, clarified above.

```text
b1origin prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: a_new_change_after_a_grant_has_its_own_wait
stateful_combined_scalers passed=498 failed=1
b1review prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: a_new_change_after_a_grant_has_its_own_wait
stateful_combined_scalers passed=605 failed=1
b1review short-prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=606 failed=0
b1review last-prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=526 failed=0
b1review last-prodigy_deployments_unit exit=0
b1review last-prodigy_brain_replication_credentials_unit exit=0
b1review last-prodigy_mothership_pricing_unit exit=0
b1review last-prodigy_brain_machine_lifecycle_unit exit=0
b1review last-prodigy_brain_master_uuid_unit exit=0
b1review last-prodigy_brain_retirement_authority_ack_unit exit=0
```

## A move can fit while the slot is occupied

The bounded wait in `cfe28ece` (2026-12-27) made the no-room report from
`f9d60773` reachable when an open move prevents another useful move.
`fb5b72a9` (2026-12-31) carries that finding from the existing probes to the progress
message. The scheduler and the provider deadline are unchanged.

With `PRODIGY_TEST_ONLY=stateful-combined-scalers`, the expanded
`prodigy_deployments_unit` suite passed 629 checks and failed three on
`109be03b`. The failures covered a fixed fleet, a simulated provider and direct
relocation. All 632 passed after the fix. The fixture reports the occupied
slot once at minute 30, stays at one group and starts the move when the slot
clears at minute 124. The provider stub receives the 640 MiB request on time.
A fleet with no useful move still reports a lack of room. No capacity was
purchased.


## Multi-day verification

On `caff9d87` with only the deployment fixture extended, the short
three-move case still runs. A second case advances the simulated clock
by 24 hours during each of the first two copies. The neighbour remains
unsettled. After one 30-minute wait, all three moves complete and the
grant grows from 512 to 640 MiB without requesting another machine.
There are no intermediate evaluations during the two clock jumps.

On Linux x86-64, Clang 23.1.7 Release with mimalloc 3.5.1 linked first,
the test ran offline as an unprivileged user in private namespaces.
From the build directory the commands and results were

```sh
PRODIGY_TEST_ONLY=stateful-combined-scalers ./prodigy_deployments_unit
# stateful_combined_scalers passed=639 failed=0
./prodigy_deployments_unit
# exit 0
```

The same build requested `prodigy_brain_replication_credentials_unit`
and `prodigy_pingpong_container_artifact`. The upgrade bundle requires
a DNS resolver artifact. Its packaging stopped with
`discombobulator: discombobulator must run as root`, so this run has no
replication result. No live resolver is required.

## Offline replication follow-up on 2027-01-01 UTC

The full replication unit ran on the same source as the multi-day
fixture in `58dd9ec8`. Its replication binary was built with Clang
and the mimalloc object first. The SHA-256 of the executable was
`689049f6d9686a73a86187564fffa19378c21e4f0db1d98040efd33db3ffbaf9`.
The original selector passed 639 assertions and the full deployment
unit exited 0. The replication command exited 1.

In an offline x86-64 guest, Discombobulator produced the DNS resolver
package and upgrade bundle. The unit used the resolver package as the
real application artifact through the supported fixture override.
The application and Prodigy did not run. The test had guest root in
private namespaces with loopback only, no NIC or external disks,
synthetic fixture files and a filter denying the BPF syscall.
The separate wormhole checks were skipped.

```sh
unset PRODIGY_TEST_ONLY
export PRODIGY_TEST_APP_ARTIFACT="$PWD/prodigy-dns-resolver.x86_64.container.zst"
./prodigy_brain_replication_credentials_unit
```

All five failures exactly match names in the assignment's baseline
of thirteen. The run meets its known-failures criterion.

- `worker_neuron_retires_the_rebound_carrier`
- `promoted_master_credits_the_fresh_target_state`
- `inherited_worker_phase_completes_and_hands_off_to_the_followers`
- `follower_neuron_retires_its_carrier`
- `follower_carrier_retires_on_the_master`

An early attempt lacked loopback. A later attempt hit the PID 1 guard.
The restricted single-UID run also failed nine ingress and seven
mapped-root tests. Those 16 failures cleared with the required
guest root environment. The final guest shut down and released its
memory.
