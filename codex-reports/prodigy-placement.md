# Placement by machine type

**Result** — Partly done. Linux placement, supply and plan compatibility tests pass. A change to just the type lists on a running release is refused. The proposed revision mechanism below is unimplemented.

**Branch** — prodigy `codex/prodigy-placement`, base `0e3aa5958d53128a0fab3860ccb63ddbd760c509`, last code commit `0f9b576d`. Version 82.

## Running release check on 2027-01-01 UTC

The focused reproduction on x86-64 Linux ran only a synthetic
`machine-type-legacy-submit` case in a temporary copy of the Brain
unit. The tested source at `3b8603ab` differs from `3c90e2d3`
only in the report. The unprivileged offline build used Clang
23.1.7, GNU C++26 and mimalloc. This was a focused build.
No provider, deployed application or real cluster was involved.

The fixture started with one running release and submitted the
same artifact with only a machine type added to its allowed list
and the normal successor version. Detection succeeded. Brain
refused the edit with invalidPlan and started no rollout. The
existing release remained in place. Five assertions passed. The
required acceptance assertion failed and the test exited 1.
This supersedes the earlier detection-only evidence. No production
or protocol changes are included.

### Proposed policy revision

Classify the request before reserving a new release version.
The reservation path runs before the Brain spin check and could
displace the original reservation. Compare the submitted plan with
the original lists restored against the immutable release identity.
A resized running plan alone cannot establish that identity.

Keep a monotonic policy revision in the existing replicated
authority, keyed to the original release. Preserve the original
reservation. Handle explicit clears, reverts and duplicate requests
and reject stale heads. Expose a committed revision only to future
placement decisions. Restore it before scheduling after restart
or promotion. A missing binding must block the edit.

Version 82 identifies list support alone. Require distinct support
for revisions on every eligible reader, even when clearing a list.
Before enabling edits, verify the old encoding with no revisions,
mixed readers, concurrent submits, lost replies, leader changes
and restart on both sides of the commit. Check that existing
containers and release bytes stay unchanged.

## Changes

- 6345d730 adds bounded lists and uses a separate tag beside the existing panels extension. The fleet bit stays free. No list writes no extra bytes.
- c52dd40d adds the strict JSON object and reference. Admission tests compare a previous writer's bytes, release digest, refusal by the previous reader and coexistence with panels. No field enumeration in plan fuzz targets needed changing.
- 96acf2db filters fit, recovery, supply shapes and external placement. Ranks are built once per pass, choosing a representative by UUID if totals disagree for one slug. Explicit preference comes first. With no data volume, less storage per core preserves storage-rich machines. The spread between CPU, memory and storage shares uses integer millionths. Ties keep prior traversal or packing order. Compaction avoids downgrading the displaced deployment.
- 1a14a4f0 applies the lists to claims and purchases and rechecks before dispatch. The base has no monetary price here. It compares machine count, unused CPU, memory, storage and slug. This remains the fallback.
- c652031f checks connected readers and cluster types, names future types in the acceptance warning and refuses a detected change of just the lists on a live release to avoid restarting its members.

## Checks

macOS arm64. Commands and output follow.

```
$ container list --quiet | wc -l
       1
$ cmake -DPRODIGY_ROOT="$PWD" -P prodigy/dev/tests/assert_version_gates_contract.cmake
-- version gates contract: 17 gates reachable by ProdigyBinaryVersion 82
$ python3 tools/verify-docs.py
PASS: 38 documentation pages; local links, anchors, JSON and shell examples; README 389 words
$ git diff --check 0e3aa595 HEAD
```

Whitespace check exited 0. Coverage includes admission, deployment, single-type traversal, heterogeneous storage, restrictions, claims, budget fallback, spread, scale, loss, drain, member moves and compaction.

## Not done and open questions

The plan's digest is part of a version reservation (`reserveDeploymentVersionID`). A deployment ID binds a retained plan, image and storage identity (`deploymentIDAdmissionAllowed`). The separate committed placement policy is an immutable UUID eligibility list for a specific stateless successor. None provides a mutable, replicated type policy for an existing release. Silently replacing a plan under the same ID would invalidate recovery evidence. Recommend a separately versioned, acknowledged policy change bound to an existing deployment and its release digest. Pending that decision, there is no general live update. Release comparison normalizes resource floors and version metadata but cannot prove equivalence across arbitrary runtime plan rewrites.

The unrelated timestamp race in prodigy_deployments_unit.cpp is covered below. No deployment plan files changed.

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
# Base 0e3aa595 (b2base), then b4 65f47dad before and after 41f0da0c
ninja -C "$B/build" -j6 -k0 $suite prodigy_plan_admission_unit prodigy_pingpong_container_artifact
# Separate proof binary for the two prior review fixes
python3 relink.py "$B/build" /root/build/check-b4/src prodigy_deployments_unit /root/build/check-b4/prodigy_deployments_unit
# After changing the log fixture, then for the digest diagnostic and its correction
ninja -C "$B/build" -j6 -k0 prodigy_deployments_unit
ninja -C "$B/build" -j6 -k0 prodigy_plan_admission_unit
```

The pristine release base runs from the drain task used this same commit, compiler, options and tests, including plan admission. Base and branch had separate archives and builds. Base, configure and rebuild commands exited 0. The first branch build exited 1, so the first proof attempt exited 2 at its prerequisite check without running. The initial build produced only the lifecycle unit of the requested test programs. The same compiler error affected all seven objects below.

```text
FAILED: [code=1] CMakeFiles/prodigy.dir/root/build/b4/src/prodigy/prodigy.cpp.o
FAILED: [code=1] CMakeFiles/mothership.dir/root/build/b4/src/prodigy/mothership/mothership.cpp.o
FAILED: [code=1] CMakeFiles/prodigy_deployments_unit.dir/tests/prodigy_deployments_unit.cpp.o
FAILED: [code=1] CMakeFiles/prodigy_brain_retirement_authority_ack_unit.dir/tests/prodigy_brain_retirement_authority_ack_unit.cpp.o
FAILED: [code=1] CMakeFiles/prodigy_brain_master_uuid_unit.dir/tests/prodigy_brain_master_uuid_unit.cpp.o
FAILED: [code=1] CMakeFiles/prodigy_mothership_pricing_unit.dir/tests/prodigy_mothership_pricing_unit.cpp.o
FAILED: [code=1] CMakeFiles/prodigy_plan_admission_unit.dir/tests/prodigy_plan_admission_unit.cpp.o
/root/build/b4/src/prodigy/brain/deployments.h:16268:28: error: return statement not allowed in coroutine; did you mean 'co_return'?
```

- Regression from 1bd31498 (2026-12-27), fixed in 41f0da0c. The deployment lifetime check must exit the coroutine with `co_return`. The coro runs use that fix.
- The old runs used production code at 892384e9 with the two newer review tests and the old pointer-vector argument for the drain call. The temporary script reused the Ninja compile and link commands for a separate deployment test object and binary with `-O0 -g0 -fno-lto`. Both regressions failed there and passed on the corrected branch.
- Pre-existing fixture race from 62909af4 (2026-12-26), fixed in 0686f100. The pristine base reproduced it on repeat. The newest bundle had a future timestamp and could be correctly ignored. Move the simulated restarts into the past. The full deployment program then passed.
- Test regression from c52dd40d (2026-12-27), fixed in 0f9b576d. The diagnostic printed `legacy=224 plain=224 empty=224 raw_equal=1 empty_equal=1 hashes=64/64 version=1/1 id=15/15 blob=0 bytes=0`. All three wire encodings already matched. The base release function zeroes the version and clears artifact metadata. The new comparison hashed raw version 1. Now the test independently encodes the normalized legacy release and checks the digest of both absent and empty lists, while retaining the raw byte assertions. No wire change.

All seven final programs passed. Unit malloc and mi_malloc symbols shared an address. No live cluster calls, eBPF or speed measurements.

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
b2base pristine-prodigy_brain_replication_credentials_unit.master-machine-loss exit=0
MASTER_MACHINE_LOSS_RESULT passed=68 failed=0
b2base pristine-prodigy_deployments_unit exit=1
FAIL: container_logs_one_unreadable_log_leaves_the_others_readable
b4 prodigy_brain_machine_lifecycle_unit exit=0
b4 coro-prodigy_deployments_unit.deployment-audit exit=0
deployment_audit passed=554 failed=0
b4 coro-prodigy_deployments_unit.stateful-combined-scalers exit=0
stateful_combined_scalers passed=362 failed=0
b4 coro-prodigy_brain_replication_credentials_unit.machine-purchase-status exit=0
MACHINE_PURCHASE_STATUS_RESULT passed=155 failed=0
b4 coro-prodigy_brain_replication_credentials_unit.managed-machine-demand exit=0
MANAGED_MACHINE_DEMAND_RESULT passed=259 failed=0
b4 coro-prodigy_deployments_unit exit=1
FAIL: container_logs_one_unreadable_log_leaves_the_others_readable
b4 coro-prodigy_brain_replication_credentials_unit exit=0
b4 coro-prodigy_mothership_pricing_unit exit=0
b4 coro-prodigy_brain_machine_lifecycle_unit exit=0
b4 coro-prodigy_brain_master_uuid_unit exit=0
b4 coro-prodigy_brain_retirement_authority_ack_unit exit=0
b4 coro-prodigy_plan_admission_unit exit=1
FAIL: machine_types_absent_preserves_pre_82_bytes_and_digest
b4 old-prodigy_deployments_unit.deployment-audit exit=1
FAIL: store_prefers_storage_machine_even_when_both_fit
FAIL: machine_type_store
deployment_audit passed=553 failed=1
b4 old-prodigy_deployments_unit.stateful-combined-scalers exit=1
FAIL: drain_capacity_resume_does_not_rearm_wait_or_touch_removed_member
stateful_combined_scalers passed=361 failed=1
b4 logfix-prodigy_deployments_unit exit=0
b4 diag-prodigy_plan_admission_unit exit=1
FAIL: machine_types_absent_preserves_pre_82_bytes_and_digest
b4 release-prodigy_plan_admission_unit exit=0
```

### Replication test coverage

The final replication program exited 0 with three Neuron wormhole checks skipped. The PID wrapper creates a private init inside the test's network namespace. The guard compares against that init and prints the message below. The outer runner separately verified that the test namespace differed from the guest parent. The dedicated XDP attachment fixture is outside this task's test list.

```text
SKIP: neuron wormhole checks refused (running in the host network namespace); prodigy_brain_neuron_wormholes_isolated_unit.sh runs them
```

### Follow-up on the skipped checks

On Prodigy `3b8603ab`, the dedicated runner completed the checks skipped by the general replication program. The Mac's pinned Apple guest ran Linux 7.1.3-appledev on aarch64, Clang 22.1.6, six CPUs and 24 GiB. The outer runner verified a separate network and mount namespace, mounted a private BPF filesystem and entered a PID namespace and delegated scope. The repository runner then created its own private namespaces and test interface. The two allocator symbols shared an address.

```text
$ cmake -S "$src/prodigy/dev" -B "$build" -GNinja -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$top/lb" -DPROJECT_ENABLE_TESTS=ON -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DDEPOS_ROOT="$DEPOS_ROOT" -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$top/release" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
-- Configuring done (49.0s)
$ ninja -C "$build" -j6 -k0 prodigy_brain_replication_credentials_unit
build rc=0
$ PRODIGY_DEV_ALLOW_BPF_ATTACH=1 bash "$src/prodigy/dev/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh" "$build/prodigy_brain_replication_credentials_unit"
NEURON_WORMHOLES_RESULT passed=76 failed=0
exit=0
```

## Second reading

An independent review found three issues.

- The policy-only guard refuses rather than installs the new lists. Confirmed. The test covers detection. The persistence and rollout issue above remains unresolved under rule 15.
- New in 96acf2db (2026-12-27), ranking used the old grant for a proposed resize. Fixed by 5b3c439b, including topology growth and a test that asks for a different storage grant.
- Pre-existing since 9084b8f5 (2026-12-26), drain callbacks could invalidate the next view or consume a wait before it was set. Fixed in 1bd31498 by recording identities before callbacks, checking lifetime and membership and setting the wait before the call. Added a synchronous callback regression.

Repeated the three local checks above on 1bd31498 with the same output and exit 0.

An independent review of the Linux corrections matched all three source blobs, checked the earlier release normalization and flagged the outdated statement that no unrelated defects were found. Corrected that statement to include the log race.

## preference-only edit and restart behavior · 2027-01-01

A focused synthetic run on Linux x86-64 exercised the reservation,
replication and restoration paths at source `3b8603ab`. Seventeen
assertions passed and three failed. A preferred-list change advanced
the sole reservation from version 1 to 2 before Brain rejected the
rollout. Both the serialized transition and the restored snapshot held
only reservation 2 while the original plan remained in service.

The reservation request contains digests and cannot identify a change
limited to placement. A digest change at the same version and a rewind
both failed validation. Keep the original release immutable. A distinct
policy revision would need an ordering rule and a way to ensure all
readers support it. No live edit or format change was made.

## placement revision compatibility results · 2027-01-01

The inactive test passed 22 checks. Setting and clearing the placement
policy advanced a separate revision to two while the original release
reservation stayed at one. The test exercised real placement checks,
retry, peer installation and a package restore on a fresh test Brain.
The old authority reader refused experimental bytes. Commit notifications
and reader capabilities were simulated. A real mixed-version rollout
still needs replicated agreement and restart coverage. No wire or
storage layout changed.

## Placement revision recovery · 2027-01-01

The inactive prototype passed 44 checks across seven processes. The
writer exited after preparing the policy and again after publishing it
but before replying. Missing or conflicting reader receipts prevented
agreement. A fresh process reloaded the published policy, preserved the
original release version and enforced the allowed machine type. The
existing authority reader rejected the experimental record.

The readers compared files in a shared test directory. Live cluster
agreement and mixed-version rollout remain unverified. Production
storage and wire formats are unchanged.
