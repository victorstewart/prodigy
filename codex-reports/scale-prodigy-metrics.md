# Brain snapshots and metric history

**Result** — Done. All seven Linux suites passed after the fixture fixes. All seven rule reversals failed as expected. Tick timing is recorded below.

**Branch** — prodigy `codex/scale-prodigy-metrics`, base `2142fe61378ff58065106170e8e5b00d5acb2c89`, last production commit `1e6635ad`, last test commit `e5cb239b`.

## Findings and changes

- The snapshot trace is guarded. Diagnostics read the newly allocated capture before any reset. Serialization tests for its presence. Omission preserves checkpoint advancement for retained history.
- Unknown deployments keep all keys for the minimum retention window. This bounds time, not distinct keys per window. A silent follower depended on a new sample to evict the last series. Maintenance now drives the same rate-limited trim. The gap goes back at least to root d75ab352 (2026-04-11). 338b7a3d (2026-09-27) added ingestion trim. Fixed in 414e4f1f.
- Both scaler lists participate. Direct keys retain zero. Storage pressure uses allocated, grant and write-reserve byte series. Both composites use their own fine buckets. The sum includes only positive values and sample presence depends on a positive total. Empty buckets do not affect the result.
- 2142fe61 (2026-12-27) recorded intermediate states without sending the final one. 414e4f1f remembers the record until the update leaves the list, including cancellation. Intermediate ticks do not repeat the save.
- A new view increments the expected count even if another disappeared. The regression removes and adds in one tick and checks the retained UUID list.
- 2142fe61 (2026-12-27) could retry under a different authority. 414e4f1f uses the result callback so only the tick retries. Epoch advance clears flags and stale receipts cannot change them. Already admitted writes still use the ordered writer and projection checks. No cancellation of an already dispatched physical write was added.
- The scan collects changed UUIDs and looks them up again after traversal before queueing sends.
- Live forwarding and cutover processing still see accepted reports independently of filtering. Historical reconciliation can only replay retained series. No protocol, format or version change.
- 2142fe61 (2026-12-27) cleared the enrollment copy without freeing its uncharged capacity. 288d5fc1 consumes the flat history at startup and adds checks for scheduled launch under pressure, successful readback on removal and safe completion after a test timeout.

## Checks

On macOS arm64, `git diff --check 2142fe61` exited 0 with no output. `git grep -n -F 'metricCapture->' -- prodigy` returned six matches, two in the runtime test, one in persistent.state.h and three in prodigy.cpp. `container list --quiet | wc -l` printed `1`.

## Not done and recommendation

The follow-up below records the tick timing at both sizes.

## Linux verification

On Linux 7.1.3-appledev aarch64, Clang 22.1.6, root in a disposable Apple Container with six CPUs and 24 GiB. Each revision used a separate source archive under `$B/src` and a separate build. The following commands use `$B=/root/build/<label>` for the corresponding output label. The local package cache was seeded from the runner. Ninja ran with a memory guard. Each test used a fresh mount and network namespace, checked against the guest parent, with private temporary mounts and loopback up.

```sh
export CC=clang CXX=clang++ CMAKE_BUILD_PARALLEL_LEVEL=6 CARGO_BUILD_JOBS=6 MAKEFLAGS=-j6 DEPOS_LINUX_ISOLATION=host
cmake -S "$B/src/prodigy/dev" -B "$B/build" -GNinja \
  -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics \
  -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$B/lb" -DDEPOS_ROOT="$B/depos-root" \
  -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$B/release-depofiles" \
  -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Release -DPROJECT_ENABLE_TESTS=ON \
  -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL
# In each test namespace, from "$B/build", with the unit name in $unit.
# A suffix after ".unit" or "_unit" gives PRODIGY_TEST_ONLY. Otherwise it was unset.
bash "$B/src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$B/build/$unit"
```

```sh
suite="prodigy_async_persistence_unit prodigy_runtime_persistence_unit prodigy_brain_replication_credentials_unit prodigy_deployments_unit prodigy_metrics_unit prodigy_brain_async_authority_unit prodigy_brain_master_uuid_unit"
# b0 d70301cf
ninja -C "$B/build" -j6 -k0 $suite
ninja -C "$B/build" -j6 -k0 prodigy_pingpong_container_artifact
# main0 0e3aa595
ninja -C "$B/build" -j6 -k0 $suite prodigy_pingpong_container_artifact
# b0base 2142fe61
ninja -C "$B/build" -j6 -k0 prodigy_brain_replication_credentials_unit prodigy_pingpong_container_artifact
# b0 fix e5cb239b
ninja -C "$B/build" -j6 -k0 prodigy_brain_replication_credentials_unit
```

The first unrestricted six-job build stalled under memory pressure and was interrupted (137). No tests ran in that guest. The above configurations and builds all exited 0 on the retry. `nm -C "$B/build/$unit" | grep -wE '(mi_malloc|malloc)$'` showed matching symbol addresses for all seven branch programs. Test output summaries follow. The fix prefix identifies the focused reruns and final affected suite.

```text
main0 prodigy_async_persistence_unit exit=0
main0 prodigy_runtime_persistence_unit exit=0
main0 prodigy_brain_replication_credentials_unit exit=0
main0 prodigy_deployments_unit exit=0
main0 prodigy_metrics_unit exit=0
main0 prodigy_brain_async_authority_unit exit=0
ASYNC_AUTHORITY_RESULT failed_scenarios=0
main0 prodigy_brain_master_uuid_unit exit=0
b0base prodigy_brain_replication_credentials_unit.credential-fixture-repairs exit=1
FAIL: replicate_metrics_snapshot_imports_samples
b0base prodigy_brain_replication_credentials_unit.authority-persistence-retry exit=1
FAIL: authority_persistence_tls_retry_keeps_live_publication_closed_until_durable
FAIL: authority_persistence_tls_retry_durability_precedes_lifecycle_publication
FAIL: authority_persistence_tls_durable_retry_allows_exact_live_epoch_publication
AUTHORITY_PERSISTENCE_RETRY_RESULT failed_assertions=3
b0base prodigy_brain_replication_credentials_unit exit=1
FAIL: replicate_metrics_snapshot_imports_samples
FAIL: authority_persistence_tls_retry_keeps_live_publication_closed_until_durable
FAIL: authority_persistence_tls_retry_durability_precedes_lifecycle_publication
FAIL: authority_persistence_tls_durable_retry_allows_exact_live_epoch_publication
b0 prodigy_async_persistence_unit exit=0
b0 prodigy_runtime_persistence_unit exit=0
b0 prodigy_brain_replication_credentials_unit exit=1
FAIL: replicate_metrics_snapshot_imports_samples
FAIL: authority_persistence_tls_retry_keeps_live_publication_closed_until_durable
FAIL: authority_persistence_tls_retry_durability_precedes_lifecycle_publication
FAIL: authority_persistence_tls_durable_retry_allows_exact_live_epoch_publication
b0 prodigy_deployments_unit exit=0
b0 prodigy_metrics_unit exit=0
b0 prodigy_brain_async_authority_unit exit=0
ASYNC_AUTHORITY_RESULT failed_scenarios=0
b0 prodigy_brain_master_uuid_unit exit=0
b0 prodigy_runtime_persistence_unit.metric-history-bounds exit=0
b0 prodigy_runtime_persistence_unit.container-health-save exit=0
b0 prodigy_brain_replication_credentials_unit.mesh-pairing-authority exit=0
MESH_PAIRING_AUTHORITY_RESULT passed=247 failed=0
b0 prodigy_brain_replication_credentials_unit.credential-fixture-repairs exit=1
FAIL: replicate_metrics_snapshot_imports_samples
b0 prodigy_brain_replication_credentials_unit.authority-persistence-retry exit=1
FAIL: authority_persistence_tls_retry_keeps_live_publication_closed_until_durable
FAIL: authority_persistence_tls_retry_durability_precedes_lifecycle_publication
FAIL: authority_persistence_tls_durable_retry_allows_exact_live_epoch_publication
AUTHORITY_PERSISTENCE_RETRY_RESULT failed_assertions=3
b0 fix-prodigy_brain_replication_credentials_unit.credential-fixture-repairs exit=0
b0 fix-prodigy_brain_replication_credentials_unit.authority-persistence-retry exit=0
AUTHORITY_PERSISTENCE_RETRY_RESULT failed_assertions=0
b0 fix-prodigy_brain_replication_credentials_unit exit=0
ProdigyBrain snapshots leave out metric history: series=2800 samples=2800 charge=72574256 limit=67108864
ProdigyBrain snapshots again hold metric history: series=1800 samples=1800 charge=46580112 limit=50331648
```

All four failures reproduced at the feature base and none at its parent. Both fixture mismatches date to 2142fe61 (2026-12-27), fixed in e5cb239b. The filter check ran after a cull removed its CPU plan, so the follower correctly accepted both recent keys. The authority check constructed an unrecorded healthy container. The next tick queued a health write ahead of the expected receipt. The test now restores the plan for filtering and starts the authority case with health already recorded. No assertions or production behavior changed.

### Rule checks

Each run used a separate disposable source copy. Recompiled the affected unit with the compilation database flags plus `-O0 -g0 -fno-lto`, then linked with its Ninja link command and the replacement object, keeping the installed fixtures intact. The first scratch link recipe stopped before compiling because the object path in the database was absolute. Normalizing it to Ninja's relative path fixed the recipe. The original source blob was restored and matched with `git hash-object` after each change. `git diff --check 2142fe61` exited 0. The changes were to allow the entire budget, remove the lower re-entry threshold, retain all keys, always retain the maximum window, ignore lost health, omit retry and allow a second pending save, respectively.

```sh
# Temporary scripts, with $D the disposable copy and $n the rule number.
python3 mutate.py "$D/src" "$n"
python3 relink.py "$B/build" "$D/src" "$unit" "$D/$unit"
# Runtime persistence for 1–4 metric-history-bounds, 5 container-health-save.
# Replication for 6–7 mesh-pairing-authority.
PRODIGY_TEST_ONLY="$selector" bash "$D/src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$D/$unit"
```

```text
1 budget share exit=1
FAIL: metric_budget_does_not_alternate_near_its_limit
2 hysteresis exit=1
FAIL: metric_budget_does_not_alternate_near_its_limit
3 key filter exit=1
FAIL: metric_history_leaves_out_keys_that_nobody_reads
FAIL: metric_history_leaves_out_empty_histogram_buckets
FAIL: metric_history_import_and_trim_apply_each_retention
4 retention exit=1
FAIL: follower_metric_ingestion_expires_history_before_snapshot_without_autoscaling
FAIL: follower_metric_retention_preserves_recent_instance_and_fleet_samples
FAIL: metric_save_and_trim_continue_after_the_clock_steps_back
FAIL: metric_retention_is_twice_the_longest_lookback_within_its_bounds
FAIL: metric_history_import_and_trim_apply_each_retention
5 loss of health exit=1
FAIL: lost_container_health_reaches_the_store_without_metrics
6 retry after failure exit=1
FAIL: container_records_retry_a_failed_save
7 single in-flight save exit=1
FAIL: container_records_keep_one_save_in_flight
FAIL: container_records_settle_under_the_new_master
```

### Snapshot charges

Used the existing scale fixture in another disposable runtime unit, with transport enrollments and no stateful serving authorities. One detached snapshot per case, first with no metrics, then with one CPU series per container. Charge excludes boot state. The initial private flag was refused (exit 2, no test ran). Registered the scratch selector and reran.

```sh
python3 charge.py "$D/src"
python3 relink.py "$B/build" "$D/src" "$unit" "$D/$unit"
PRODIGY_TEST_ONLY=private-snapshot-charge bash "$D/src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$D/$unit"
```

```text
SNAPSHOT_CHARGE containers=1000 captured=1000 deployments=100 plans=100 machines=50 inputSeries=0 includedSeries=0 historyOmitted=0 retainedBytes=11940753
SNAPSHOT_CHARGE containers=1000 captured=1000 deployments=100 plans=100 machines=50 inputSeries=1000 includedSeries=1000 historyOmitted=0 retainedBytes=37803825
SNAPSHOT_CHARGE containers=10000 captured=10000 deployments=1000 plans=1000 machines=500 inputSeries=0 includedSeries=0 historyOmitted=0 retainedBytes=119045265
SNAPSHOT_CHARGE containers=10000 captured=10000 deployments=1000 plans=1000 machines=500 inputSeries=10000 includedSeries=0 historyOmitted=1 retainedBytes=119044897
exit=0
```

### Replication test coverage

The final replication program exited 0 with three Neuron wormhole checks skipped. The PID wrapper creates a private init inside the test's network namespace. The guard compares against that init and prints the message below. The outer runner separately verified that the test namespace differed from the guest parent. The dedicated XDP attachment fixture is outside this task's test list.

```text
SKIP: neuron wormhole checks refused (running in the host network namespace); prodigy_brain_neuron_wormholes_isolated_unit.sh runs them
```

### Follow-up on the skipped checks

On Prodigy `7da5ca92`, the dedicated runner completed the checks skipped by the general replication program. The Mac's pinned Apple guest ran Linux 7.1.3-appledev on aarch64, Clang 22.1.6, six CPUs and 24 GiB. The outer runner verified a separate network and mount namespace, mounted a private BPF filesystem and entered a PID namespace and delegated scope. The repository runner then created its own private namespaces and test interface. The two allocator symbols shared an address.

```text
$ cmake -S "$src/prodigy/dev" -B "$build" -GNinja -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$top/lb" -DPROJECT_ENABLE_TESTS=ON -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DDEPOS_ROOT="$DEPOS_ROOT" -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$top/release" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
-- Configuring done (61.7s)
$ ninja -C "$build" -j6 -k0 prodigy_brain_replication_credentials_unit
build rc=0
$ PRODIGY_DEV_ALLOW_BPF_ATTACH=1 bash "$src/prodigy/dev/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh" "$build/prodigy_brain_replication_credentials_unit"
NEURON_WORMHOLES_RESULT passed=76 failed=0
exit=0
```

### Tick timing

In a disposable copy of the Release persistence fixture I added a private selector. It initializes healthy, ready containers, records their state, warms up for 100 scans and times 2,000 calls to `recordContainerRuntimeStateChanges` with a steady clock. It checks that the full set was visited without creating a pending save. One guest was running. Three consecutive host samples saw just this job in the build slots, with no other process above 20% CPU apart from the guest. This is a steady-state scan measurement.

```text
$ ninja -j6 -C "$build" prodigy_runtime_persistence_unit
[9/10] Linking CXX executable prodigy_runtime_persistence_unit
$ PRODIGY_TEST_ONLY=private-tick-scan bash "$src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$build/prodigy_runtime_persistence_unit"
TICK_SCAN containers=1000 warmup=100 ticks=2000 minNs=2250 p50Ns=2334 p95Ns=2542 p99Ns=2958 maxNs=17584 over1ms=0
TICK_SCAN containers=10000 warmup=100 ticks=2000 minNs=41958 p50Ns=45542 p95Ns=45792 p99Ns=52916 maxNs=76250 over1ms=0
exit=0
```

At 10,000 containers even the slowest measured tick took only 0.07625 ms. This is below the 1 ms threshold for changing the implementation. The snapshot charges above already cover both sizes.

## Second reading

A fresh reviewer found a refusal between ticks can restore the same healthy predecessor without a visible transition. The update has cleared before ownership returns since d4a35d8a (2026-12-08). The scan added in 2142fe61 (2026-12-27) missed that case. 1e6635ad flags restored ownership explicitly and extends the refusal test. `git diff --check 2142fe61 HEAD` exited 0, no output.

A fresh review of the Linux fixes and logs matched the tested file to e5cb239b, verified the four failures against both baselines and confirmed that all assertions remain intact. The reviewer found no further issue in the fixtures or the seven reversal results.
