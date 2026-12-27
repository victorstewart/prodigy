# Brain snapshots and metric history

**Result** — Partly done. Linux qualification remains open.

**Branch** — prodigy `codex/scale-prodigy-metrics`, base `2142fe61378ff58065106170e8e5b00d5acb2c89`, last implementation commit `1e6635ad`.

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

Another session owns the one Linux guest. Neither the seven unit programs at the parent and branch, nor the seven mutation runs, nor the 1,000 and 10,000 container charge and tick measurements have run yet. Run focused persistence and replication selectors and obtain idle-machine timings before deciding whether to replace the per-tick scan. No performance claim. No other bugs observed outside this scope.

## Second reading

A fresh reviewer found a refusal between ticks can restore the same healthy predecessor without a visible transition. The update has cleared before ownership returns since d4a35d8a (2026-12-08). The scan added in 2142fe61 (2026-12-27) missed that case. 1e6635ad flags restored ownership explicitly and extends the refusal test. `git diff --check 2142fe61 HEAD` exited 0, no output.
