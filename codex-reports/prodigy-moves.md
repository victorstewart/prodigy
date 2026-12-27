# Moving a member to make room

**Result** — Partly done. Source and regression changes pushed, Linux proof pending.

**Branch** — prodigy `codex/prodigy-moves`, base `f9d60773887a095f9006aa9f2bc92050ebc841cf`, last code commit `cfe28ece`.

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

macOS arm64. `container list --quiet | wc -l` printed `1` before editing. The only Linux slot belonged to another session. `git diff --check f9d60773 HEAD` exited 0 with no output. No Linux tests ran, including the pre-edit combined scaler baseline, failure proofs, full deployments and replication suites. No comparison against known failures is available. The new Crowd cases model an aborted seed by closing the test relocation with its healthy source still in place. No external services used.

Recommended feature description — Move one healthy replica at a time to unblock vertical growth, retain constructive serving guarantees, price feasible moves, and keep other stores' changes from postponing capacity indefinitely.

No further design decision identified. Run the combined scaler cases on the base and branch before integration. No unrelated defects observed.

## Second reading

The independent reviewer found a direct relocation refusal that skipped supply, an admission gap for drain and resize callers, and a cooldown that could expire during a slow seed. Last implementation commit 422f6180 addresses these f9d60773 (2026-12-27) paths and extends direct refusal and slow-seed coverage. The common admission check also protects pre-feature callers. `git diff --check` exited 0 with no output.

One conflict remains on a fixed fleet. Where a move demonstrably fits but the only move slot never frees, growing a shard after the deadline would contradict the rule requiring proof no vertical step fits. I kept the proof requirement. Recommend explicitly deciding whether an occupied slot may be treated as permanent after the deadline. The bounded growth tests for fixed fleets cover actual shortfalls, not this case.
