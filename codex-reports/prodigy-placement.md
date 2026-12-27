# Placement by machine type

**Result** — Partly done. New plans, scheduling and supply implemented. Live policy-only replacement and Linux verification remain open.

**Branch** — prodigy `codex/prodigy-placement`, base `0e3aa5958d53128a0fab3860ccb63ddbd760c509`, last code commit `1bd31498`. Version 82.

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

Whitespace check exited 0. Another session held the Linux slot. No pre-edit runtime baseline or C++ builds and tests ran. New coverage includes admission, deploy, single-type traversal, heterogeneous storage, restrictions, claims, budget fallback, spread, scale, loss, drain, member moves and compaction. Run the plan admission, deployments and replication suites on the branch and base before integration.

## Not done and open questions

The plan's digest is part of a version reservation (`reserveDeploymentVersionID`). A deployment ID binds a retained plan, image and storage identity (`deploymentIDAdmissionAllowed`). The separate committed placement policy is an immutable UUID eligibility list for a specific stateless successor. None provides a mutable, replicated type policy for an existing release. Silently replacing a plan under the same ID would invalidate recovery evidence. Recommend a separately versioned, acknowledged policy change bound to an existing deployment and its release digest. Pending that decision, there is no general live update. Release comparison normalizes resource floors and version metadata but cannot prove equivalence across arbitrary runtime plan rewrites.

No unrelated defects identified. No deployment plan files changed.

## Second reading

An independent review found three issues.

- The policy-only guard refuses rather than installs the new lists. Confirmed. The test covers detection. The persistence and rollout issue above remains unresolved under rule 15.
- New in 96acf2db (2026-12-27), ranking used the old grant for a proposed resize. Fixed by 5b3c439b, including topology growth and a test that asks for a different storage grant.
- Pre-existing since 9084b8f5 (2026-12-26), drain callbacks could invalidate the next view or consume a wait before it was set. Fixed in 1bd31498 by recording identities before callbacks, checking lifetime and membership and setting the wait before the call. Added a synchronous callback regression.

Repeated the three local checks above on 1bd31498 with the same output and exit 0. The Linux slot remained occupied, so the C++ regressions have not been run on either revision.
