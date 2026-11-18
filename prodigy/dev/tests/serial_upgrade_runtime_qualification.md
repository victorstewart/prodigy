# Mixed-version serial-upgrade runtime qualification

## Local release gate

The qualified `prodigy_bundle` target saves its host-runnable helper as
`<bundle>.transition-unit` alongside the build artifacts. Keep the exact `containers/plans/upgrade-compatibility.json`
from the packaged bundle with that helper. For the first transition from an older
release without this target, compile the helper against that release's saved source
and pinned dependencies. Its numeric version comes from the release's `version.h`.

Configure the successor build with these additional options:

```sh
-DPRODIGY_UPGRADE_RELEASE_POLICY=/releases/X+1/policy.json
-DPRODIGY_TRANSITION_SOURCE_CONTRACT=/releases/X/upgrade-compatibility.json
-DPRODIGY_TRANSITION_SOURCE_UNIT=/releases/X/prodigy.aarch64.bundle.tar.zst.transition-unit
-DPRODIGY_TRANSITION_SOURCE_BUNDLE=/releases/X/prodigy.aarch64.bundle.tar.zst
```

The release contract generator checks the predecessor's contract digest, Prodigy
digest and Mothership digest against the release policy. It executes the two
helpers before issuing the qualified contract, including when invoked directly.
For a cross build, set `PRODIGY_TRANSITION_TARGET_UNIT` to a locally runnable
helper built from the exact candidate source and dependency pins. The default is
the candidate graph's own helper. In a configured test build, run the same check
with `ctest -R '^prodigy_version_transition_state$' --output-on-failure`.

The qualified `prodigy_bundle` build then runs the clean three-Brain rehearsal
on the staged package. After Mothership removes the local cluster, the build
publishes the deployment bundle, its checksum, and a matching
`<bundle>.transition-passed` receipt. Requesting only the release checksum
runs the same gate.
For a cross build, set `PRODIGY_TRANSITION_SOURCE_BUNDLE` and
`PRODIGY_TRANSITION_TARGET_BUNDLE` to locally executable packages built from
the same respective release sources and dependency pins. The predecessor's
`prodigy` and `mothership` must be beside its bundle. Keep the rehearsal log
with the release to record the architecture and exact native package hashes.

The predecessor writes boot state and an active federated pair using Prodigy's
persistent store. A separate candidate process opens it, checks the machine and
cluster identities and restored pair credentials, advances the authority
generation, closes the store and checks the change after reopening it.
Each version also emits its initial credentialed Neuron registration for the other
version's Brain ingress decoder. This exercises both directions of a mixed fleet.

## Clean three-Brain rehearsal

In the local isolated test-cluster environment, use two approved native bundles,
the predecessor's executable pair, their numeric versions and a fresh operation ID.
The source Mothership bootstraps three Brains, admits the target and performs its
ordinary serial update:

```sh
prodigy/dev/tests/prodigy_dev_serial_upgrade_runtime_qualification.sh \
  --clean-adjacent /releases/X/prodigy /releases/X/mothership \
  /releases/X/prodigy.aarch64.bundle.tar.zst \
  /releases/X+1/prodigy.aarch64.bundle.tar.zst 111 112 0x01
```

The rehearsal checks the live source and target fleets and the identities that
survive the rollout. A passing contract-generator or shell-driver unit alone
does not certify a completed three-Brain handoff.

To run the rehearsal through CTest, configure the native candidate graph with
`PRODIGY_TRANSITION_SOURCE_BUNDLE` pointing to the predecessor bundle alongside
its `prodigy` and `mothership` executables. Build `prodigy_bundle` and run
`ctest -R '^prodigy_clean_version_transition$' --output-on-failure` in the
isolated test-cluster environment.

## Workload and fault scenarios

The workload-continuity and injected-fault scenarios below are a **blocked scenario specification**. The driver
uses only Mothership test-cluster operations and Discombobulator app artifacts.
It does not authorize direct guest, machine, network, process, or filesystem
control.

The serial-normal driver has pre-dispatch `planUpgrade` admission and
concurrent Mothership application probes, but admission remains blocked as
described below. A true `live19b -> candidate`, receipt-gated
faults, and a post-exec digest-mismatch gate still require the owner changes
listed below.

## Current driver limit

`prodigy_dev_serial_upgrade_runtime_qualification.sh` submits source and target
bundles through `planUpgrade` and the admitted update path. It also requests
Mothership application reports and probes during the update. The current planner
rejects execution because live overlap capacity, target trust compatibility and
public continuity evidence have no implemented owner yet. An unsupported local
build cannot satisfy admission. No same-release or mixed-release runtime update
has passed this driver; its shell contract tests do not establish such a pass.

The driver must use the application's actual client endpoint. A machine address
and port do not identify an isolated application's endpoint. The existing
placement scenario proves placement and retirement through reports only, and
provides no uninterrupted client-traffic evidence.

The `follower-link-reconnect` case exits 77 until a typed per-member rollout
receipt is available. It must not infer that receipt from a stage string or a
fixed sleep.

## Required qualification once admission is available

Inputs are a source release pair, target release pair, one signed/approved
target bundle, and a Discombobulator-built stateless ping application. The
scenario must use the Mothership-owned test provider throughout.

1. Bootstrap three Brains on the admitted source release. Deploy the app through
   `mothership deploy`. Start a continuous Mothership `probeTestCluster`
   sample stream and record successful and failed samples, plus
   `applicationReport` snapshots. Require at least one healthy deployment
   before upgrade.

2. Submit the approved target with `updateProdigy`. Capture typed upgrade
   receipts, rather than infer ordering from sleeps. Require:
   `bundleStaged`, exactly one `followerTransitionIssued`, that follower's
   authenticated registration, verified target installed-bundle digest, state
   upload, and durable authority ACK before issuing the other follower. The
   report must identify peer/machine and monotonically ordered receipt IDs.

3. At `follower1Ready`, run one bounded `faultTestCluster` link flap against
   follower 1. In a separate run, crash the current controller at the same
   receipt. Require no second follower transition before the affected
   controller/reconnect path has re-established the first follower's digest,
   inventory, and authority receipt. The app probe stream may have bounded
   failures during a deliberate partition, but it must regain service and the
   application report must not become failed.

4. At the same first-follower gate, inject a test-provider-owned
   `postExecBundleDigestMismatch` for follower 1. Require no
   `follower2TransitionIssued`, no `masterTransferred`, and an explicit
   mismatch reason. Clear the bounded fault only through its Mothership
   operation; then require a fresh matching registration, inventory upload,
   and durable ACK before progress.

5. Permit follower 2 only after step 2's predicates repeat. Require
   `masterTransferred` only after both followers are ready, then require the
   old master to restart and the final cluster report to show all three
   Brains healthy and reporting the verified target installed-bundle digest. Require the probe stream to contain
   successes before and after the handoff and the application report to remain
   non-failed.

The candidate Brain already has diagnostic events for follower send, follower
reboot, and relinquish
([brain.h](../../brain/brain.h),
[brain.h](../../brain/brain.h),
[brain.h](../../brain/brain.h)).
They are useful diagnostics, but not a typed runtime-qualification interface.

## Blocking gaps and smallest owner changes

1. **Mixed release admission / first hop.** The harness rejects a bootstrap
   Prodigy that is not the sibling of its Mothership
   ([harness](../../dev/tests/prodigy_dev_netns_harness.sh)).
   `updateProdigy` also accepts only a bundle compiled into that Mothership's
   approval contract
   ([mothership.cpp](../../mothership/mothership.cpp)).
   Add a typed source/target admission record and a source-release-compatible
   Mothership path before attempting `live19b -> candidate`. Do not weaken
   the sibling or approval checks in a scenario script.

2. **Event-driven scheduling.** The harness now runs concurrent probes while
   `updateProdigy` is outstanding, but cannot safely schedule a fault at a
   durable follower receipt. Its existing generic fault sequence still starts
   after recovery
   ([harness](../../dev/tests/prodigy_dev_netns_harness.sh),
   [same file](../../dev/tests/prodigy_dev_netns_harness.sh)).
   Extend Mothership's typed rollout reporting and then add a receipt wait and
   a fault action keyed to that receipt. It should still invoke only
   `faultTestCluster` and `probeTestCluster`.

3. **Typed proof.** `clusterReport` currently lets the harness count healthy
   and runtime-ready machines, while the Brain's stage presentation is
   descriptive. Add typed per-member fields: source/target bundle digest,
   authenticated registration incarnation, inventory-upload receipt,
   authority-ACK generation/digest, and transition sequence. These fields are
   needed to prove the canary and to select the controller fault target.

4. **Digest mismatch fault.** Existing `faultTestCluster` exposes only
   `link|crash|flap`
   ([mothership.cpp](../../mothership/mothership.cpp)).
   `recoverTestClusterBundle` cannot replace a Brain in a three-Brain
   cluster: recovery only admits a worker after all Brains
   ([recovery header](../../mothership/mothership.virtual.datacenter.recovery.h)).
   Add a bounded Mothership test-provider bundle-digest observation fault that cannot
   be reached in production and is cleared by a new authenticated registration.
   It must not be implemented as harness filesystem mutation.

5. **Continuity evidence.** The normal driver now collects bounded Mothership
   probe and application-report samples while `updateProdigy` runs. The older
   `deploy_ping_after_fault` path remains later than its generic fault sequence
   ([harness](../../dev/tests/prodigy_dev_netns_harness.sh),
   [same file](../../dev/tests/prodigy_dev_netns_harness.sh)).
   The event-driven extension must run probes and application reports during
   the update and preserve their timestamped outcomes.

Until those five items exist, this scenario must remain an unqualified plan.
The current serial coordinator's gating is covered by focused unit tests, but
that is not a mixed-version test-cluster qualification.
