# Configuration reference

A test-cluster request needs a name, `deploymentMode: "test"`, a Brain count, a machine schema, and a `test` object with an absolute workspace root and machine count. The count must be at least the Brain count, and local/test architecture must match Mothership. The maintained [test template](../../dev/tests/manual/test/create_cluster.test.local.template.json) is canonical.

Application plans are separate from cluster configuration. They describe the deployment and pair with a Discombobulator app artifact. Every deployed application must implement the Neuron/container protocol; SDKs are optional language implementations. Use the checked-in SDK mesh plans as references, and use [Discombobulator](../discombobulator.md) for artifact requirements.

Mothership derives every numeric identity in a plan:

- `config.applicationID` must name the application as `"${application:<UniqueName>}"`. Mothership rejects a numeric value. At deploy it resolves the name and reserves it if needed. A name reserved earlier with `reserveApplicationID` keeps its ID, including one set by `requestedApplicationID`.
- `config.versionID` is `"+1"` or a positive integer. `"+1"` deploys the current version plus one, or version 1 for an application that has never been deployed. An explicit integer must be greater than the current version. A task plan may resubmit its current version to replay it.
- `tls.applicationID`, when a plan declares `tls`, names the same application as `config.applicationID` (`"${application:<UniqueName>}"`); Mothership resolves it to the same ID and rejects a numeric value or a different name.
- `apiCredentials` declares `requiredCredentialNames` and optionally `refreshPushEnabled`. Its `applicationID` comes from `config.applicationID`, and Mothership rejects a plan that sets it.
- A `stateful` section is allowed only when `isStateful` is `true`. It must not contain `clientPrefix`, `siblingPrefix`, `cousinPrefix`, `seedingPrefix`, or `shardingPrefix`. Mothership derives these role services from the application in fixed slots: clients 1, siblings 2, cousins 3, seeding 4 and sharding 5. A `neverShard` application has no sharding role.

Runtime paths, TCP Fast Open, capacity reservation, Btrfs quotas, OS-update policy, and tunnel-provider mode are documented in [Runtime](../runtime.md). Provider fields belong in the [cloud runbooks](../run-clusters/cloud.md), not generic cluster templates.
