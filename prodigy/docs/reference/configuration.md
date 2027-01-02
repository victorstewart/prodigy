# Configuration reference

A test-cluster request needs a name, `deploymentMode: "test"`, a Brain count, a machine schema, and a `test` object with an absolute workspace root and machine count. The count must be at least the Brain count, and the architecture must match Mothership. The maintained [test template](../../dev/tests/manual/test/create_cluster.test.local.template.json) is canonical.

Any `createCluster` request may add `"managementEndpoint": {"address": "<IPv6>", "port": <1-65535>}`. The address must be a global unicast IPv6 literal (2000::/3) and both fields are required. Mothership generates and pins the keys; the request carries none. Once the seed is reachable over the bootstrap path, Mothership sends the cluster's half to the master Brain, and `createCluster` fails if the Brain refuses it. Without the field, control stays on the existing SSH or local socket path. The cluster listing shows the endpoint address and port, never its keys. To give an existing cluster an endpoint, run `addManagementEndpoint [cluster] '{"address":"<IPv6>","port":<1-65535>}'`. If it is interrupted, repeat it with the same values.

Application plans are separate from cluster configuration. They describe the deployment and pair with a Discombobulator app artifact. Every deployed application must implement the Neuron/container protocol; SDKs are optional language implementations. Use the checked-in SDK mesh plans as references, and use [Discombobulator](../discombobulator.md) for artifact requirements.

Mothership derives every numeric identity in a plan:

- A plan names its own application with a top-level `"name": "<UniqueName>"`: a string of 1-96 characters of `[A-Za-z0-9_.-]` that does not start with a digit, so a deployment selector never reads it as a deployment ID. Mothership rejects a plan without it or with any other value. At deploy it resolves the name and reserves it if needed. A name reserved earlier with `reserveApplicationID` keeps its ID, including one set by `requestedApplicationID`.
- `config.applicationID` is removed in every form, symbolic or numeric; Mothership rejects it. Subscriptions and advertisements name a service as `${service:<App>/<role>}` or `${service:<App>/<role>.groupN}`, where the role is `clients`, `siblings`, `cousins`, `seeding` or `sharding`. Mothership resolves a role for any reserved application, stateful or stateless, and rejects any other service name with its reason. A referenced name that is not reserved yet is reserved at deploy, so deploy order does not matter; deploy prints `warning: application <App> referenced by <plan> has no deployment` for each referenced application without one, and `applicationReport` lists subscriptions whose application has no deployment.
- `config.versionID` must not appear in a plan. At deploy, the master Brain assigns it: version 1 for an application's first release, then a version above every version the cluster has assigned or holds for every later release, task plans included. A release is its artifact plus its plan. Resubmitting exactly the latest release (same artifact SHA-256 and same plan) keeps its version, so a repeated submit is idempotent. Any other release, including an older one deployed again as a rollback, gets a new, higher version. The master answers only once the assignment is durable on a majority of the Brains, itself included, so a version is never given to a second release, even across a master failover.
- `tls` issues for the plan's own application, named by its top-level `name`. `tls.applicationID` is removed, and Mothership rejects it.
- `apiCredentials` declares `requiredCredentialNames` and optionally `refreshPushEnabled`. Its `applicationID` comes from the plan's `name`, and Mothership rejects a plan that sets it. `previousGenerationCredentialNames` (optional, a subset of the required names) asks Brain to keep a rotated credential's previous generation as `<name>@previous`, stamped with `metadata["prodigy.retiredAtMs"]`, and deliver it with the current one to every container, including ones launched after the rotation, until that generation's own sunset or expiry, or until the next rotation replaces it. Only one previous generation is kept: rotating again while it is still live discards it early (Brain logs an error), so what it signed stops verifying. Removing `<name>@previous` ends it early. The opt-in is stored as a `<name>@previous` entry in `requiredCredentialNames`, so the plan's serialized layout is unchanged; such an entry never blocks a launch. A deploy is refused at submission, naming the credential, when a required one is not registered or not usable.
- `mothership upsertApiCredentialSet` registers the material. Each entry of `upsertCredentials` takes `name`, `provider`, `material` and optionally `generation`, `expiresAtMs`, `activeFromMs`, `sunsetAtMs`, `metadata`, `refreshBeforeExpiryMs` (60000 to 31536000000; needs `expiresAtMs` or `sunsetAtMs`; default 5 days) and `pushNow` (deliver at once and withdraw every older generation). An explicit `generation` must be above the registered one and every one a container holds, at most 999999999999999999. It succeeds once a majority of Brains holds the change durably; `outcome unknown` means that was not confirmed, so submit it again. Metadata keys beginning `prodigy.` are reserved. [Security](../security.md#replacing-a-credential) says when running containers receive a replacement.
- A `stateful` section is allowed only when `isStateful` is `true`. It must not contain `clientPrefix`, `siblingPrefix`, `cousinPrefix`, `seedingPrefix`, or `shardingPrefix`. Mothership derives these role services from the application in fixed slots: clients 1, siblings 2, cousins 3, seeding 4 and sharding 5. A `neverShard` application has no sharding role.
- Every stateful application is durable. `stateful.seedingAlways` is removed, and Mothership rejects a plan that sets it.

A stateless plan may populate only one scaler array. Its replica floor is `stateless.nBase`. Each resource's floor is its configured base.

`stateless.maxPerMachineRatio` and `stateless.maxPerRackRatio` cap the share of the application's copies that one machine and one rack may hold. The share is rounded up to a whole copy, and one copy is always allowed. With five copies, a machine share of 0.2 allows one per machine, so the application needs five machines. 0.34 allows two, so three machines are enough. Write thirds with six decimals, such as 0.333333 or 0.666667. The rack share must leave room for the copies too: private machines without a `rackUUID` count as one rack.

A stateful plan scales through vertical CPU, memory and storage upscale rules. A fired rule grows its resource in place when every member's machine has room, otherwise by moving members to machines where the larger shape fits, otherwise by requesting a larger authorized machine and waiting. A shard group is added only when a rule fires on a resource that already fills the largest authorized machine shape (off-cloud and in test clusters, the largest machine the fleet offers). A budget that blocks a larger authorized shape is a request, never a reason to add a group. A `neverShard` store never adds a group. On shared CPUs a CPU rule raises each member's shared grant (its `cpu.max` ceiling and `cpu.weight` floor, see [runtime](../runtime.md)) in place by `increment` cores' worth of millicores, bounded by the machine's cores and the shared pool, while the worker count it implies holds; a step that changes the worker count builds a new cohort, as a dedicated-CPU step does. If a new cohort stalls before it takes over, Prodigy stops it and the old members serve on. It does so after ten recovery stall windows without any progress, at least 30 minutes, or after 24 hours if a member of the cohort reports no recovery progress. A majority of the old members of every shard group must hold the data. The deployment report says when the same number of cores is tried again: after an hour, then after pauses that double up to 24 hours. Another number of cores or a new version does not wait, and memory and storage keep growing. Mothership refuses stateful horizontal rules; Prodigy disables and reports any rule without an evaluation interval. A CPU `increment` may not exceed 65,535 logical cores.

### Scaling on connected people

A stateless application can also be scaled by the people connected to it. Queue waits do not show the memory and idle work that they need. All of these must hold, and without any one of them nothing changes:

- the plan has `horizontalScalers`;
- a wormhole of the plan sets `userCapacity.max`, the people one copy may hold. The largest one counts, because all wormholes lead into the same process;
- the copies report the metric [`runtime.users.connected`](../../sdk/WIRE.md#statistics).

The master Brain adds up the latest report of every live copy every 15 seconds:

- **Copies are added** once the copies are more than 80% full on average, or, if there are more people than one copy may hold, once the others could no longer hold them all after the loss of one copy. The new number leaves room for 10% more people. They start together as surge copies, but one look at most doubles the copies that serve. Copies that still start count as room, and what is needed beyond them starts once they serve.
- **A copy is removed** only by the plan's downscale rules, and only if 20% more people would still fit into the others with the same margins. It also waits while another copy is leaving, or while a serving copy has not reported for 35 seconds. A spot copy goes first, then the one with the fewest people.
- `horizontalScalers[].maxValue` limits these copies too. Set it high enough for the people you expect: 10 million people at 65,536 per copy need 210 copies.

Nothing is added or removed during a rollout.

### Growth maximums

All three settings are optional. Without them, an application grows until its rules stop firing, the machine budget is spent or the fleet is full.

| Setting | Limits |
| --- | --- |
| `horizontalScalers[].maxValue` | Total copies, base and surge together |
| `verticalScalers[].maxValue` | One member's logical cores for a CPU rule, or MB for a memory or storage rule |
| `stateful.maxShardGroups` | Shard groups, 1–1,022 |

- `maxValue` belongs on an upscale rule. When several upscale rules grow the same thing, the lowest maximum applies to all of them.
- Maximums bound autoscaling only. A rolling update may briefly run replacement copies above one.
- At a maximum, growth stops and nothing running is stopped. A resource held by its `maxValue` never adds a shard group; another resource without room still can.
- Mothership rejects a maximum below the size the plan starts with, and `maxShardGroups` on a `neverShard` store.
- Lowering a maximum below an application's current size stops further growth and does not shrink it.
- A plan that uses any of them is refused until every connected Brain runs a Prodigy version that reads it.
- An older Prodigy cannot read a plan that carries a maximum. Redeploy the application without it before downgrading Prodigy.
- Mothership rejects `minValue` on every rule. The floor is the plan's own starting size.

### Growth alerts

Prodigy raises a growth alert when an application:

- reaches a maximum, or 80% of one;
- at least doubles within an hour, by four or more copies, cores or shard groups, or by four or more memory or storage steps;
- gains capacity three times while the rule that asked for it still reads at least 95% of its first value.

An alert never changes scaling. Each one is written once to the Brain log and the deployment's Mothership progress when it starts, and stays in the deployment report's `rolloutHold` as `growth alert: ...` while it lasts. Prodigy sends no push notification or email for it. The one-hour and three-step histories belong to the master Brain and start again after a failover.

### Shares of new connections

The copies behind one public port share its new connections by the `userCapacity` of their wormhole: `min`, or `max` without it, or equal shares without both. A copy that says how full it is shifts those shares while it runs. It needs no setting in the plan.

It publishes the statistic `runtime.ingress.load.<udp|tcp>.<containerPort>` every 5 to 10 seconds, for example `runtime.ingress.load.udp.443`: how full that port is, in thousandths of what the copy can hold there. The Brain then compares all copies behind the port, whatever version they run:

- An emptier copy gets more new connections, a fuller one fewer: between a quarter and two and a half times an equal share, and never more than 75% of all.
- A new copy starts with an equal share at most and reaches its full share after two minutes.
- A copy at 970 or more gets none until it is below 930. A copy that is stopping gets none either. If no other copy is left, they serve on.
- A copy that never reports counts as average. One that stops reporting for 30 seconds gets no more than an equal share, and no more than before.
- TCP shares stay as planned until a copy reports 750 or more on that port. A TCP connection whose routing entry is lost follows the current shares and could reach another copy.
- Established connections stay where they are.

Shares change at most every 30 seconds, except when a copy starts or stops taking new connections. The numbers stay in the master Brain's memory: a new master listens for up to 90 seconds before it changes anything. Without any master for 5 minutes, the planned shares return.

### A new shard group that loses every member

A new shard group copies its share of the data from the earlier groups, which keep their copy until every new member is healthy and the group takes over. If all its members are lost before that, Prodigy starts the group again from the earlier groups. No command is needed.

- If no member was ever healthy, no client had used the group. It starts again at once.
- If a member was healthy, it may have accepted writes that no other group has. Prodigy waits until no lost member can return: each one's machine is back and no longer runs it, or is retired. Then it starts the group again. **Writes that only the lost members had accepted are gone**, and the deployment's progress and report say so.
- A replacement that was still being filled from the lost members can't finish without them, so it counts as lost too. Prodigy stops it before it starts the group again.
- A member that returns while Prodigy waits is kept, and the others are replaced from it. One that returns after its place was taken is stopped and never joins the group.
- Once the earlier groups may have deleted their copy, the group is never started again this way. It is held like any other group that lost every member.

The deployment report's `rolloutHold` says what the group waits for. The next version waits until the new members are healthy, and autoscaling until the group has taken over. After a change of master the new one follows the same rules. If it cannot tell whether a member had been healthy, it assumes so.

All connected Brains must run a Prodigy version that supports this. Until they do, the group stays held after a change of master. The earlier groups delete their copy only after the end of the growth is recorded: by a majority of Brains where the cluster elects its master by authority state, and by every Brain elsewhere, so there a Brain that is down delays it.

## Machine types

By default, after checking capacity, rack spread and placement limits, an application that is not stateful goes to the smallest machine type that fits. Storage counts twice in that comparison. This leaves large and storage-rich machines to the stores. For a store, Prodigy favors a machine whose proportions of CPU, memory and storage suit the container. A cluster with a single machine type keeps its existing placement order.

Add an optional top-level object to a deployment plan to control which types it can use. For example, this application can run on either listed type and tries `type-b` first.

```json
{
  "machineTypes": {
    "allowed": ["type-a", "type-b"],
    "preferred": ["type-b"]
  }
}
```

- Use exact `machineSchemas[].schema` names. Each list accepts up to 16 distinct names of 1 to 256 bytes.
- Omit `allowed` or leave it empty to allow every machine, including untyped machines. A nonempty list excludes untyped machines and must name at least one known cluster type. It may also name future types.
- `preferred` ranks eligible types in order, before resource fit breaks ties. Unlisted types come last. With a nonempty `allowed` list, every preference must appear there. When renting, Prodigy tries the first preferred type that fits and has budget, then the existing comparison of machine count, unused capacity and type name.
- Nonempty lists require Brain version 82 or later. A change of the lists is a new release like any other: deploy it, and a rollout replaces the containers and moves those on a type that is no longer allowed. A store that updates in place keeps its members on allowed machines and restarts them one by one. It moves the others only with `moveConstructively`, and without it refuses the change. Before downgrading Prodigy to a release that does not read the lists, redeploy the application without them.

## Panels

An application can add pages to the Prodigy apps. Each one appears while the application is deployed and goes when it is destroyed.

```json
{
  "panels": [
    { "title": "Globe", "path": "/globe/" }
  ]
}
```

| Setting | Meaning |
| --- | --- |
| `panels[].title` | The page's name in the apps, 1 to 32 bytes |
| `panels[].path` | The page's first file, an absolute path. One that ends in `/` means its `index.html` by convention |

- A plan may declare up to eight panels with different paths. A task cannot have any.
- The page is HTML and WebAssembly, usually an Oxide app. The application's own containers serve its files and data through their Neuron, so it needs no port, domain or certificate.
- The application must answer `panelRequested` (`NeuronHub` or the C++ SDK). `prodigy/panel.files.h` serves the files from the container's image.
- The page reads its files and data by relative URL with `GET`. It can reach nothing else, and holds none of the device's keys.
- Every enrolled device may open a panel, as with application metrics.
- A plan with a panel is refused until every connected Brain runs a Prodigy version that reads it. Redeploy the application without it before downgrading Prodigy.

## Per-container sizes and child limits

Use JSON integers for these `config` fields. For each base size, choose one unit and specify the field only once. Mothership converts 1 GB to 1,024 MB. The ranges include both endpoints.

| Base size | MB field and range | GB field and range |
| --- | --- | --- |
| Memory | `memoryMB` 1–65,536 | `memoryGB` 1–64 |
| Storage | `storageMB` 0–1,048,576 | `storageGB` 0–1,024 |
| Filesystem | `filesystemMB` 1–1,024 | `filesystemGB` 1 |

Prodigy sets every container cgroup's `pids.max` to 4096. `config.maxPids` is removed, and Mothership rejects it as an unknown field.

For isolated children, set `config.isolatedChildMemoryMB` to 1–1,024 MB per child and `config.isolatedChildCgroups` to 1–64. Both fields default to zero. If either is zero, the other must also be zero.

For a single forked child that works in the background, such as writing a copy of the process’s state, set `config.backgroundChildMemoryPercent` to 1–50. The resulting share of the container's memory, rounded down to whole MB, must be at least 64 MB. The default of 0 disables the background cgroup.

- **Memory:** the child's `memory.max` is that share of `memoryMB`, its `memory.high` is seven eighths of that, and it has no swap. Both are rewritten whenever the container's memory changes in place. The share itself may change in place, but adding or removing the cgroup needs a new container.
- **CPU and processes:** the child holds one process and runs on `cpu.idle`, so it uses only CPU the main process leaves unused inside the container's grant.
- **Starting the child:** the container receives the cgroup as `backgroundChildCgroup` (-1 when absent) and starts the child into it with `CLONE_INTO_CGROUP`.
- **OOM kills:** an OOM kill there stops only the child. Neuron logs it as "background child OOM-killed" and counts it.
- **Metrics:** the child's working set and the container's peak usage while the child runs are separate metrics. Memory samples taken while the child is running stay out of memory scaling, unless it has run for longer than one 300-second scaler window.
- **Crash-backoff handoff:** before storage passes to a successor, Neuron kills whatever remains anywhere in the predecessor's slice (the background child or isolated children) and waits for the slice to empty.

## Nested Linux namespaces

A container's processes cannot create Linux namespaces of their own. Inside a new user namespace a process holds every capability, which exposes kernel interfaces that the container otherwise keeps from it. Earlier versions refused `unshare` and `setns` but not `clone`.

An application that sandboxes itself with namespaces, as Chromium does, needs `"allowNestedNamespaces": true` in its plan's `config`. The default is `false`.

| Call that asks for a new namespace | By default | With `allowNestedNamespaces` |
| --- | --- | --- |
| `clone` | `EPERM` | Allowed |
| `unshare` (any use of it) | `EPERM` | Allowed |
| `clone3` with `CLONE_NEWUSER` | `ENOSPC` | Allowed |
| `clone3` with other namespace flags only | `EPERM` | `EPERM` outside a user namespace of its own |
| `setns`, `mount` and the other denied calls | `EPERM` | `EPERM` |

- **What still works by default:** ordinary child processes, threads, and a background child started with `CLONE_INTO_CGROUP`.
- **What an affected application reports:** Chromium exits with "No usable sandbox!". Set `allowNestedNamespaces` rather than passing `--no-sandbox`. Set `config.runAsID` as well: Chromium refuses to run its sandbox as root, and Linux does not let a container's root map itself into a user namespace of its own. A sandbox that needs `mount`, such as Bubblewrap, does not work in a container either way.
- **Changing it:** the setting applies when a container's process starts. A new version may change it through an ordinary or an in-place update.
- **Updating Prodigy:** a container that keeps running while its Neuron is updated keeps the restrictions it started with. The new default reaches it at its next start, including a restart after a crash. The setting is accepted only once the whole cluster is updated, so redeploy an application that needs it right after the update. A container of it that starts on an updated machine before then cannot create its sandbox.
- **Versions:** a plan with the setting is refused until every connected Brain and Neuron runs a Prodigy version that reads it. An older master Brain refuses it as a capability that is not approved. Redeploy the application without the setting before downgrading Prodigy, because an older Neuron refuses to start its containers.

If the Neuron cannot apply the default to a container, the container does not start and its failure report names `max_user_namespaces`.

## Network access

`networkAccess` is `unrestricted` (the default) or `declaredOnly`. A `declaredOnly` container reaches only its declared pairings and whiteholes.

Prodigy forgets a `declaredOnly` container's TCP connection after 5 minutes without traffic. The side that opened the connection can resume it by sending; data the other side sends first is dropped. If a connection can stay quiet for that long, have the client send a TCP or application keepalive more often than every 5 minutes.

## Single holder per shard group

`stateful.writerMode` decides who other applications are paired with. There is no other plan key for it.

- **`allMasters`.** Every member is paired with every subscriber.
- **`localSingleWriter`** (the default when `writerMode` is omitted). Every member declares its shard group's `clients` role and gets its port at launch. Prodigy chooses one holder per shard group at random among healthy members, taking one that is runtime-ready and not held by recovery when there is one:
  - Only the holder is paired with subscribers of other applications.
  - Pairings with members of the same application (`siblings`, `seeding`, and any other subscriber of the same application) still reach every member.
- **Moves.** When the holder dies, fails health, is retired, replaced or drained, is updated in place, or loses its machine's control stream for about 5 s, Prodigy moves the role:
  1. It revokes every pairing between the old holder and other applications.
  2. It bumps the group's generation and persists it with the master authority.
  3. It pairs the new holder.

  After a vertical resize has changed the group's worker count, a durable record names the one member that has the role, and the role moves in the same way. Prodigy first persists that the old member has lost it, then persists the record with a healthy, runtime-ready member that is known to hold the data, and pairs that member last. The old member stays in the group; if it has to be replaced, its replacement starts only once nothing can still run it. While no other member can take the role, the group serves no clients, and the deployment report says why.
- **What members see.** Each member receives a `singleHolder` notice for its group's `clients` role with its own status and the generation (see the [SDK wire](../../sdk/WIRE.md)). A new member of a group that already has a generation receives it with its launch, before it reports readiness or health, so it can use the notice to repair its store.
- **Versions.** A successor must keep `allMasters` (or not) like every live version of its application.

`canariesMustLiveForMinutes` must be positive when `canaryCount` is positive. With no canaries it has no effect: omit it, state `0` (the default), or state any positive value.

Runtime paths, TCP Fast Open, capacity reservation, Btrfs quotas, and OS-update policy are documented in [Runtime](../runtime.md). Provider fields belong in the [cloud runbooks](../run-clusters/cloud.md), not generic cluster templates.
