# Mothership CLI reference

Run `mothership help` for the complete command list. The core lifecycle commands are:

```text
createCluster [json|-|@path]
clusterReport [target]
compareDeploymentPlan [target] [json|-|@path] [accepted Bitsery plan path]
deploy [target] [json|-|@path] [container blob] [--submit-only|--wait[=seconds]]
applicationReport [target] [application]
containerLogs [target] [application] [optional maximum bytes]
updateProdigy [target] [binary or bundle]
removeCluster [name|clusterUUID] [--brains-unreachable|--resume-after-dns-teardown]
growMachines [name|clusterUUID] [schema] [count]
retireMachineType [name|clusterUUID] [schema] [--check] [--wait=seconds]
retireMachineType [name|clusterUUID] [schema] --cancel
listMachinePurchases [name|clusterUUID] [--provisioning]
setClusterMachines [name|clusterUUID] [json|-|@path] [--wait=seconds|--now|--accept-data-loss]
setLocalClusterMembership [name|clusterUUID] [json|-|@path] [--wait=seconds|--now|--accept-data-loss]
confirmMachineGone [name|clusterUUID] [machineUUID] [optional remaining voting Brains]
deleteStatefulCopy [name|clusterUUID] [machineUUID] [containerUUID] [optional acceptLastCopy]
extractStatefulCopy [name|clusterUUID] [machineUUID] [containerUUID] [new file.tar]
removeTestClusterMachine [name|clusterUUID] [machineUUID] [--wait=seconds]
unfreezeProvisioning [name|clusterUUID]
resumeOSUpdates [name|clusterUUID]
addManagementEndpoint [name|clusterUUID] [json]
addDevice [name|clusterUUID] viewer|operator|admin [optional forwarders: address:port,...]
approveDevice [name|clusterUUID] [device] [code]
listDevices [name|clusterUUID]
rejectDevice [name|clusterUUID] [device]
revokeDevice [name|clusterUUID] [device]
listIssues [name|clusterUUID]
clusterLoad [name|clusterUUID]
applicationMetrics [name|clusterUUID] [application name or ID]
configureSecretStore [1Password vault] [1Password account]
attachSecretStore [1Password vault] [1Password account]
syncSecretStore [--replace cluster|clusterUUID|item]
restoreSecretStore [clusterUUID|item] [--replace]
```

`configureSecretStore` links a vault and copies this machine's records to it. `attachSecretStore` is for a new machine: it needs an existing vault, restores everything from it and says which clusters answer. An item is a key as these commands print it, such as `credential/main`. See [Security](../security.md#keep-keys-and-credentials-in-1password).

`--resume-restored` is the last argument of a command that continues an operation which another machine started: `recoverRemoteClusterRuntime`, `abortRemoteRuntimeRecoveryBeforeInstall`, `withdrawRemoteRuntimeRecovery`, `stageStatefulReseedReplacement`, `reseedStatefulStore`, `setLocalClusterMembership`, `setClusterMachines`, `confirmMachineGone` and `removeCluster`. Pass it only when the other machine no longer runs the operation.

Targets are `local`, a cluster name, or a cluster UUID where supported. JSON arguments accept inline content, `-` for standard input, or `@path`. Use `@file` in scripts to avoid shell quoting and preserve plan readability.

## Plan comparison and placement

`compareDeploymentPlan` compares a JSON plan with an accepted Bitsery plan and exits nonzero on a mismatch. It only looks up the application names in the plan and reserves nothing: a name that the cluster has not reserved yet is reported and the comparison fails. It does not check placement or compare container blobs.

Before sending the blob, `deploy` asks Brain to estimate capacity. If fewer than the requested base and surge instances fit in total, the command fails. The estimate uses an inflated base target, so machine and rack limits can still prevent placement at the requested size. This check runs after version assignment. There is no standalone placement preview.

A compressed container blob may be at most 256 MiB. It travels to the cluster in one Prodigy message frame, which is capped at 268435456 bytes (256 MiB) including the deployment plan sent with it. This is Prodigy's permanent artifact limit. `deploy` refuses a larger blob before reserving or transferring anything, naming the blob size and the limit.

## Deployment waits

- By default, `dev` and registered test clusters return on acceptance. Other targets wait for an outcome for up to 1,800 seconds after acceptance.
- `--submit-only` returns on acceptance for any target.
- `--wait` waits for an outcome for up to 1,800 seconds after acceptance. Use `--wait=<seconds>` for a limit of 1 to 86,400 seconds. A rejected deployment fails the command with Brain’s reason. A timeout reports the deployment ID and last progress. A timeout or an early stream closure fails the command without cancelling the deployment.

An already accepted duplicate can return `duplicate=1 ready=unverified` even with `--wait`. Check `applicationReport` for the current state.

## Data that members left behind

When a stateful container is replaced on another machine, its data stays on the first one until every member of the shard group is healthy and has the data. Prodigy then deletes it. `clusterReport` lists the data that is still there, under its machine:

```text
statefulCopy container=0x… application=Ledger deploymentID=… shardGroup=2 storageMB=512 since=2026-11-03T08:15:00Z state=kept reason="…"
```

Prodigy keeps it, and says why, when it can't be sure that the group has everything:

- the group isn't whole, or a version change, resize, move or growth is open;
- the group lost two of its three members at the same time, or started again with an empty store;
- the application was removed, or a fresh deployment took the place of the version that wrote the data;
- no Brain has a record of how the container ended, for example because Prodigy was older then.

`state=notListed` means that the machine is away or runs an older Prodigy, so only the Brains' record names the data.

`extractStatefulCopy` copies the data over SSH into one new tar on your computer that only you can read. It holds the exact Btrfs image files and the record that describes them, so keep it as safe as the data itself. The command needs the machine's root SSH access. It never replaces a file, and never changes the data on the machine. The file gets its name only after its length and SHA-256 match what the machine sent; until then, or after an interruption, there is no file with that name. Prodigy doesn't delete the data while an extract of it runs.

`deleteStatefulCopy` deletes the data before Prodigy does. It refuses data that a container uses. If Prodigy has a reason to keep it, this may be the last copy: the command then fails with that reason and asks for `acceptLastCopy`. The deletion can't be undone. A server whose storage failed may no longer be able to delete anything. There the command gives the data up, and the server with its disks goes once nothing else needs it, also while an extract still runs, so let that finish first. If the master changes before that, run the command again.

## Adding machines

Prodigy rents machines by itself when a deployment has no room. Raising a budget with `deltaMachineBudget` only allows it to rent more; it rents nothing. Use `growMachines` to have machines ready before anything needs them.

`growMachines prod vbm-8c-132gb-v2 7` makes the cluster own 7 machines of that type. The count is a total and includes Brains, adopted cloud machines, machines that run and machines on their way. Prodigy orders only what is missing, so repeating the command never orders twice, and it never removes a machine.

The command returns once the order is recorded, before the provider has delivered. Installing a bare metal server can take about an hour. Follow it with `listMachinePurchases`, which also shows an order that failed or could not be sent, and with `clusterReport`, which lists each machine that joined. The command orders nothing and names the reason when the type's budget is too small, when an earlier order for the type is still open or waits for your decision, when the cluster still has to replace a Brain, during a Prodigy update, and while a removal of the cluster holds all orders.

## Retiring a machine type

Run `retireMachineType prod small --check` to see whether the other approved types can take the work within their budgets. This prints the plan without changing the cluster. The command requires a remote cluster whose Brains support retirement. It refuses a type that includes a Brain. For provider-created machines only the capacity check is available. The cluster requires an odd Brain count and this command cannot safely replace a Brain or return a rented server. It also stops if the Brain cannot verify the current placement and capacity.

Omit `--check` to print the plan and mark the type. The mark prevents new purchases and placements on the type. The command uses `growMachines` for missing capacity and waits for replacements to become ready. It then empties one adopted worker at a time and checks the plan again before removing it. Clients of a moving app server may need to reconnect. An adopted machine leaves the cluster and stays at the provider.

If the plan changes, the command prints the new one before it orders machines by it. With many containers the search can end before it has compared every plan. The plan then says that fewer machines may be enough, and the command still follows it.

The default wait is 7200 seconds for the whole retirement. Set `--wait=seconds` to a value from 1 to 86400. Within that time the command also waits for a state that passes, such as a container that is still starting or a Brain that is away, and prints what it waits for. A timeout or interruption leaves the mark in place. Repeat the command to continue from the machines still present. To stop, interrupt the command and run `retireMachineType prod small --cancel`. This clears the mark. An outstanding drain lease can take up to a minute to expire. Cancellation leaves orders and completed removals intact. While a type is marked, the cluster refuses an update to an older release that cannot read the mark. Neither `--now` nor `--accept-data-loss` is available.

## Machines that left without a record

A retired machine loses its internal credentials, and a retired Brain its vote on credential changes. The cluster does this by itself as long as the retirement is on record. A cluster that ran an older version can have lost that record. The Brain log then names the machine and asks for `confirmMachineGone`.

Run it only when the machine will never return. Without the last argument the command changes nothing and reports how many voting Brains would remain. Repeat it with that number to confirm. The Brain refuses while the machine is still in the cluster, while it or another unlisted machine still tries to connect, while a Brain of the cluster is missing, and when the cluster can end the credentials by itself. Repeating a confirmed statement changes nothing. The command deletes no machine at the provider, with one exception: a retired server that is kept because it may hold the last copy of a database. For such a server the command gives up that data, needs no last argument, and lets the deletion go on. See [Servers that Prodigy keeps](../iaas-adapters.md#servers-that-prodigy-keeps).

### Machines removed from a cluster that lists its machines

A `deploymentMode: "local"` cluster runs on machines that you list in `machines` and that Mothership reaches over SSH, without a cloud provider. Set `architecture` if it is not the one of Mothership's machine.

A local cluster, and a remote one [without a cloud provider](../run-clusters/private-machines.md#a-cluster-without-a-cloud-provider), list their own machines. `setLocalClusterMembership` changes the list of the first, `setClusterMachines` that of the second. Both first [empty the machines that leave](#when-a-removal-is-refused). These commands and `removeCluster` wipe each machine that leaves over SSH. A machine that cannot be reached keeps the cluster's keys and state. The command then wipes the others, fails, and names what is left. Make the machine reachable and repeat the command.

If the current master runs on a machine that leaves, it first hands its role to a Brain that stays, and Mothership repeats the request there for up to a minute. The command fails and changes nothing if no Brain would stay, or if fewer than a majority of the ones that stay are healthy. Add a Brain with a separate command first, or wait until they are healthy, then repeat the command.

If the machine will never return, run `confirmMachineGone <cluster> <machineUUID>` and repeat the command. This is your statement that the machine is gone; a failed connection never counts as one. Nothing was wiped on that machine, so it must not be started or adopted again before you wipe it. A cluster record is removed only when each of its machines was wiped or confirmed gone.

Give each machine its own SSH host key. Mothership follows a machine to a new address by that key, and cannot always do so for copies of one disk image. If an entry in `machines` can then be more than one member, the command changes nothing and names them. Add the `uuid` of the one that you mean, or run `clusterReport` first, which records the current addresses. `removeCluster` names every member that it cannot tell from its copy.

If the cluster has a DNS provider, the first `removeCluster` already removed its DNS records. Repeat it with the cluster UUID and `--resume-after-dns-teardown`.

### The machine that runs Mothership

It is never part of a cluster, not for development either. Prodigy runs there only inside an isolated test cluster. A `local` cluster of other machines is accepted. `createCluster` refuses `includeLocalMachine: true`, and `createCluster`, `setLocalClusterMembership` and `setClusterMachines` refuse an entry in `machines` whose SSH address leads back to this machine. List the cluster's machines in `machines`.

Mothership checks local addresses first. On a local address with a port other than 22, which may forward to a virtual machine, it refuses a host key found in this machine's `/etc/ssh`. Before installing or accepting the cluster key, Mothership also checks the machine reached over SSH, even behind address translation. On Linux it refuses a match of both the boot ID and `/etc/machine-id`. On macOS it compares the boot session UUID alone. If either side cannot supply a complete identity, only the earlier address check applies.

A cluster that an older version created can include that machine. It keeps working, and Mothership warns about it. For such a cluster, `setLocalClusterMembership` requires `includeLocalMachine`: `true` keeps the machine and `false` removes it.

Mothership can move to another machine with its vault. `removeCluster` then leaves the new machine alone, changes nothing, and names the member that still has the cluster's keys and data. Run `removeCluster` on that member. If it will never return, run `confirmMachineGone <cluster> <machineUUID>` and repeat `removeCluster`.

### Machines removed from a test cluster

`removeTestClusterMachine` takes one machine out of a running virtual-datacenter cluster (`deploymentMode: "test"`) and refuses every other cluster. By default it requests removal immediately. Add `--wait=<seconds>` (1 to 86,400) to move work off the machine first. If the cluster cannot empty the machine or the wait expires, Mothership leaves it in the cluster. Neither `--now` nor `--accept-data-loss` is accepted.

Removal follows the same hand-over and refusal rules as for a local cluster. Once the cluster no longer lists the machine, Mothership ends that fake machine, deletes its disks, and stores the new machine and Brain counts. The other machines keep their numbers. Repeat an interrupted command with the same UUID to finish it.

The command also refuses the machine that a public ingress binding routes to, a cluster with an SSH spare, and one whose virtual datacenter was started by a Mothership without this command.

After a removal, `repairTestClusterTransport` repairs the remaining machines at their original numbers. It still fails if an expected machine is missing. Both `sealUpgradeQualification` and `recoverTestClusterBundle` require every machine the virtual datacenter started with. Qualify an upgrade on a cluster that has kept all its machines.

### When a removal is refused

`setClusterMachines` and `setLocalClusterMembership` remove a machine only when nothing runs on it any more, or when it is out of service. They wait up to 1800 seconds for that. If the time is over, they remove nothing and name what still runs there.

| Option | Effect |
| --- | --- |
| `--wait=<seconds>` | Waits up to this long, at most 86400 seconds. |
| `--now` | Does not wait. What runs on the machine stops with it and starts elsewhere if there is room. |
| `--accept-data-loss` | As `--now`, and also removes machines that the next rule protects. |

In every cluster, the Brain also refuses a removal after which a shard group of a stateful application would keep no healthy majority of its copies, because writes that it confirmed could be lost. The refusal names the application and the shard group. Before this rule, `setLocalClusterMembership` removed such a machine without a question.

- One dead machine of three is no obstacle. The two other copies are a majority, so the removal goes ahead without an option.
- If a shard group has already lost its majority to dead machines, repair one of them if you can. If they will never return, their copies are lost anyway: repeat the command with `--accept-data-loss`. Then use [`confirmMachineGone`](#machines-removed-from-a-cluster-that-lists-its-machines) for each machine that cannot be wiped.

A cluster whose master runs a version older than 79 does none of this. The command says so and removes the machine at once.

## Fleet commands

```text
createFleet [public IPv6 /40] [shared IPv4 prefix]
addFleetCluster [cluster] [--hold] [--path-mtu bytes]
serveFleetCluster [cluster]
drainFleetCluster [cluster] [--force]
removeFleetCluster [cluster] [--force] [--now]
setFleetClusterPathMTU [cluster] [bytes]
setFleetSharedIPv4 [prefix|none]
fleetStatus
deploy fleet [json|-|@path] [path to container blob] [--submit-only|--wait[=seconds]] [--discard-data]
upsertApiCredentialSet fleet [json|-|@path]
upsertTlsVaultFactory fleet [json|-|@path]
applicationReport fleet [application name]
withdrawFleetApplication [application name] [--discard-data]
fleetBudgets
```

See [join clusters into a fleet](../run-clusters/fleet.md) and [deploy an application to several clusters](../run-clusters/fleet-applications.md). In a cluster of a fleet, `reserveApplicationID` gives an application the same ID as in every other cluster.

Two commands are for clusters in `test` mode that run on one host:

```text
connectTestClusters [fleet IPv6 /40] [cluster]...
configureTestClusterInternet [cluster] '{"up":true,"delayMs":0,"lossPermille":0,"preference":100}'
```

See [try a fleet on one host](../run-clusters/fleet.md#try-a-fleet-on-one-host).

## Other commands

Additional commands manage provider credentials, machine schemas, budgets, application ID reservations, routable subnets, DNS bindings, TLS vault factories, and API credentials. `credentialExpiryNotifications` lists API credentials near expiry and credentials that containers report failing; see [Security](../security.md#notices-for-the-administrator). Follow the task pages before invoking those operations.

For a geographic fleet, use `registerPublicIPv6FleetPool <canonical-ipv6-/40>`
at bootstrap. Use `queryPublicIPv6FleetPool` to read the pool or pass a
cluster name or UUID to see its derived /48. The normal `createCluster`
operation assigns new sites. See [geographic fleets](../run-clusters/cloud.md#geographic-fleets).
