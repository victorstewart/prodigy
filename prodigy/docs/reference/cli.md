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
syncSecretStore [--replace cluster|clusterUUID|credential/name|fleet/UUID]
restoreSecretStore [clusterUUID|credential/name|fleet/UUID] [--replace]
```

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

## Adding machines

Prodigy rents machines by itself when a deployment has no room. Raising a budget with `deltaMachineBudget` only allows it to rent more; it rents nothing. Use `growMachines` to have machines ready before anything needs them.

`growMachines prod vbm-8c-132gb-v2 7` makes the cluster own 7 machines of that type. The count is a total and includes Brains, adopted cloud machines, machines that run and machines on their way. Prodigy orders only what is missing, so repeating the command never orders twice, and it never removes a machine.

The command returns once the order is recorded, before the provider has delivered. Installing a bare metal server can take about an hour. Follow it with `listMachinePurchases`, which also shows an order that failed or could not be sent, and with `clusterReport`, which lists each machine that joined. The command orders nothing and names the reason when the type's budget is too small, when an earlier order for the type is still open or waits for your decision, when the cluster still has to replace a Brain, during a Prodigy update, and while a removal of the cluster holds all orders.

## Retiring a machine type

Run `retireMachineType prod small --check` to see whether the other approved types can take the work within their budgets. This prints the plan without changing the cluster. The command requires a remote cluster whose Brains support retirement. It refuses a type that includes a Brain. For provider-created machines only the capacity check is available. The cluster requires an odd Brain count and this command cannot safely replace a Brain or return a rented server. It also stops if the Brain cannot verify the current placement and capacity.

Omit `--check` to print the plan and mark the type. The mark prevents new purchases and placements on the type. The command uses `growMachines` for missing capacity and waits for replacements to become ready. It then empties one adopted worker at a time and checks the plan again before removing it. Clients of a moving app server may need to reconnect. An adopted machine leaves the cluster and stays at the provider.

The default wait is 7200 seconds for the whole retirement. Set `--wait=seconds` to a value from 1 to 86400. A timeout or interruption leaves the mark in place. Repeat the command to continue from the machines still present. To stop, interrupt the command and run `retireMachineType prod small --cancel`. This clears the mark. An outstanding drain lease can take up to a minute to expire. Cancellation leaves orders and completed removals intact. Neither `--now` nor `--accept-data-loss` is available.

## Machines that left without a record

A retired machine loses its internal credentials, and a retired Brain its vote on credential changes. The cluster does this by itself as long as the retirement is on record. A cluster that ran an older version can have lost that record. The Brain log then names the machine and asks for `confirmMachineGone`.

Run it only when the machine will never return. Without the last argument the command changes nothing and reports how many voting Brains would remain. Repeat it with that number to confirm. The Brain refuses while the machine is still in the cluster, while it or another unlisted machine still tries to connect, while a Brain of the cluster is missing, and when the cluster can end the credentials by itself. Repeating a confirmed statement changes nothing. The command deletes no machine at the provider, with one exception: a retired server that is kept because it may hold the last copy of a database. For such a server the command gives up that data, needs no last argument, and lets the deletion go on. See [Servers that Prodigy keeps](../iaas-adapters.md#servers-that-prodigy-keeps).

### Machines removed from a cluster that lists its machines

A local cluster, and a remote one [without a cloud provider](../run-clusters/private-machines.md#a-cluster-without-a-cloud-provider), list their own machines. `setLocalClusterMembership` changes the list of the first, `setClusterMachines` that of the second. Both first [empty the machines that leave](#when-a-removal-is-refused). These commands and `removeCluster` wipe each machine that leaves over SSH. A machine that cannot be reached keeps the cluster's keys and state. The command then wipes the others, fails, and names what is left. Make the machine reachable and repeat the command.

If the current master runs on a machine that leaves, it first hands its role to a Brain that stays, and Mothership repeats the request there for up to a minute. The command fails and changes nothing if no Brain would stay, or if fewer than a majority of the ones that stay are healthy. Add a Brain with a separate command first, or wait until they are healthy, then repeat the command.

If the machine will never return, run `confirmMachineGone <cluster> <machineUUID>` and repeat the command. This is your statement that the machine is gone; a failed connection never counts as one. Nothing was wiped on that machine, so it must not be started or adopted again before you wipe it. A cluster record is removed only when each of its machines was wiped or confirmed gone.

If the cluster has a DNS provider, the first `removeCluster` already removed its DNS records. Repeat it with the cluster UUID and `--resume-after-dns-teardown`.

In a local cluster, `includeLocalMachine` cannot add the machine that runs Mothership to an existing cluster. List that machine in `machines`, with an SSH address that the cluster's Brains can reach.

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
