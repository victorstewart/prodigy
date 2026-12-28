# Deploy an application to several clusters

In a [fleet](fleet.md), one command deploys an application to every cluster, to clusters that you name, or to any number of them. Each cluster gets the same release, image and credentials, and runs it on its own machines within its own budget.

Mothership signs the release and hands it to the clusters that it can reach. From then on the clusters pass it to each other, so it spreads and recovers without Mothership.

## Choose the clusters

Add a `fleet` section to the deployment plan:

```json
{
  "fleet": {
    "clusters": "every",
    "replicate": true,
    "historyPercent": 25
  }
}
```

`clusters` takes one of these:

- `"every"` is every cluster of the fleet. A cluster that joins later gets the application by itself.
- `["home", "amsterdam"]` is these clusters, by name.
- `{"count": 2}` is any two clusters. Mothership picks clusters with room and stays with them. When one of them leaves the fleet, the next Mothership command picks another.

`replicate` is for stateful applications. Each shard group then connects to the shard groups with the same number in the other clusters, and they copy each other's writes. Without it, each cluster has data of its own.

`historyPercent` is how much of its storage a store uses to keep writes for a cluster that is away, from 1 to 75. The default is 25. Past it, that cluster takes a fresh copy when it returns. A store that cannot merge a copy into its own data, because it keeps sums, may keep more history for some clusters. Such a store says so in its own documentation.

A shared wormhole with `"fleetAddress": "ipv6"` or `"fleetAddress": "ipv4"` leads each client to any one of the clusters, so the application must run in `"every"` cluster. With `"fleetAddress": "cluster"`, each selected cluster gets [its own IPv6 address](client-addresses.md#give-each-cluster-its-own-address). An application with only these addresses can run in a subset of the fleet.

A plan without a `fleet` section belongs to one cluster. Deploy it with that cluster's name, as before.

## Deploy

```bash
mothership deploy fleet @plan.json app.container.zst
```

Mothership first asks every cluster that it can reach whether it has room, the budget and the credentials the plan needs. If one of them refuses, nothing changes anywhere.

The clusters then take turns. Those that take no clients go first. The next one starts when the release is healthy in the one before it. If it becomes unhealthy, it starts in no other cluster. Correct it and deploy again.

A cluster that is away doesn't hold up the others. They pass over it after a minute, and it gets the current release by itself when it returns. A cluster that can be reached but doesn't finish is passed over after 30 minutes.

`--submit-only` returns once a cluster has the release, and `--wait=<seconds>` limits how long the command watches. The rollout goes on either way. If you interrupt the command, repeat it: the same release is never deployed twice.

A version number belongs to one cluster. The fleet counts releases with a generation, which the reports show.

The number of instances in the plan is per cluster, and each cluster scales on its own. Only the shard groups of a replicated store grow together, because every cluster holds the same data. A cluster that is away doesn't hold that up. One that can be reached and has no budget left does.

## Credentials and TLS

Give credentials and the authority that issues certificates to the fleet instead of to a cluster:

```bash
mothership upsertApiCredentialSet fleet @credentials.json
mothership upsertTlsVaultFactory fleet @authority.json
```

Every cluster that runs the application gets the same material with the same generation, and no other cluster gets any. Run the command again to rotate. A cluster that is away gets the new material when it returns. Keep the previous generation valid until `applicationReport fleet` shows that every cluster has the new one.

A cluster refuses to change on its own what belongs to the fleet. The one exception is importing a new certificate authority with `dropOldAuthority`, which ends trust in a stolen one at once. Do it in every cluster, then give the same authority to the fleet.

## See what runs where

```bash
mothership applicationReport fleet
mothership applicationReport fleet Store
mothership fleetBudgets
```

The report has one line for each cluster, with the state of the release there and the reason if it is refused or unhealthy. Clusters report for each other, so one that can be reached is enough.

`fleetBudgets` lists the machine budgets of all clusters. They are never added up or shared.

## Leave a cluster, or stop everywhere

To take an application out of a cluster, deploy it with a `fleet` section that no longer includes the cluster. That cluster stops it last. One of the others must run the release first, and for a replicated store it must also have the last writes. The cluster that leaves then takes no new clients, stops the application and forgets its credentials.

A store whose data is in no other cluster can't leave a cluster. Deploy it with `replicate` first, or give the data up with `--discard-data`.

To stop an application in every cluster:

```bash
mothership withdrawFleetApplication Store
```

For a stateful application this deletes its data everywhere, so the command also needs `--discard-data`. A cluster that is away stops the application when it returns.

## When something waits

- **`refused`**: the cluster can't take the release, for example because it has no room. The line gives the reason. The cluster tries again by itself and holds up no other.
- **`unhealthy`**: the release failed there. Deploy a corrected one.
- **`waiting`**: it is another cluster's turn, and the line says whose.
- **`stopping`**: the application is leaving the cluster. It can't come back until it has stopped. If a machine that runs it is missing, this waits for the machine or for its replacement.
- **Mothership says that no cluster has the image yet**: the cluster that received it was lost before it could pass it on. Repeat the deployment.

The certificate authority of an application stays stored in a cluster that the application has left.
