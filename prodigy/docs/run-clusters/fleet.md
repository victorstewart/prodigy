# Join clusters into a fleet

A fleet is a set of independent clusters, in any mix of clouds, data centers and machines you own, that can reach each other's containers. Each cluster keeps its own machines, Brains and budget. No cluster is in charge of another, and a cluster that is missing holds up none of the others.

All clusters share one public IPv6 `/40`. Each has a datacenter tag from 1 to 255, and the byte after the `/40` holds it, so each cluster has its own `/48`, its slice. Mothership signs the list of clusters, the roster, and every cluster accepts only a roster with that signature.

## Before you start

- Give each cluster a route to its `/48`: a BGP session, or a prefix that your router sends to it. See [geographic fleets](cloud.md#geographic-fleets).
- Run a version of Prodigy that supports fleets, 79 or newer, in every cluster. It brings new packet programs, and a cluster with public applications updates in place only [between versions with the same ones](upgrade-and-relocation.md#serial-upgrade-release-gate). Move such a cluster by creating a new one with this version and restoring its data there. From then on a new cluster takes over from an old one by joining its fleet.
- Keep the last `/64` of each slice free. Prodigy reserves it for the cluster's gateway, the link between clusters and a `/96` for [applications with a separate IPv6 address in each cluster](client-addresses.md#give-each-cluster-its-own-address). `addFleetCluster` refuses a cluster that already uses an address there, and names what uses it.
- Set up [1Password copies](../security.md#keep-keys-and-credentials-in-1password) and [rehearse the restore](../security.md#rehearse-the-restore). Without the key that signs the roster, the clusters go on as they are, but nobody can add or remove one again.

## Create the fleet and add clusters

```bash
mothership createFleet 2602:fac0::/40
mothership addFleetCluster home
mothership addFleetCluster amsterdam
mothership fleetStatus
```

A cluster joins with the tag it already has, and its containers go on running. It first copies the data of the applications that it shares with the others. When it has caught up, it starts to take clients at the fleet's shared addresses by itself. With `--hold` it waits until you run `serveFleetCluster`.

An application has the same ID in every cluster of a fleet. If a joining cluster uses an ID or a name differently, `addFleetCluster` lists each conflict and changes nothing. Prodigy never renumbers an application, because its ID is part of its service names and stored data.

If the path to a cluster carries smaller packets than usual, give its size in bytes with `--path-mtu`, or later with `setFleetClusterPathMTU`.

If the fleet also has a shared IPv4 prefix, pass it to `createFleet` as the second argument or set it with `setFleetSharedIPv4`.

## Move clients away from a cluster

```bash
mothership drainFleetCluster home
mothership serveFleetCluster home
```

A draining cluster stops taking clients at the shared addresses and goes on copying data. Clients that are already connected over QUIC stay with it until its application closes their connections, which it should do within 30 seconds of being told that its cluster is draining. `serveFleetCluster` takes it back. The last cluster that takes clients is drained only with `--force`.

## Remove a cluster

```bash
mothership removeFleetCluster home
```

A cluster that is up is drained first. It leaves once the others have all the writes it held half a minute after it stopped taking clients. That takes at least a minute. Clients may go on writing in the other clusters. You can interrupt the command: the next Mothership command goes on with the removal, and so does the same command.

A cluster that is gone leaves without waiting. Mothership takes a cluster for gone when it cannot reach it and no other cluster that it can reach has heard from it for a minute. If you know better, `--now` removes the cluster without looking at it. Writes that the others do not have yet are then lost to them.

The tag of a removed cluster is never given to another. The cluster itself goes on running on its own. To destroy it, [remove it](remove-cluster.md) after it has left the fleet.

## Clusters that are away

Every change to the fleet is stored first and then sent to each cluster. `clustersNotTold` counts those that have not confirmed it. Later Mothership commands try them again, and a cluster that comes back also gets the change from the others, so you do not have to do anything.

## Update the clusters

Each cluster is [updated](inspect-and-update.md) on its own, one after another. Meanwhile they run different versions, and that works between a release and the one before it. A release that changes what clusters send each other comes in two steps: the first only learns to read the new form, and the next one writes it. So don't skip a release, and install the next one only when every cluster runs this one. Update a cluster that was away in the same order when it returns.

Use a new setting in the plan of a fleet application only when every cluster runs a Prodigy that knows it. A cluster with an older one can't read the release and stays on the one before. The clusters whose turn comes after it wait for it, up to 30 minutes for each such release. Mothership's check before the deployment doesn't notice this.

## Try a fleet on one host

Test clusters can form a fleet too. Create each with `"bgp": {"enabled": true}` and without the fake IPv4 boundary, connect them, then use the fleet commands as above:

```bash
mothership connectTestClusters 2602:fac0::/40 one two three
mothership createFleet 2602:fac0::/40
mothership addFleetCluster one
```

Each cluster then has a border router that speaks BGP with its machines, and a simulated internet between the routers. The routers accept only prefixes that a provider would: a cluster's own slice and the shared prefixes. Machines of different clusters reach each other only through it.

`configureTestClusterInternet` changes one cluster's connection:

- `up` set to `false` cuts it, and the internet drops its routes.
- `delayMs` is added to each round trip, up to 10000.
- `lossPermille` is the share of packets lost each way. At 1000 the connection looks up and carries nothing.
- `preference` picks the cluster that gets clients when several announce the shared prefix. The lowest wins.

A field that you leave out returns to its default. `removeCluster` takes the cluster off the simulated internet as well.

The fleet qualification runs three clusters this way and records what it saw. A fleet of one cluster gets two more, its store grows in all of them, a master and a whole site fail, and the first cluster is moved away from and removed. Clients write all the while, and at the end every copy has to hold every write that a client was told is kept:

```bash
prodigy/dev/tests/prodigy_dev_test_cluster.sh /path/to/prodigy --runtime-qualification=fleet
```

`PRODIGY_DEV_FLEET_LAST_PHASE` ends it earlier: `home`, `join`, `growth`, `master`, `site` or `move`.
