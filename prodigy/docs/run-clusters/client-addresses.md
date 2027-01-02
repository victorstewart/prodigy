# Client addresses of a fleet

Every cluster of a fleet can answer clients at the same addresses. Each cluster
announces them over BGP while it is fit to serve, so a client reaches the
nearest one, and reaches another when that one stops. No cluster owns a
shared address, and none waits for another before it serves.

A cluster announces two kinds of prefixes:

| Prefix | Announced while |
| --- | --- |
| Its own `/48` slice of the fleet's `/40` | A machine can unwrap what other clusters send to it |
| The shared slice (tag 0), and the shared IPv4 prefix if the fleet has one | The cluster decides to serve clients |

## Give an application a shared address

Set `fleetAddress` in place of `source` and `routablePrefixUUID`, and deploy
the application to every cluster:

```json
{
  "wormholes": [
    {
      "name": "api",
      "fleetAddress": "ipv6",
      "externalPort": 443,
      "containerPort": 8443,
      "layer4": "TCP"
    }
  ]
}
```

`"ipv4"` asks for an address in the shared IPv4 prefix. The address follows from
the application ID, which is the same everywhere, so every cluster arrives at
the same one. Two applications can meet in the small IPv4 prefix. The second
deployment is then refused until its plan names a free one in
`externalAddress`.

**IPv4 and IPv6 together.** Many networks still have only one of the two. For
clients of both, declare two wormholes with the same `containerPort` and
`layer4`, one with `"fleetAddress": "ipv6"` and one with `"ipv4"`, each with a
`name` of its own. They can carry the same `dns` name: it then gets an AAAA and
an A record. The application listens on the port in both families. Two QUIC
wormholes of one port get the same connection ID keys, so a client keeps its
connection when it changes from one family to the other.

**Several addresses.** An application that needs more than one shared address,
for example for two names that both use port 443, adds `fleetAddressIndex`:

```json
{
  "wormholes": [
    {
      "name": "app",
      "fleetAddress": "ipv6",
      "externalPort": 443,
      "containerPort": 8443,
      "layer4": "TCP"
    },
    {
      "name": "web",
      "fleetAddress": "ipv6",
      "fleetAddressIndex": 1,
      "externalPort": 443,
      "containerPort": 8444,
      "layer4": "TCP"
    }
  ]
}
```

The index is a number from 0 to 15, and 0 when it is left out. Each index is
another address of the application, the same in every cluster. Wormholes with
the same family and index share one address, so TCP and UDP on port 443 of one
name take the same index. Give each wormhole its own `dns` name as usual. In the
IPv6 slice no index of an application meets an address of another one. In a
small IPv4 prefix they can meet, and the second deployment is refused as above.
An IPv4 prefix with fewer than 16 usable addresses refuses the indexes it has no
room for. `fleetAddressIndex` needs `fleetAddress`, and excludes
`externalAddress`.

A plan with a shared address that does not go to every cluster is refused:
clients would reach clusters that do not have the application.

## Give each cluster its own address

A provider can keep announcing a shared address even when it drops every
packet. Give clients a second name and let them try each of its IPv6
addresses until a cluster answers. First update every cluster as described
in [Update the clusters](fleet.md#update-the-clusters). Then add a wormhole
like this one to the plan.

```json
{
  "name": "direct",
  "fleetAddress": "cluster",
  "externalPort": 443,
  "containerPort": 8446,
  "layer4": "TCP",
  "dns": { "zone": "example.com", "name": "direct.example.com", "ttl": 60 }
}
```

Each cluster that runs the application gets a different address. For example,
application 42 at index 0 in the slice `2001:db8:7::/48` gets
`2001:db8:7:ffff:0:1:0:2a`. You can set `fleetAddressIndex` from 0 to 15.
Leave out `externalAddress`. If the application also has a shared IPv6
wormhole for the same protocol, use a different container port. A connection
to a cluster's own address stays there, even over QUIC.

Use one DNS name for all these addresses. Choose a fresh name if another
kind of address already has an AAAA record there. Each serving cluster with
BGP enabled adds its own AAAA value, even if it has withdrawn the shared
prefix. It removes its value when it drains or disables BGP. Each cluster
checks its value again every hour in case two updates crossed.

A cluster that is out of reach keeps its value. When you remove the cluster
from the fleet, the others clean up its value using their own records. Remove
the cluster before retiring the application, name or index. Otherwise a stale
address can remain in DNS. No other cluster inherits it.

## DNS, certificates and QUIC for shared addresses

**DNS.** `dns` works as with any registered prefix. All clusters write the same
record. A cluster that stops running the application leaves the record to the
others, and the last one removes it. While a cluster is out of reach the record
stays, because that cluster may still serve it. A cluster that has left the
fleet never removes a record.

**Certificates.** Each cluster obtains its own certificate for the same names
through DNS-01, and clusters renew at different times. Certificate authorities
limit how many certificates they issue for one set of names in a week, so a
fleet of many clusters may have to wait for its last ones.

**QUIC.** A phone that changes networks may reach another cluster at the same
address. That cluster forwards the connection to the one that holds it, so the
phone stays connected. For this, all clusters use the same connection ID keys
for a shared address. They exchange them over the fleet link, only with clusters
that run the application, and each derives the next key by itself on the same
schedule. So they still rotate to the same key while they cannot reach each
other. A cluster that joins takes the keys in use. If an application was first
deployed while two clusters could not reach each other, the keys of the cluster
that started first win when they meet, and the clients of the other one
reconnect once.

## When a cluster serves

A cluster decides alone. It announces the shared prefixes when all of this
holds:

- The fleet lists it as serving. A joining or draining cluster does not.
- A machine of it can announce over BGP.
- An application answers here at a shared address.
- All of those applications are healthy and each store they use has a serving
  majority in every shard group that may hold data. The applications that
  other clusters serve are here too, and no cluster in reach still holds
  writes for this one. A loss of a store majority for less than 15 seconds
  moves no clients. Nor does the first rollout of a store, but a cluster that
  does not serve yet waits until that store has its majorities.

When the last condition fails, the cluster leaves clients to another one, but
only if that one is in reach, ready and announcing. Otherwise it serves with
what it has. A returning cluster waits 30 seconds before it takes clients back,
and longer after each withdrawal within an hour, up to 10 minutes. It does not
wait when nobody else serves.

A new master Brain changes nothing until it has heard from the other clusters
or has tried them, so a failover inside a cluster moves no clients.

A machine withdraws the shared prefixes about three seconds before it replaces
its Prodigy process, and when an operating system update starts. It keeps
forwarding meanwhile. The cluster's own slice stays announced, since no other
cluster can take its packets.

The status of a cluster says whether it announces both prefixes, and why it
does or does not take clients.

## Machines you own

Machines without a cloud provider need to be told about the routers of their
site. One `bgp` object in the cluster's creation request serves all of them:

```json
{
  "bgp": {
    "enabled": true,
    "peers": [
      { "peerASN": 64512, "peerAddress": "10.0.0.1" },
      { "peerASN": 64512, "peerAddress": "fd00:10::1" }
    ]
  }
}
```

Leave out `sourceAddress`, `nextHop4` and `nextHop6`: each machine then uses
the address from which it reaches that router, and follows it when it changes.
The site's router has to accept a session from every machine. A prefix is
announced only with a next hop of its own family, so IPv6 needs an IPv6 peer.
If a machine reaches two routers of one family from different addresses, give
the next hop explicitly.

## A site without its own BGP sessions

- **Through a relay.** Run the relay as a BGP peer of the site: a tunnel to it,
  and a router on it that accepts the site's announcements and passes them on.
  List it under `bgp` when you create the cluster, like any upstream. The site
  then announces and withdraws like every other one, and nothing on the relay
  has to know which cluster serves.
- **Through the cloud provider.** Where the provider announces the site's slice
  itself, or a relay does so permanently, other clusters reach the site, and
  its applications run and replicate. Such a cluster never takes clients at the
  shared addresses, because it could not withdraw them when it fails. Use it
  for copies, or add a relay that speaks BGP.

## The shared prefixes in the registry

Prodigy adds the shared prefixes to each cluster by itself. They appear with
usage `fleetShared` and cannot be registered or removed by hand. If a cluster
had one of them registered before it joined, that registration becomes the
shared one and addresses in use stay as they are. Another registered prefix
that overlaps a shared one keeps it out of that cluster; unregister the other
prefix.

Prodigy also registers `fleet-own-ipv6` with usage `fleetOwn` in each cluster.
This `/96` lies inside the cluster's last `/64`. The cluster already announces
its `/48`, so it sends no separate announcement for the `/96`. An overlapping
operator prefix can stay registered. Only `"fleetAddress": "cluster"` allocates
addresses from this entry. You cannot register or remove it by hand.

When a cluster leaves the fleet, its machines stop announcing the shared
prefixes at once. The entries go when the last address in them is released.
