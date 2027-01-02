# Run on private or existing cloud machines

Use a `deploymentMode: "remote"` cluster to adopt machines that already exist. This is separate from the disposable `deploymentMode: "test"` cluster: the test path creates its own virtual datacenter and never adopts a local host or a remote machine. For machines without a cloud provider, use `deploymentMode: "local"` and list them in `machines`; its [membership commands](../reference/cli.md#machines-removed-from-a-cluster-that-lists-its-machines) differ. Prodigy never runs directly on the machine that runs Mothership; there it runs only inside an isolated test cluster.

The canonical inventory shape is the checked-in [adopted AWS machine template](../../dev/tests/manual/aws/create_cluster.remote.machines.aws.template.json). Its `machines[]` entry is the provider-neutral part of the remote inventory: it records whether the machine is a Brain, its SSH endpoint, its private and public addresses, and its ownership mode. The AWS-specific `cloud` object identifies the existing provider machine. Use the matching [AWS manual flow](../../dev/tests/manual/aws/README.md) for the current managed and adopted AWS prerequisites.

For every adopted machine, Mothership requires:

- `source: "adopted"` and an SSH address. If `ssh.address` is omitted, the first listed private address is used, then the first public address.
- An SSH user, and an operator private-key path that this machine already accepts, either per machine or through `bootstrapSshUser` and `bootstrapSshPrivateKeyPath`. Mothership uses the operator key once, only to install the cluster's own generated bootstrap key, and does not store it; every later connection uses the cluster key. Remote bootstrap currently requires the `root` user.
- `ssh.hostPublicKeyOpenSSH`, pinned for that exact machine. Add it to the checked-in template before use; current source validation rejects an adopted machine without it.
- Accurate `addresses.private` and/or `addresses.public` entries when they are the cluster's reachable addresses. Each entry supplies `address`, `cidr`, and `gateway`.

A cloud-backed adopted machine additionally needs its provider `cloud` identity, and its cluster a `provider`, a provider credential and a target `architecture`. A cluster whose machines all belong to you needs no provider at all.

## A cluster without a cloud provider

Leave out `provider` and `providerCredentialName`, and list every machine by its SSH address with `"backing": "owned"` and `"lifetime": "owned"`:

```json
{
  "name": "homelab",
  "deploymentMode": "remote",
  "architecture": "x86_64",
  "nBrains": 3,
  "controls": [{ "kind": "unixSocket", "path": "/run/prodigy/control.sock" }],
  "bootstrapSshUser": "root",
  "bootstrapSshPrivateKeyPath": "/root/.ssh/homelab_operator",
  "remoteProdigyPath": "/root/prodigy",
  "machines": [
    {
      "source": "adopted", "backing": "owned", "kind": "bareMetal", "lifetime": "owned", "isBrain": true,
      "ssh": { "address": "10.0.0.11", "hostPublicKeyOpenSSH": "ssh-ed25519 REPLACE_WITH_HOST_KEY_11" },
      "addresses": { "private": [{ "address": "10.0.0.11", "cidr": 24, "gateway": "10.0.0.1" }] },
      "ownership": { "mode": "wholeMachine" }
    },
    {
      "source": "adopted", "backing": "owned", "kind": "bareMetal", "lifetime": "owned", "isBrain": true,
      "ssh": { "address": "10.0.0.12", "hostPublicKeyOpenSSH": "ssh-ed25519 REPLACE_WITH_HOST_KEY_12" },
      "addresses": { "private": [{ "address": "10.0.0.12", "cidr": 24, "gateway": "10.0.0.1" }] },
      "ownership": { "mode": "wholeMachine" }
    },
    {
      "source": "adopted", "backing": "owned", "kind": "bareMetal", "lifetime": "owned", "isBrain": true,
      "ssh": { "address": "10.0.0.13", "hostPublicKeyOpenSSH": "ssh-ed25519 REPLACE_WITH_HOST_KEY_13" },
      "addresses": { "private": [{ "address": "10.0.0.13", "cidr": 24, "gateway": "10.0.0.1" }] },
      "ownership": { "mode": "wholeMachine" }
    }
  ],
  "bgp": { "enabled": true, "peers": [{ "peerASN": 64512, "peerAddress": "10.0.0.1" }] }
}
```

- `ssh-keyscan -t ed25519 <address>` prints a machine's host key. Compare it with the key on the machine itself (`/etc/ssh/ssh_host_ed25519_key.pub`) before you use it.
- `bgp` is optional. It announces the cluster's addresses to your own router; see [machines you own](client-addresses.md#machines-you-own). `providerManagedBGP` is refused, because no provider is there to manage it.
- DNS and certificates have a provider and a credential of their own. Set `dnsProvider`, `dnsProviderCredentialName` and `acme` as in any other cluster; see [DNS providers](../dns-providers.md).
- Such a cluster refuses `machineSchemas`, `providerScope`, `providerCredentialName` and `propagateProviderCredentialToProdigy`, since each of them only concerns buying machines. Its environment is `owned`.
- With `nBrains` 1, the only Brain cannot tell a dead machine from its own lost network by itself. It gives a silent machine up while it hears another one, or after its gateway answered for five minutes all the same. When it hears nobody, it keeps every machine, and every [single writer](../reference/configuration.md) on them, and waits. A Brain that restarts meanwhile also starts nothing new until such a machine is back or you remove it. Three Brains have none of these limits.
- It is a full member of a [fleet](fleet.md): it joins, serves, holds copies and leaves like a cluster in a cloud.

### When it runs out of room

Prodigy never calls a cloud provider for such a cluster. If an application needs more room than the listed machines have, what runs goes on running, the rest waits, and `applicationReport` and `listIssues` say so:

```text
No ready machine has room, and this cluster has no provider to buy machines from. Add a machine that you own with setClusterMachines. additionalMachines>=1 ...
```

Add a machine and the waiting work starts there by itself. `additionalMachines` is a lower bound: how many you need depends on their size. Commands about buying, such as `upsertMachineSchemas` and `deltaMachineBudget`, are refused with the same reason.

### Add and remove machines

`setClusterMachines` takes the complete new list of machines. What is new joins, what is missing leaves, and the rest stays as it is:

```bash
mothership setClusterMachines homelab @machines.json
```

```json
{
  "machines": [ "every machine that the cluster should have, as in the creation request" ],
  "nBrains": 3,
  "bootstrapSshPrivateKeyPath": "/root/.ssh/homelab_operator"
}
```

- The operator key is only needed when a machine is new. Mothership uses it once, to install the cluster's own key.
- `nBrains` is optional and keeps its value when left out.
- A machine that leaves is stopped and wiped over SSH. If it cannot be reached, the command wipes the others, fails and names it. Make it reachable and repeat the command, or state that it will never return with [`confirmMachineGone`](../reference/cli.md#machines-removed-from-a-cluster-that-lists-its-machines).
- A machine that leaves is emptied first. New machines in the same list join before that, so they can take the work. Then the cluster places nothing new on the machine that leaves, moves its containers, and removes it when nothing runs on it. A database gives up one copy at a time, and only while its other copies are healthy.
- The command waits up to 30 minutes for this, or as long as `--wait=<seconds>` says, and prints what it waits for. If the machine is not empty by then, nothing is removed and the machine takes work again.
- With three machines and a database that keeps three copies, no other machine has room for the third copy. Use `--now` to remove the machine without waiting: the database runs on its two other copies until another machine joins. A Brain that replaces another one also needs no option. The new machine joins in the same step in which the old one leaves, and what could not move starts there again.
- The cluster refuses a removal that would leave a database without a healthy majority of its copies, also with `--now`. See [when a removal is refused](../reference/cli.md#when-a-removal-is-refused) for machines that are already dead.

## Before you create a cluster

The template is a source-backed starting point, not an externally validated private-machine runbook. Fill its `REPLACE_*` values, pin every SSH host key, and review the provider-specific prerequisites before creating a remote cluster. Mothership then owns installation, bootstrap, configuration, deployment, reporting, and removal; do not use the local disposable test launcher to install or mutate the adopted hosts.

## When a machine gets another address

A lease can end, and a new router can hand every machine another address. The cluster follows this by itself, also when the machines swap addresses or move to another subnet:

- A Brain at a new address proves its credential to the other Brains and rejoins them. If the others moved too, the Brains find each other at the link-local IPv6 addresses of their network interfaces.
- The machine's Neuron reports its new addresses. The master records them for the whole cluster and sends every machine the new routes for container traffic. The cluster can only follow an address that it saw on the machine. So if a machine moved to another subnet while an older Prodigy version ran the cluster, remove it from the cluster, wipe it, and add it again at its new address. `confirmMachineGone` settles the removal if Mothership cannot reach the old address.
- Mothership takes the new addresses from the cluster, also for the machines you declared. It knows a declared machine by its pinned SSH host key. If no Brain answers at its recorded address, Mothership tries the link-local addresses too.

Every cluster created by this version can do this. In a cluster that an older version created with the `tls` internal transport, the default then, the Brains cannot find each other again if most of them move at once.

It also works only between machines on one network, without a router in between. Prodigy refuses a Brain that calls from an unrecorded address on another network, because the recorded address is what keeps a removed Brain out. So if you move a machine to another network, remove it from the cluster and add it again there. Machines with a public SSH address, machines behind a forwarded SSH port, and machines of a cloud provider are not looked for at link-local addresses.

Give two machines different SSH host keys. A machine that was cloned from another one with its host key cannot be told apart from it. When such a machine moves, Mothership refuses to change the membership until you declare the address that the cluster has recorded. When you remove such a machine, wipe it by hand and run `confirmMachineGone`, because Mothership could otherwise wipe the other one.
