# Remove a cluster

Set `CLUSTER_NAME` to a real stored cluster name or UUID, then remove it through Mothership:

```bash
CLUSTER_NAME=example-test
mothership removeCluster "$CLUSTER_NAME"
```

For test clusters, Mothership owns removal of provider-created processes, namespaces, links, mounts, cgroups, and storage. The test launcher preserves required evidence under `.run/` and then stops the selected Apple Container on macOS or returns to the Linux boundary owner. Do not repair or remove virtual-datacenter state directly.

For a remote cluster, `mothership listMachinePurchases "$CLUSTER_NAME" --provisioning` reads current schema budgets, usage, pending retirements, machines waiting to join and whether purchases are frozen. Omit `--provisioning` to inspect unresolved purchases.

If a provider tag sweep could delete an adopted machine, Mothership freezes purchases and records the exact provider IDs to remove. An unknown purchase outcome stops removal before any machine is wiped. Check the purchase against the provider before resolving it. A cluster registered without a provider cannot buy machines and is not frozen. Mothership names every machine that is in its registry but missing from the cluster's report. It does not destroy those, so check them with the provider.

Mothership requests an unfreeze if preparation fails. If it could not confirm the unfreeze, or was stopped before the removal record was committed, `--provisioning` prints `frozen=1`. Either retry `removeCluster`, or keep the cluster and reopen purchases:

```bash
mothership unfreezeProvisioning "$CLUSTER_NAME"
```

Once the removal record is committed, provisioning stays frozen even if a later step fails, and `unfreezeProvisioning` refuses. Retry `removeCluster` with the same registry. It can finish from the recorded IDs even if the remaining Brains have lost quorum. Use the same retry if the command reports an uncertain checkpoint.

For other remote clusters, Mothership first reads the live topology to prove that its registry names every adopted machine. It then commits the removal record so a retry can still sweep the provider tag after the Brains stop. If no Brain answers before that point, removal changes nothing and fails. If creation already recorded its seed machine, `--brains-unreachable` below can destroy that machine by its recorded ID.

### Creation stopped during the first purchase

Before requesting its first machine, Mothership records an open purchase under the cluster UUID. If creation stops before it records the machine, run `removeCluster` normally. No Brain has started. Mothership sweeps the provider for machines tagged with that exact UUID, excluding adopted machine IDs. It reports how many it destroyed. It skips DNS and elastic address cleanup.

If the provider cannot list machines or the sweeps find none, the purchase may still be in progress. Mothership keeps the record and blocks another creation under that name. Check the UUID tag at the provider. Retry removal if a machine appears. Only when you accept responsibility for any remaining charges, run `mothership removeCluster "$CLUSTER_UUID" --brains-unreachable`. This repeats the sweep and warns before discarding an unresolved record. A failed machine deletion always keeps the record, even with the flag.

Mothership tags an adopted machine only after its registry records that machine's provider ID.

### Elastic addresses

Before it removes anything, Mothership reads the elastic addresses that the cluster registered. If it cannot read them, removal fails and removes nothing. Addresses that Prodigy allocated are released after the machines are gone. If a release fails, removal fails and names the address, so retry `removeCluster`.

An address that you had already reserved, and only registered with the cluster, stays reserved. The provider may keep billing for it. Mothership prints a warning with its name, provider and allocation. Release it at the provider if nothing else uses it.

## The Brains cannot answer

The freeze needs a master and every current Brain, and a tag sweep needs one Brain to report the live topology. If the freeze is refused, the answer names the Brain that is missing. An unfreeze needs only a majority. If they cannot be restored, use the exact cluster UUID:

```bash
mothership removeCluster "$CLUSTER_UUID" --brains-unreachable
```

Except for an open first purchase, Mothership still asks the Brains first. If they do not answer, Mothership stops Prodigy on every machine it can reach, wipes the adopted machines and destroys exactly the created machines in its registry. Every adopted machine must be reachable over SSH, because a Brain left running there could buy more machines. Removal fails before wiping anything otherwise. It never sweeps the tag. Machines that a Brain bought after the registry's last update may remain, and so may elastic addresses, the provider network and the cluster's DNS records. The command prints these warnings. Search the provider for resources tagged with the cluster UUID. If every machine listed there is disposable, `mothership destroyProviderClusterMachines` sweeps the tag. It destroys every tagged machine except adopted machines of a cluster that is still registered.

To finish a removal whose DNS teardown completed before it was interrupted, use `--resume-after-dns-teardown` with the exact cluster UUID. If no Brain answers because they were already wiped, it finishes from the registry in the same way and prints the same machine warning.

## After removal

Cloud cleanup requires the provider runbook's residual-resource checks after `removeCluster`. The cluster is not considered clean merely because the command returned; follow the runbook for disks, addresses, templates, NICs, and provider-specific resources.
