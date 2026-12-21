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

If the cluster can be swept but no Brain reports its live topology, a cluster with adopted machines is not swept. Mothership destroys only the created machines in its registry and prints that machines a Brain bought, and the provider network, may remain. It tags an adopted machine only after its registry records that machine's provider ID.

## The Brains cannot answer

The freeze needs a master and every current Brain. If they cannot be restored, use the exact cluster UUID:

```bash
mothership removeCluster "$CLUSTER_UUID" --brains-unreachable
```

Mothership still tries the freeze first. If it fails, Mothership stops Prodigy on every machine it can reach, wipes the adopted machines and destroys exactly the created machines in its registry. Every adopted machine must be reachable over SSH, because a Brain left running there could buy more machines. Removal fails before wiping anything otherwise. It never sweeps a tag that an adopted machine may carry. Machines that a Brain bought after the registry's last update may remain, and so may the cluster's DNS records. The command prints both warnings. Search the provider for machines tagged with the cluster UUID.

To finish a removal whose DNS teardown completed before it was interrupted, use `--resume-after-dns-teardown` with the exact cluster UUID. If no Brain answers because they were already wiped, it finishes from the registry in the same way and prints the same machine warning.

## After removal

Cloud cleanup requires the provider runbook's residual-resource checks after `removeCluster`. The cluster is not considered clean merely because the command returned; follow the runbook for disks, addresses, templates, NICs, and provider-specific resources.
