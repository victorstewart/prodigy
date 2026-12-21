# Remove a cluster

Set `CLUSTER_NAME` to a real stored cluster name or UUID, then remove it through Mothership:

```bash
CLUSTER_NAME=example-test
mothership removeCluster "$CLUSTER_NAME"
```

For test clusters, Mothership owns removal of provider-created processes, namespaces, links, mounts, cgroups, and storage. The test launcher preserves required evidence under `.run/` and then stops the selected Apple Container on macOS or returns to the Linux boundary owner. Do not repair or remove virtual-datacenter state directly.

For a remote cluster, `mothership listMachinePurchases "$CLUSTER_NAME" --provisioning` reads current schema budgets, usage and pending retirements from Brain. Omit `--provisioning` to inspect unresolved purchases.

If a provider tag sweep could delete an adopted machine, Mothership freezes purchases and records the exact provider IDs to remove. An unknown purchase outcome stops removal before any machine is wiped. Check the purchase against the provider before resolving it. Mothership requests an unfreeze if preparation fails.

Once the removal record is committed, provisioning stays frozen even if a later step fails. Retry `removeCluster` with the same registry. It can finish from the recorded IDs even if the remaining Brains have lost quorum. Use the same retry if the command reports an uncertain checkpoint or an unconfirmed unfreeze.

Cloud cleanup requires the provider runbook's residual-resource checks after `removeCluster`. The cluster is not considered clean merely because the command returned; follow the runbook for disks, addresses, templates, NICs, and provider-specific resources.
