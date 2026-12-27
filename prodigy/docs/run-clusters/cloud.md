# Run in the cloud

Cloud clusters are created through Mothership provider adapters. Each adapter needs a provider scope, credentials, a machine image, a machine schema, and bootstrap access. Mothership owns provider lifecycle and cleanup; workload containers do not receive provider authority by default.

Choose the provider-specific runbook:

- [AWS](../runbooks/aws.3brain.cheap.md)
- [Azure](../runbooks/azure.3brain.cheap.md)
- [GCP](../runbooks/gcp.3brain.cheap.md)
- [Vultr](../runbooks/vultr.3brain.cheap.md)

Runbooks cover prerequisite permissions, create operations, health checks, cleanup, and residual-resource verification. See [IaaS adapters](../iaas-adapters.md) for responsibility boundaries and [Security](../security.md) for credentials and bootstrap identity.

## Before you create a cluster

Link a vault with `mothership configureSecretStore <vault>`. Mothership's cluster
keys and credentials otherwise exist only on the machine that runs it. If you
lose that machine, you may lose control of your clusters and their data.
Mothership warns until a vault is linked. See
[Security](../security.md#keep-keys-and-credentials-in-1password).

## Geographic fleets

Use the same durable Mothership registry for every site. At fleet bootstrap,
run `mothership registerPublicIPv6FleetPool <aggregate>` once with the
canonical public IPv6 /40. A covering ROA with maximum length 48 lets a
fleet originate its site /48s under one ASN.

On `createCluster`, Mothership allocates the cluster's unique datacenter
tag. The byte immediately following the /40 holds that tag and forms the
site's /48. For a BGP-enabled cluster, Mothership automatically adds that
exact prefix to its origin policy. Registering the pool also reconciles
existing sites. Reuse the registry and cluster identity on redeployment to
preserve the tag.

Read the tag, slice, BGP enablement, and origin authorization with
`mothership queryPublicIPv6FleetPool <cluster-name-or-uuid>`. A development
site can hold a slice with BGP disabled. For production delivery, verify
the site's active BGP registration, upstream acceptance, and reachability
of its gateway before serving public traffic from the site.

To let the clusters reach each other's containers and share data, see
[join clusters into a fleet](fleet.md).
