# IaaS adapters

IaaS adapters connect Prodigy's machine-control model to provider APIs.

Adapters can be written for any cloud or infrastructure API that can create machines, attach metadata or identity, report machine state, and destroy capacity.

Prodigy ships adapters for:

```text
AWS
GCP
Azure
Vultr
```

## What adapters provide

Adapters provide the provider-facing machinery needed to translate Prodigy cluster intent into infrastructure actions:

- provider machine offers and pricing metadata;
- credential and scope handling;
- instance creation and deletion;
- bootstrap metadata and identity attachment;
- provider-native tags, labels, or resource grouping;
- image and machine-type selection;
- cleanup of instances, disks, IPs, templates, NICs, VPCs, and related artifacts where applicable;
- provider-specific error normalization;
- failure reporting or annotation when the provider supports it.

## What adapters require

A provider adapter generally requires:

- a provider scope, such as region, zone, project, subscription, account, or resource group;
- credentials with enough permission to create and remove requested capacity;
- a machine image or image family;
- a machine schema describing desired capacity and budget;
- bootstrap access sufficient for the initial Prodigy install;
- enough provider metadata to tag, discover, and clean up resources from a run.

## What offer prices include

`mothership surveyProviderMachineOffers`, `recommendClusterForApplications` and `estimateClusterHourlyCost` price compute, storage and internet traffic. For every provider they leave out what it charges for a public IPv4 address. AWS bills each one by the hour, whether it is in use or idle: add its [current rate](https://aws.amazon.com/vpc/pricing/) for every machine and elastic address that has one.

## Responsibility boundary

Adapters are responsible for translating Prodigy's desired machine state into provider-specific API calls.

Adapters are not responsible for:

- application logic;
- workload health semantics;
- SDK or wire protocol behavior;
- database membership correctness;
- deciding when an application is ready to serve.

Those concerns live in the Prodigy runtime, the workload protocol, and the application itself.

## Provider implementation notes

AWS uses a strict bootstrap/runtime split. Local `mothership` may use an `awsCli` provider credential to create the seed capacity, but created AWS brains must run with an EC2 instance profile so they can later create and destroy machines through IMDS credentials. Configure exactly one runtime profile on the cluster:

```json
{
  "aws": {
    "instanceProfileName": "prodigy-controller-profile"
  }
}
```

The bootstrap AWS identity must be able to describe EC2 state, create/update/delete launch templates, create/terminate instances, create/open the bootstrap security group, read the instance profile, and pass its role to EC2:

```text
ec2:Describe*
ec2:RunInstances
ec2:TerminateInstances
ec2:CreateLaunchTemplate
ec2:CreateLaunchTemplateVersion
ec2:ModifyLaunchTemplate
ec2:DeleteLaunchTemplate
ec2:CreateSecurityGroup
ec2:AuthorizeSecurityGroupIngress
iam:GetInstanceProfile
iam:PassRole
```

Remote AWS `createCluster` runs a provider preflight before persisting the cluster record. The preflight resolves the configured profile, describes the EC2 placement/template state, and uses EC2 `DryRun=true` checks for the mutating actions so missing permission or missing profile failures are reported before Prodigy creates resources. After required discovery succeeds, failed dry-run actions are aggregated into one error instead of reported one at a time.

GCP uses a strict bootstrap/runtime split. Local `mothership` uses a bootstrap auth profile for Compute Engine API calls, while created GCE machines run with an attached user-managed service account. The running GCP brain uses metadata-server tokens; bootstrap GCP tokens must not be persisted into cluster state or copied into first-boot JSON.

Supported GCP bootstrap profile modes:

- `staticMaterial` for an explicit bearer token escape hatch;
- `gcloud`, resolved through `gcloud auth print-access-token`;
- `gcloudImpersonation`, resolved through `gcloud auth print-access-token --impersonate-service-account=...`;
- `externalAccountFile`, resolved through `gcloud auth application-default print-access-token` with `GOOGLE_APPLICATION_CREDENTIALS` pointing at the external-account JSON.

Remote GCP clusters stay schema-driven. `providerCredentialName` names the local bootstrap profile; `gcp.serviceAccountEmail` is required for managed remote GCP schemas with positive budget; `gcp.network` defaults to `global/networks/default`; and `propagateProviderCredentialToProdigy` must remain `false` for the normal attached-service-account path. Managed remote GCP capacity uses Prodigy-managed Compute Engine instance templates, with per-machine create-time overrides for machine type, image, boot disk size, brain label/metadata, and merged startup script.

Remote GCP `createCluster` runs a provider preflight before persisting the cluster record. It uses Resource Manager `projects.testIamPermissions` for the required Compute project permissions, IAM `serviceAccounts.testIamPermissions` for `iam.serviceAccounts.actAs` on `gcp.serviceAccountEmail`, and reports every missing permission returned by those APIs in one error.

Azure also uses a strict bootstrap/runtime split. Local `mothership` uses an Azure CLI or token bootstrap credential, while created machines run with the cluster-scoped user-assigned managed identity declared by `azure.managedIdentityResourceID` or `azure.managedIdentityName`.

Remote Azure `createCluster` runs a provider preflight before persisting the cluster record. It validates the declared managed identity resource ID, parses the VM image reference, calls the ARM resource-group permissions API, honors `notActions`, and reports every missing ARM action needed for VM, NIC, public IP, virtual network, managed identity, resource group, SKU, and role-assignment operations.

Vultr uses the shared runtime boot path. Mothership uploads first-boot state with `--boot-json-path`; the node reloads from local TidesDB state; provider credential material lives in replicated runtime state when the Vultr control path needs it.

Vultr auto-provisioning supports `vm` and `bareMetal`. Created machines use a managed private VPC per region with description `prodigy-managed-vpc-<region>` and explicit `/20` headroom. Both kinds are attached to it when they are created, so mixed deployments share one private network.

### Vultr bare metal

A bare metal server is installed from its firmware up, and Prodigy treats it as a slower machine:

- Creation may take 60 minutes, against 10 for a cloud server, and 20 more when the server needs the restart described next. When that time ends, Prodigy deletes the server and repeats a refused delete. If it cannot confirm the deletion, the error names the server ID, because the server may still exist and be billed.
- Vultr configures the private network at the server's first boot. When an installed server lists no VPC, Prodigy attaches it and restarts the server once, because a later attachment only takes effect at the next boot. Installation stops with a clear error when the server does not have its private address.
- A server that stops answering gets 10 minutes to return by itself. Prodigy then asks Vultr to restart it, and gives the restart 20 minutes. While Vultr refuses the request, Prodigy repeats it, but the 20 minutes do not start again. Only then is the server declared failed and replaced. A server that has just connected again gets a few more minutes to report. The knobs are the `PRODIGY_BRAIN_BARE_METAL_*` values in `prodigy/brain/timing.knobs.h`.
- During that time, stateless containers move to other machines, and databases serve from their other members. The members on the lost server stay assigned to it and are not rebuilt elsewhere. This also holds when the lost server was the master: the new master does not wait for it.
- `removeCluster` leaves the cluster tag on an adopted bare metal server. Remove that tag at Vultr before you run `destroyProviderClusterMachines` for the same cluster, because that command deletes every server that carries it.
- Prodigy does not reimage a bare metal server for an OS update. The update must run on the server itself.
- The drives belong to the server and wear out. Vultr promises neither new drives nor a replacement for worn ones, and doesn't tell their model beforehand. See [Disk wear](run-clusters/inspect-and-update.md#disk-wear).

On a server that Prodigy created, all the disk space that the system does not need becomes one LVM volume group, `prodigy`. Every empty disk of at least 32 GiB joins it, and so does the rest of the system's disk. Together they need at least 64 GiB. The group holds two volumes:

| Volume | File system | Mounted at | Size |
|---|---|---|---|
| `data` | XFS | `/mnt/prodigy-data` | the rest, for container storage |
| `containers` | Btrfs | `/containers` | a tenth, 32 to 128 GiB, for container images |

- `data` is striped across all of its disks in units of 256 KiB, so databases get the size and the speed of all disks together. Disks of different sizes work too: their extra space continues in narrower stripes.
- With NVMe disks and slower SSDs in one server, `data` uses only the NVMe disks, and images go to the slower ones. A rotating disk is used only when there is nothing else.
- Prodigy asks Vultr for `mdisk_mode: none`. The system then fills the first disk, and ext4 cannot shrink while it is in use. So on the first start, before SSH answers, the server restarts once and shrinks its system to 48 GiB on the way (`prodigy/iaas/bare.metal.user.data.h`). It skips this when the system is not alone at the end of an ext4 disk of at least 112 GiB, holds 24 GiB or more, or sits on a slower disk than the databases. Whatever fails leaves the system as it was. The result is in `/var/lib/prodigy-system-disk`, and installation then joins the other disks only.
- Installation never uses a disk that has partitions, a file system, or a mount, and it stops with a message when it finds less than 64 GiB. A server whose `/containers` is already on Btrfs keeps its layout.
- There is no mirror. The failure of any disk takes the whole server out of service, and the more disks a server has, the likelier that is. A replicated database has copies on other machines: give it at least three. The hardware inventory still lists each physical disk by itself.

Prodigy handles a failed disk in two ways. When a disk is missing at boot, the volumes do not start. The server boots, but Prodigy does not, so the server is replaced like a lost one. When storage fails while the server runs, its Neuron notices it within about 30 seconds: it checks `/containers` and each data mount every 10 seconds, and reports three I/O errors in a row, or a file system that became read-only. Slow, hanging, or full storage never counts. The master then retires the server, but only while every database shard group on it, and the Brains, keep a healthy majority without it, and only one server at a time. It also waits while the server has [data that a former member left behind](reference/cli.md#data-that-members-left-behind) and that may be the last copy. That wait ends by itself once a majority of the data's shard group is healthy on other servers. In the cases where Prodigy can't know that the group has everything, you decide, because the server's disks go with it: save the data with `extractStatefulCopy` if you need it, then give it up with `deleteStatefulCopy`. If the failed storage can't be listed in full within 10 minutes, Prodigy goes by what the server could list and by its own records. Until then the server stays, and `mothership listIssues` names the failure and what it waits for. A master whose own storage fails first hands its role to another Brain, and a cluster with one Brain never retires that machine.

Prodigy never formats a disk of an adopted server. Prepare `/containers` and the data mount there yourself; see [Container storage](runtime.md#container-storage).

### Servers that Prodigy keeps

Deleting a server at Vultr deletes its disks. So on every provider, Prodigy keeps a server that it has retired while a database shard group of that server has no healthy member anywhere, because the server may hold the last copy. A new master does not know what the server hosted, and keeps it while any database shard group lacks a healthy member. The database's application report names the server and the shard group. While the server is kept, Prodigy does not replace it as a Brain by itself.

The provider still bills for the server, so it counts against its machine type's budget until deletion. `growMachines` excludes it from the number of machines you asked to own. If the budget has no room for a replacement, raise it with `deltaMachineBudget` and retry the request.

Prodigy deletes the server once the shard group has a healthy member again. If the data is lost or not needed, run `confirmMachineGone <cluster> <machineUUID>` with the UUID from the report. Prodigy then deletes the server and its disks. Do the same when you already deleted the server at the provider, because Prodigy does not notice that by itself. If the master changes before the deletion, run the command again.

### Vultr BGP

Vultr BGP fetches the customer ASN and MD5 secret through `GET https://api.vultr.com/v2/account/bgp`, then establishes one IPv4 and one IPv6 session with TTL `2`, from the server's own public addresses, which are also the next hops. The peer depends on the kind of server, which the Neuron reads from the hardware vendor in `/sys/class/dmi/id/sys_vendor`:

| Server | Peer ASN | IPv4 peer | IPv6 peer |
|---|---|---|---|
| Cloud server (vendor `Vultr`) | AS64515 | `169.254.169.254` | `2001:19f0:ffff::1` |
| Bare metal (any other vendor) | AS20473 | `169.254.1.1` | `2001:19f0:ffff::1` |

A bare metal server that was created before BGP was enabled on the account needs one restart from Vultr. If the account request fails or the account has no BGP yet, the Neuron asks again at least once a minute until it succeeds, and logs only when the answer changes. The runtime currently fails closed unless the account ASN is AS35870 and a global public IPv6 address is present; it does not substitute the private VPC address or gateway for a public IPv4 BGP source or next hop. MD5 keys must not be logged and should be zeroized after socket option application.

## Provider-specific docs

| Provider | Runbook |
|---|---|
| AWS | [`runbooks/aws.3brain.cheap.md`](runbooks/aws.3brain.cheap.md) |
| Azure | [`runbooks/azure.3brain.cheap.md`](runbooks/azure.3brain.cheap.md) |
| GCP | [`runbooks/gcp.3brain.cheap.md`](runbooks/gcp.3brain.cheap.md) |
| Vultr | [`runbooks/vultr.3brain.cheap.md`](runbooks/vultr.3brain.cheap.md) |
