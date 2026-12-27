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

Vultr auto-provisioning supports `vm` and `bareMetal`. Created machines use a managed private VPC per region with description `prodigy-managed-vpc-<region>` and explicit `/20` headroom. Mixed VM and bare-metal private deployments must attach both sides to that managed VPC.

Vultr Cloud Compute BGP fetches the customer ASN and MD5 secret through `GET https://api.vultr.com/v2/account/bgp`, then establishes the IPv6 session to AS64515 at `2001:19f0:ffff::1` with TTL `2` and the instance's public IPv6 address as its source and next hop. If the account request fails or the account has no BGP yet, the Neuron asks again at least once a minute until it succeeds, and logs only when the answer changes. The runtime currently fails closed unless the account ASN is AS35870 and a global public IPv6 address is present; it does not substitute the private VPC address or gateway for a public IPv4 BGP source or next hop. MD5 keys must not be logged and should be zeroized after socket option application.

## Provider-specific docs

| Provider | Runbook |
|---|---|
| AWS | [`runbooks/aws.3brain.cheap.md`](runbooks/aws.3brain.cheap.md) |
| Azure | [`runbooks/azure.3brain.cheap.md`](runbooks/azure.3brain.cheap.md) |
| GCP | [`runbooks/gcp.3brain.cheap.md`](runbooks/gcp.3brain.cheap.md) |
| Vultr | [`runbooks/vultr.3brain.cheap.md`](runbooks/vultr.3brain.cheap.md) |
