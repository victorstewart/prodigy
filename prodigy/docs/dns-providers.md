# DNS Providers

Cluster DNS is for wormholes that should be reachable by a stable name instead
of only by a claimed routable IP. When enabled, Prodigy treats the DNS record as
an owned routable resource next to the claimed address: deployments cannot claim
the same DNS identity unless they are the same lineage upgrade, and record
creation/removal is staged with the address lease.

## Enable DNS For A Cluster

Create or reference one provider credential, then select exactly one DNS
provider on the cluster. `dnsProvider` is a cluster-creation choice like the
infrastructure `provider`; it cannot be changed after the cluster exists. Rotate
secrets by updating/replacing the referenced provider credential, not by moving
the cluster to a different DNS provider.

```json
{
  "name": "prod-dns",
  "provider": "cloudflare",
  "mode": "staticMaterial",
  "material": "cloudflare-api-token",
  "allowPropagateToProdigy": true
}
```

```json
{
  "name": "prod",
  "deploymentMode": "remote",
  "provider": "vultr",
  "providerCredentialName": "prod-vultr",
  "dnsProvider": "cloudflare",
  "dnsProviderCredentialName": "prod-dns",
  "acmeAccountName": "letsencrypt-ops"
}
```

Inline creation uses the same credential shape:

```json
{
  "name": "prod",
  "dnsProvider": "route53",
  "dnsProviderCredentialOverride": {
    "provider": "route53",
    "mode": "staticMaterial",
    "material": "AKIA...:secret[:session-token]",
    "allowPropagateToProdigy": true,
    "metadata": {
      "region": "us-east-1"
    }
  }
}
```

DNS credentials use the existing Mothership provider credential registry:
`createProviderCredential`, `pullProviderCredential`,
`pullProviderCredentials`, and `removeProviderCredential`.

## ACME Accounts

`acmeAccountName` enables master-brain-managed Let's Encrypt public TLS for
DNS-backed wormholes. It names an ACME account that Mothership holds durably in
its own registry, so the contact address never appears in cluster requests,
deployment plans, or repositories. Register the account once per Mothership:

```sh
mothership createACMEAccount '{"name":"letsencrypt-ops","accountEmail":"ops@example.com","termsAgreed":true}'
```

`accountEmail` must be `local@domain` with a dotted DNS name (and may not
start with `-`), and
`termsAgreed` must be `true` (acceptance of the Let's Encrypt subscriber
agreement). Rerunning `createACMEAccount` with the identical contact succeeds;
a different contact for an existing name is rejected. Then reference the
account from every cluster that should obtain certificates, either in
`createCluster` (above) or once on an existing cluster:

```sh
mothership enableClusterDNSACME prod '{"dnsProvider":"cloudflare","dnsProviderCredentialName":"prod-dns","acmeAccountName":"letsencrypt-ops"}'
```

ACME requires cluster DNS. Mothership resolves the name into the cluster's
stored ACME configuration (adding the managed Certbot install, path, and
version) and remembers which account it came from. From there Prodigy owns the
certificate lifetime: issuance, distribution, and renewal.

To change the contact for every cluster using the account:

```sh
mothership updateACMEAccount '{"name":"letsencrypt-ops","accountEmail":"security@example.com","termsAgreed":true}'
```

`updateACMEAccount` stores the new contact, updates each referencing cluster
record, and pushes the configuration to that cluster's Brains through the
normal Mothership configure. It prints one line per cluster with
`configured=1` or `configured=0 failure=...` and exits nonzero if any cluster
could not be configured; it is idempotent, so rerun it once an unreachable
cluster is back. When the master Brain applies a changed contact and Certbot
already has a registered account in the cluster's isolated config directory,
it runs `certbot update_account --email <new> --non-interactive --quiet` with the same
config/work/log directories (adding `--test-cert` for a staging account),
retrying with backoff and logging failures; later `certonly` runs pass the new
`--email`. The Brain records a digest of the contact it last applied beside
Certbot's config (`prodigy-acme-contact-<production|staging>.sha256`), so an
account registered before that record existed is re-registered once with the
current contact. Mothership never registers or updates an account without the
operator's contact. The cluster's ACME account reference itself cannot be
changed.

Accounts live in their own Mothership store beside the cluster registry
(`~/.prodigy/mothership/acme_accounts`, or `$PRODIGY_MOTHERSHIP_TIDESDB_PATH/acme_accounts`),
created owner-only and kept inline like the other Mothership stores;
`mothership repairRegistryStore` covers it.

`pullACMEAccount <name>` and `pullACMEAccounts` show stored accounts
(including the contact; this output stays on the operator host), and
`removeACMEAccount <name>` deletes an account that no cluster references.

Clusters created before named accounts used an inline `"acme":
{"accountEmail": ..., "termsAgreed": true}` object. That form is still
accepted so existing clusters and records remain valid, but it cannot be
combined with `acmeAccountName`, and its contact is immutable: a cluster with
an inline contact keeps it for its lifetime.

Certbot runs under Prodigy's control. The generated certonly command uses
isolated cluster config/work/log directories, `--no-directory-hooks`, and these
manual DNS-01 hooks:

- `/usr/lib/prodigy/acme-present-dns-01`
- `/usr/lib/prodigy/acme-cleanup-dns-01`
- `/usr/lib/prodigy/acme-import-lineage`

The installed hook wrappers exec `mothership acme-present-dns-01`,
`mothership acme-cleanup-dns-01`, and `mothership acme-import-lineage`.
Remote bootstrap does not trust a host `certbot`. For ACME-enabled clusters,
the Prodigy bundle carries `prodigy.certbot-5.6.0.wheelhouse.tar.zst`; bootstrap
creates `/opt/prodigy/certbot`, installs `certbot==5.6.0` from that wheelhouse,
verifies the version, and the Brain runs `/opt/prodigy/certbot/bin/certbot`.
The same bundle carries `mothership`; the Brain passes its absolute path as
`PRODIGY_MOTHERSHIP` for hook execution. Prodigy passes the cluster socket,
cert name, application ID, deployment ID, and wormhole name in environment
variables; Certbot supplies
`CERTBOT_IDENTIFIER`, `CERTBOT_VALIDATION`, `RENEWED_LINEAGE`, and
`RENEWED_DOMAINS`. Present/cleanup hooks mutate only the exact DNS-01 TXT
value and never create routable address leases. The lineage import hook reads
`fullchain.pem` and `privkey.pem`, validates the key, DNS SANs, and certificate
lifetime, stores the new TLS generation, and distributes the same public
identity to live and future containers through `CredentialDelta.updatedTls`.
After presenting a DNS-01 TXT value, the hook waits for bounded DNS propagation
before returning. Set credential metadata `acmePropagationDelayMs` only when an
operator needs to override the default TTL-bounded wait, or to `0` for fake DNS
tests.

Prodigy-managed private TLS vaults use the same actual-lifetime renewal
calculation as public certificates. Vault upsert records root, intermediate,
and generated-leaf lifetimes, then computes the next refresh from the earliest
two-thirds-lifetime deadline plus bounded deterministic jitter. Refreshed
private leafs are distributed through the existing `CredentialDelta.updatedTls`
path. Deployment-level `tls.leafValidityDays` overrides shorten that leaf
schedule for the shared vault. Managed private vaults rotate root/intermediate
material when those authorities reach their renewal deadline, and the operator
can replace them earlier (see below). Prodigy cannot
renew an imported authority, so imported/manual vaults keep refreshing generated
leafs until that authority expires. From its renewal deadline each refresh logs
that the operator must replace it, and 30 days before it expires Mothership shows
a `private-tls-authority` expiry notice.

The master brain owns renewal. Its periodic lifecycle tick starts Certbot
asynchronously for due public certificates so DNS and import hooks can call
back into Mothership without deadlocking the control loop. The deploy hook must
import the lineage; a Certbot exit without import leaves the certificate state
failed for bounded exponential retry/backoff instead of silently accepting stale
material.
If master ownership changes while Certbot is in flight, the new master first
checks the deterministic Certbot lineage path and imports any completed lineage
before spawning a replacement process.
Public and private TLS identity refreshes are pushed through
`CredentialDelta.updatedTls`; a container's empty credentials-refresh ACK marks
those non-resumption identity generations fresh, and application reports expose
fresh/stale/pending TLS identity container counts.
TLS applications must install refreshed public or private identities for future
handshakes before ACKing; existing connections keep their current TLS context.

## Credential Shape

All runtime DNS credentials must allow Prodigy propagation because Brain applies
records after it claims a routable address.

Public ACME DNS-01 credentials also need explicit containment metadata:

- `metadata.dnsScope`: `native-exact`, `native-zone`, `native-account`, or
  `webhook-exact`
- `metadata.dnsRecords`: comma/space-separated `_acme-challenge...` FQDNs for
  `native-exact` or `webhook-exact`
- `metadata.dnsZones`: comma/space-separated DNS zones for `native-zone`
- `metadata.dnsAccountScopeAccepted=true`: required for `native-account`

A wormhole's `dns` may leave out `provider` and `credentialName`, both or
neither. Each cluster then uses its own `dnsProvider` and
`dnsProviderCredentialName`, so one plan fits clusters whose credentials have
different names.

The wormhole `dns.zone` remains the provider-specific zone identifier used by
the DNS API; ACME DNS-name containment comes from `dnsRecords` or `dnsZones`.
Use `native-account` only for provider-native credentials already constrained
to the right account or project, and only with the explicit account-scope
marker. Missing containment metadata fails closed.

Cloudflare:
- `provider`: `cloudflare`
- `material`: API token with DNS edit access to the target zone
- Wormhole `dns.zone`: the zone's domain, such as `example.com`, or its ID.
  To find a zone by its domain, the token also needs Zone Read access. Keep
  the form a running record was made with: to Prodigy the two are different
  zones.

Route53:
- `provider`: `route53`
- `material`: AWS credential material accepted by Prodigy AWS signing
- `metadata.region`: optional, defaults to `us-east-1`
- Wormhole `dns.zone`: hosted zone ID, with or without `/hostedzone/`

GCP Cloud DNS:
- `provider`: `gcp-cloud-dns`
- `material`: OAuth bearer access token for Cloud DNS, or bootstrap token when
  `metadata.bearerRefreshCommand` is set
- `metadata.project`: Google Cloud project ID
- `metadata.bearerRefreshCommand`: optional command run by the master brain for
  each DNS operation; it must print a fresh Cloud DNS bearer token
- Wormhole `dns.zone`: Cloud DNS managed zone name or ID

Azure DNS:
- `provider`: `azure-dns`
- `material`: Azure Resource Manager bearer access token, or bootstrap token
  when `metadata.bearerRefreshCommand` is set
- `metadata.subscriptionID`: Azure subscription ID
- `metadata.resourceGroup`: DNS zone resource group
- `metadata.bearerRefreshCommand`: optional command run by the master brain for
  each DNS operation; it must print a fresh ARM bearer token
- Wormhole `dns.zone`: Azure DNS zone name

Vultr DNS:
- `provider`: `vultr-dns`
- `material`: Vultr personal access token
- Wormhole `dns.zone`: Vultr domain name

## Deployment Plan

Wormhole DNS is declarative. The wormhole must claim an address from a
registered routable prefix; then DNS can attach a record to that claimed address:

```json
{
  "wormholes": [
    {
      "name": "api",
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "00000000000000000000000000dd4401",
      "externalAddress": "203.0.113.10",
      "externalPort": 443,
      "containerPort": 8443,
      "layer4": "tcp",
      "dns": {
        "provider": "cloudflare",
        "credentialName": "prod-dns",
        "zone": "023e105f4ecef8ad9ca31a8372d0c353",
        "name": "api.example.com.",
        "ttl": 300
      },
      "publicTLS": {
        "enabled": true,
        "identityName": "api-public",
        "issuer": "letsencrypt",
        "domains": ["api.example.com"],
        "keyType": "ecdsa",
        "renewAfterLifetimePermille": 667
      }
    }
  ]
}
```

Private managed TLS uses the same scheduler after a Prodigy-owned vault factory
exists for the application:

```json
{
  "applicationID": 42,
  "mode": "generate",
  "scheme": "p256",
  "defaultLeafValidityDays": 15
}
```

Repeating this keeps the root and the intermediate. It issues new leaves with
the settings given and leaves the others as they are. `"mode": "import"` installs
the authority in `importRootCertPem`, `importRootKeyPem`,
`importIntermediateCertPem` and `importIntermediateKeyPem`; without these it
changes the settings of a vault that was imported. An import holds private keys,
so pass it to `upsertTlsVaultFactory` as `@path` or, with `-`, on standard input,
and keep the file private. `"generate"` is refused for such a vault. `"mode": "rotate"`, which needs a `scheme`, replaces the authority
of either kind of vault with a new generated one.

A new authority takes over in steps, so that containers keep accepting each
other while some already have new certificates and others do not. First every
container receives certificates of the old authority with both roots in
`chain_pem`. Once all have acknowledged them, or theirs have expired, the new
authority signs. The old root stays trusted for another `defaultLeafValidityDays`,
for clients from `mintClientTlsIdentity` that were minted earlier. For clients
minted with a `validityDays` above that default, or under a higher default than
the current one, it stays trusted until the last of them ends, but never longer than the old authority itself is valid (see
below). An application has to trust every
self-signed certificate in `chain_pem`, not only one, and to send the whole chain
with its own certificate. While containers still hold certificates of the old
authority after the switch, another replacement is refused. An authority that has
expired is replaced at once.

The cluster records, for each root, when the last client minted for longer than
the default ends. When `defaultLeafValidityDays` is lowered, it records when the
last client that could have been minted under the higher default ends. Because only two authorities can overlap, a second `"rotate"`,
or an import with a new root, is refused while recorded clients still need the
oldest root. The error names the date. `dropOldAuthority` goes ahead anyway and
ends the trust in these clients. The automatic renewal of a managed authority
waits for them too, but only until the authority is halfway from its renewal
deadline to its end; then it goes ahead, and the clients of the oldest root have
to be minted again. A record is removed once its date has passed.

`mintClientTlsIdentity` answers such a request, and `upsertTlsVaultFactory` one
that lowers the default, only once the record is stored on this Brain and on a
majority of Brains. Both are refused while a Brain is unreachable or runs a
release that cannot store the record. Then only a validity up to the default is
possible, and the default cannot be lowered, except together with
`dropOldAuthority`. While there are records, the cluster
cannot go back to such a release either. What an earlier release did is not recorded: neither the clients that it minted
for longer than the default, nor that it lowered the default. Mint such clients
again within the default after a rotation.

If a key of the authority may be stolen, add `"dropOldAuthority": true` to
`"mode": "rotate"`, or to `"mode": "import"` with a new authority. It installs the
new authority alone, also while another one is taking over, and nothing issued
before is trusted by a container that has its new certificates. Until all have
them, containers may not accept each other, and every client has to be minted
again. An imported authority needs a new root even if only the intermediate key
is stolen, and an import that still contains the old root is refused. `"rotate"`
always generates another authority, also when a new one is already taking over;
to keep an imported one that is, import it again with `dropOldAuthority`.

`scheme` is the key type of a generated authority. The certificates of an
imported one follow the type of its intermediate key, which can be Ed25519,
ECDSA or RSA. A plan is refused if the vault cannot issue one of the identities
it names.

The `tls` section issues for the plan's own application, named by its
top-level `name`; a `tls.applicationID` is rejected.

```json
{
  "name": "Example",
  "tls": {
    "enablePerContainerLeafs": true,
    "leafValidityDays": 15,
    "identityNames": ["inbound_server_tls"],
    "dnsSans": ["api.example.com"]
  },
  "wormholes": [
    {
      "name": "api",
      "source": "registeredRoutablePrefix",
      "routablePrefixUUID": "00000000000000000000000000dd4401",
      "externalAddress": "203.0.113.10",
      "externalPort": 443,
      "containerPort": 8443,
      "layer4": "tcp",
      "dns": {
        "provider": "cloudflare",
        "credentialName": "prod-dns",
        "zone": "023e105f4ecef8ad9ca31a8372d0c353",
        "name": "api.example.com.",
        "ttl": 300
      },
      "publicTLS": {
        "enabled": true,
        "identityName": "api-public",
        "issuer": "letsencrypt",
        "domains": ["api.example.com"],
        "keyType": "ecdsa"
      }
    }
  ]
}
```

If an operator already created a DNS binding with `upsertDNSBinding`, the
deployment can consume it without restating the IP:

```json
{
  "wormholes": [
    {
      "name": "api",
      "externalPort": 443,
      "containerPort": 8443,
      "layer4": "tcp",
      "dns": {
        "bindingName": "api-binding"
      }
    }
  ]
}
```

Inline `dns` records are deployment-owned and removed with the deployment.
A new version may keep the name and change the address. The record stays on the
old address until the new version is healthy and the old one has stopped, then
Prodigy replaces it. Clients that cached the old address fail until `ttl` runs
out, so lower `ttl` in an earlier version first, or keep the address.
A new version that changes only `ttl` updates the live record in place. While
Cloudflare proxies a record, it sets the TTL itself.
`dns.bindingName` consumes an operator-owned binding until `deleteDNSBinding`
removes it. Use cluster DNS for public API names, customer-facing wormholes, or
any route Prodigy should own. Skip it for internal-only tests, raw-IP testing,
or when DNS is managed outside Prodigy.

## Provider-Backed Issuance Verification

Final ACME verification requires a disposable DNS name under a zone controlled
by one supported provider. Do this against Let's Encrypt staging first by
setting `wormhole.publicTLS.staging=true`.

Required inputs:

- a Prodigy cluster created with `dnsProvider`, `dnsProviderCredentialName`,
  and `acmeAccountName` naming a `createACMEAccount` account
- a provider credential whose DNS permissions can edit the target zone
- a deployment built from a real Discombobulator `--kind app` artifact
- a DNS-backed wormhole with `publicTLS.enabled=true`

Remote bootstrap installs Prodigy's hook wrappers at the paths configured for
Certbot, normally:

```text
/usr/lib/prodigy/acme-present-dns-01
/usr/lib/prodigy/acme-cleanup-dns-01
/usr/lib/prodigy/acme-import-lineage
```

The wrappers exec `PRODIGY_MOTHERSHIP`; standalone dev runs must set it to the
intended `mothership` binary. Managed clusters receive the bundled path from
the Brain.

Then deploy the DNS-backed wormhole plan. The master brain should start
Certbot with Prodigy's own due-time policy, the auth hook should publish only
the exact `_acme-challenge` TXT value, the cleanup hook should remove only that
value, and the deploy hook should import `fullchain.pem` plus `privkey.pem`.

Pass criteria:

- `applicationReport` shows the deployment healthy and TLS identity counts with
  no stale containers after ACKs drain
- `pullRoutableResourceLeases` shows the wormhole address and DNS record leases,
  but no ACME TXT lease
- provider DNS no longer contains the temporary `_acme-challenge` TXT value
- the imported public identity generation has non-empty cert/key/chain material
  and a future `nextRenewAtMs`

The guarded CTest `prodigy_dev_acme_staging_smoke` runs the Certbot staging
path when these variables point at a prepared Prodigy public TLS state:

```text
PRODIGY_ACME_STAGING_DOMAIN
PRODIGY_ACME_ACCOUNT_EMAIL
PRODIGY_CLUSTER_UUID
PRODIGY_ACME_CERT_NAME
PRODIGY_ACME_APPLICATION_ID
PRODIGY_ACME_DEPLOYMENT_ID
PRODIGY_ACME_WORMHOLE_NAME
PRODIGY_MOTHERSHIP_SOCKET or PRODIGY_ACME_TARGET
```

If any required external input is missing, the test exits 77 and reports the
missing inputs instead of pretending live issuance was verified.
