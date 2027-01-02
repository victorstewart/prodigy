# Security model

Prodigy minimizes credential spread and keeps bootstrap authority explicit.

## Core rules

- Remote cluster control is SSH key-only.
- Local provider credentials are used for bootstrap.
- Runtime machines should use provider-native identity where available.
- Application containers receive only the credentials explicitly delivered through the runtime protocol.
- Provider adapters should operate with the least authority needed to create, repair, and destroy machines in their cluster scope.

## Provider identity model

| Provider | Runtime identity model |
|---|---|
| AWS | EC2 instance profiles / IMDS rather than long-lived static AWS keys. |
| Azure | Cluster-scoped user-assigned managed identity rather than copied local Azure credentials. |
| GCP | Attached service account rather than propagated local `gcloud` user credential. |
| Vultr | Static API-key material; keep it local, ignored, restricted by source IP where possible, and scoped to dedicated automation use. |

## Bootstrap credentials

Bootstrap credentials should be treated as operator credentials, not application credentials. They are used to create provider resources, attach machine identity, install Prodigy, and form the initial cluster.

After bootstrap, runtime machines should rely on provider-native identity where the provider supports it.

### Keep keys and credentials in 1Password

Mothership's registry holds each cluster's SSH keys, management keys and provider credentials. Losing it means losing control of the cluster. Mothership keeps a copy of what cannot be regained in a vault. 1Password is the only one supported for now:

1. Install the 1Password CLI (`op`) and turn on **Settings > Developer > Integrate with 1Password CLI** in the 1Password app.
2. Run `mothership configureSecretStore Prodigy`. It creates the vault if the account has none by that name and copies everything.

Without a vault, Mothership still works. It warns on standard error when you create a cluster, change something, print a cluster report or ask for the fleet’s status.

Later commands copy what they change. If 1Password is locked or unreachable, the command still succeeds and names the records that are not copied. `syncSecretStore` finishes the copy. `printClusters` and `clusterReport` end with a line for programs: `secretStore=missing`, `current`, `behind` or `notNeeded`, and the uncopied items. Removing a record also deletes its item. Test clusters are never copied.

A record of more than 1 MiB, such as an unfinished recovery of a cluster with many containers, continues in further items named "part 2 of 3" and so on. Mothership writes and deletes them with the first one. It cannot copy a record of more than 64 MiB. It then warns with the record's size, as for a vault that it cannot reach: before the first step that cannot be undone if the record is that large by then, and otherwise with the next copy.

The vault holds:

| Item | What it holds |
| --- | --- |
| `cluster/<clusterUUID>` | The cluster record with its SSH and management keys, and a removal that was started |
| `credential/<name>` | A provider credential |
| `acme-account/<name>` | An ACME account's contact |
| `fleet/<fleetUUID>` | The fleet’s clusters and the key that signs changes to the list |
| `fleet/ipv6-pool` | The fleet's public IPv6 prefix |
| `origin/<clusterUUID>` | A delegated public IPv6 origin |
| `cleanup/<clusterUUID>`, `recovery/<clusterUUID>`, `reseed/<clusterUUID>` | Unfinished work on the cluster's machines, a runtime recovery, or stateful reseeds |

It does not hold upgrade history or records of virtual machines on the lost machine. It also cannot hold a credential that only refers to a login or a file, such as `gcloud`, `az`, `aws` or an external account file. Mothership names such a credential when it is stored and copied. Set it up again on a new machine, or use a credential with static material.

#### Move to another machine

Run `mothership attachSecretStore Prodigy` on the new machine. It restores every cluster and credential from the vault and says which clusters answer. Share the vault with a person to let them manage the same clusters.

If two Motherships change the same record, the second copy is refused. Take the stored one with `restoreSecretStore <clusterUUID> --replace`, or overwrite it with `syncSecretStore --replace <clusterUUID>`.

Only one machine may run an unfinished operation. After a restore, the command that would continue it stops and names the machine that started it and when. Make sure that it no longer runs there, then repeat the command with `--resume-restored` as its last argument. If the first machine is still in use, it stops at its next attempt. Drop its record of work that ended elsewhere with `restoreSecretStore <item> --replace`.

An operation is copied before its first step that cannot be undone. Mothership waits for the vault for at most 20 seconds and then goes on with a warning.

A newer Mothership can store items that an older one does not know. The older one names them and restores the rest.

Secrets are passed to `op` on standard input, never as arguments.

#### Rehearse the restore

On the real Mothership, run `mothership fleetStatus`. Wait until every cluster's `toldGeneration` equals `rosterGeneration`. Record the fleet UUID and roster generation. Wait for this agreement before starting because any Mothership command can continue unfinished fleet work, even from the rehearsal folder.

**Change nothing from the rehearsal folder.** Mothership copies a change to the vault. The real Mothership's next copy would then be refused because the two differ.

1. Open a separate terminal. Run `export PRODIGY_MOTHERSHIP_TIDESDB_PATH="$(mktemp -d)"` and check that it names a new empty folder that only you can read. Stop if the folder was not created.
2. Run `mothership attachSecretStore <vault>` with the existing vault name. Expect `success=1`, an `item=fleet/` line and `reachable` equal to `clusters`. The command checks the signing key. If the name is wrong, it reports that there is no such vault and stops without creating one.
3. Run `mothership fleetStatus`. Every cluster should have `answered=1`. Compare `fleetUUID` and `rosterGeneration` with the values from the real Mothership.
4. In that same terminal, run `mothership stop`, delete only the rehearsal folder and close the terminal.

## Application credentials

Application containers should receive only credentials explicitly delivered through the runtime protocol. The credential set should match the application service identity and should not inherit broad provider bootstrap authority by default.

Every deployment plan must declare `apiCredentials` with an explicit
`requiredCredentialNames` array. Mothership derives the credential set's
application from the plan's top-level `name` and rejects a plan that sets
`apiCredentials.applicationID`. Use `[]`
only when the application needs no API credentials. This declaration is the
application's dependency manifest; review it alongside the Discombobulator image
recipe. Prodigy cannot discover secrets hidden in arbitrary application files.
Do not embed credential material in images, build arguments, or deployment plans.

A credential listed in `previousGenerationCredentialNames` keeps one previous
generation after a rotation, delivered as `<name>@previous` until its sunset
or expiry. The application must enforce both deadlines locally. A second
rotation replaces that generation, ending verification early. To revoke it
without another rotation, remove `<name>@previous` from the credential set.

Before opting in, upgrade Mothership and all Brains and migrate any existing
credential names ending in the reserved `@previous` suffix. The plan keeps
its wire layout, but older Brains interpret the opt-in as another required
credential. Activate the new plan before rotating. Only opt in keys that the
application still needs to verify old signatures.

Register material separately with `mothership upsertApiCredentialSet`, using a
restricted input file or stdin. Brain checks that every declared credential is
registered, has a provider and material, is currently active, has not expired or
reached its sunset time, and is permitted to reach that container. It checks again
before launch. DNS management credentials remain in their control-plane owner;
declaring one as an application credential does not authorize its delivery.

Nonempty dependency lists must set `refreshPushEnabled: true`; Prodigy rejects
plans that disable delivery of required credential rotations. This delivers
registered rotations; it does not renew credentials. Managed TLS
certificates use their separate certificate-renewal lifecycle. Recovery and
queued launches use the same validation as new admission. An older stored plan
without a declaration remains readable but cannot launch another container;
submit an explicit dependency policy before resuming that deployment.

A required credential that is missing or has expired stops a rollout: the new
version fails, and the one it would replace runs on. A version that already
serves does not fail. Its containers keep running, restarting and serving, and
idle ones still retire, but no new one starts: autoscaling, the replacement of a
lost container, a new shard group and moves off a draining machine all wait.
The `rolloutHold` line of the application report names the credential, as does
the Brain log. Everything that waits starts when you register the credential, or
within five minutes of the moment a registered one becomes active. A newer
version does not wait for it.

### Replacing a credential

Each credential can be replaced on its own, even while another one that a
running deployment requires has expired. The reply then warns that the other
one is still expired. New containers start only once every required credential
is available.

A new container always starts with the registered generation. A running one
keeps what it holds until that credential's refresh window opens, at its
deadline (the earlier of `expiresAtMs` and `sunsetAtMs`) minus its
`refreshBeforeExpiryMs`, 5 days by default. Each registration sets its own lead;
it is not inherited from the replaced one. Register a replacement early and
running containers receive it when the window opens; register it inside the
window and they receive it at once. After several rotations they go straight to
the newest.

These are never deferred:

- the held credential has no deadline, has reached it, or was removed;
- a container of the application reported the held generation failing;
- the registration sets `pushNow: true`. Use it for a leaked credential or one
  the provider has already revoked;
- a deployment of the application lists the credential in
  `previousGenerationCredentialNames`.

Copies that verify each other's signatures, cookies or tokens share a key, and
deferring one copy would leave it unable to verify what a newer copy signs. A
shared key registered with `expiresAtMs` or `sunsetAtMs` must therefore be listed
in `previousGenerationCredentialNames`: Prodigy cannot tell that it is shared, and
otherwise defers its replacement. List every shared key.

Prodigy keeps the replaced generation of a credential that a deployment requires
as `<name>@previous` in the credential set, until its deadline, for containers in
which the new one fails. It is delivered under that name only to a deployment that
lists it.

To stop a leaked credential from being used, register it with `pushNow: true`.
That is the one way, for shared keys too. It delivers this registration to every
container at once and withdraws every older generation for good: none is kept as
`<name>@previous`, delivered or fallen back to. Whatever an old shared key signed
stops verifying at once. If a new key is already registered, register the same
material again with `pushNow`. Removing `<name>@previous` only ends verification
with it and the fallback to it; a container still waiting for its refresh window
keeps it.

Generations only rise. Leave `generation` out and Prodigy numbers the replacement
above the registered one and above every one a container holds. An explicit one
must be above both, at most 999999999999999999, unless the registered material is
registered again under its own generation.

A registration or removal succeeds once a majority of Brains holds it durably. If
that is not confirmed within 30 seconds, the answer is `outcome unknown; submit it
again`: running containers may already have received it, but another master may not
know it. A container that holds a generation the master does not know keeps it,
unless it reports that generation failing, and takes the next registration. A new
container starts with what the master has registered, so do submit it again. Leave
`generation` out then, even if the first attempt set one: a new master may refuse
a generation that a container already holds. Set `pushNow` again when replacing a
leaked credential, because the withdrawal may be what was lost.

Every new cluster uses the `aegis` internal transport, where a Brain that lacks a
confirmed registration is not elected. In a cluster that an older version created
with the `tls` internal transport, the default then, the Brain with the lowest UUID
becomes master, and it may lack a confirmed registration. It therefore first takes
the newest credential sets of a majority of Brains, itself included. Until then it
refuses registrations and deployments that require credentials, sends none to
running containers, and postpones recovery launches. It waits at most 15 seconds,
then logs an error and continues with what it holds. A confirmed registration can
be lost in two cases:

- the Brains holding it are unreachable for those 15 seconds or are not upgraded
  yet;
- a master that was cut off from the others accepted several registrations, each
  answered `outcome unknown`, and the master changes once more before it rejoins.
  Its set then has the highest generation and replaces the confirmed one.

After either, compare the registered generation and expiry of each credential with
what you last registered, and register it again if they differ.

A delivery that a container does not acknowledge is repeated five times, after 5,
10, 20, 40 and 80 minutes, and then counts as received; the Brain logs the
container and the credential at the last one. If that container then reports the
older generation failing, the newer one is sent once more.

### Notices for the administrator

`mothership credentialExpiryNotifications <cluster>` lists them. They are durable,
and acknowledgement and resolution are tracked separately from delivery.

- `warning`: a required credential is within seven days of its deadline, or
  within `refreshBeforeExpiryMs` plus two days if that is longer. Register a
  replacement.
- `expired`: it has reached the deadline.
- `failing`: containers report a credential failing and Prodigy has nothing else
  to deliver. The detail gives the kind, the generations tried, how many of the
  containers that received it report it, and one reason.

Registering a replacement resolves the notice. A `failing` one also resolves when
the credential was delivered again and no container has reported it for 15 minutes.
A `warning` or `expired` notice also resolves when no deployment needs the
credential any more. If one needs it again before a replacement is registered, the
notice is open again, and is sent again unless it was already acknowledged.
A resolved notice is removed once the generation it is about is replaced or
removed; one of severity `failing` at the earliest 72 hours after it was raised.

Upgrade Mothership before the Brains. A Mothership that predates `failing` rejects
such a notice; a current master Brain withholds it, but an older Brain that takes
over during the upgrade does not. Use `pushNow` only after every Brain is
upgraded, or submit it again afterwards: an older Brain ignores the withdrawal.
Until then any registration or removal can also succeed without a majority holding
it, because an older Brain acknowledges sets that it did not take. Submit what you
registered during the upgrade again.

### Reporting a failing credential

A container reports any credential Prodigy delivered to it that its provider or
peer refuses: API credentials, TLS identities and TLS resumption snapshots. In
C++ that is `NeuronHub::reportCredentialFailing`; every SDK has the same call.
Report a refusal of the credential itself, such as an HTTP 401 or an expired
certificate, never a timeout or an outage.

- When a newer generation is registered, Prodigy sends it at once to every
  container of the application still on the failing one.
- When the newest fails, that container goes back to the replaced generation if
  it is still usable and has not failed there too. With nothing left to try, or
  once that generation expires or is removed, it gets the registered one again.
  Copies that share a key never go back, because they would diverge.
- TLS that Prodigy issues is renewed once per credential in 72 hours. The
  administrator is told if the renewal fails or its result fails too.
- Deploying an application whose registered credential every container reports
  failing succeeds with a warning.

A container that reports a generation older than the registered one still uses it,
whatever Prodigy had recorded: it is sent the registered one again, as long as it
is not already on its way. If it never acknowledges that, a `failing` notice says
which generation it still uses.

Containers are untrusted: a report counts only for a generation the container was
delivered or one below the registered one, once each. Prodigy keeps the last four generations reported of each
credential, so an old report never makes room for a loop. One container's reports
cause at most four pushes a minute; further changes follow within two minutes.
A container may have 256 reports outstanding; further ones are refused and logged.
Reasons are cut to 128 printable bytes, and one that quotes 12 or more consecutive
bytes of a delivered secret, TLS keys included, is withheld. A secret of 6 to 11
bytes is matched whole. A shorter one is not looked for, because it would match
ordinary words and status codes: do not register secrets that short.

## Bundle update signatures

Prodigy update bundles are intended to be signed with Ed25519 before in-place rollout. CI should produce the bundle plus a raw 64-byte `prodigy.sig`; the master Brain should attach the bundle and signature when pushing to peers; receivers should verify the signature against a pinned public key before writing and transitioning to the new bundle.

The pinned-key path is not currently wired into the shipping Prodigy build. Do not treat bundle-signature verification as active until that verification path is connected to the update flow.

Signature verification still matters when the transport is private: VPNs and SSH protect transport and identity, but signatures also catch insider mistakes and payload corruption before a fleet update.

## SSH access hardening

Managed remote cluster control is SSH key-only.

- Every cluster that Mothership reaches over SSH gets its own ed25519 bootstrap key, generated at `createCluster`. Mothership and that cluster's Brains use only that key for its machines. `createCluster` rejects a supplied `bootstrapSshKeyPackage`, and accepts `bootstrapSshPrivateKeyPath` only when the cluster declares adopted machines.
- An adopted machine cannot carry the cluster key before Mothership first reaches it. The request that adopts it (`createCluster`, `setClusterMachines` or `setLocalClusterMembership`) may name an operator key, cluster-wide through `bootstrapSshPrivateKeyPath` or per machine through `sshPrivateKeyPath`. Mothership uses that key once, only to append the cluster's public key to the machine's `authorized_keys`, and then checks that the cluster key logs in. The operator key path is not stored in the cluster record and is never sent to the cluster.
- Provider-created machines get an sshd drop-in that is read before the distribution's settings:
  - `AuthenticationMethods publickey`;
  - no password, keyboard-interactive or empty-password logins;
  - root login by key only, and only when root is the bootstrap user.

  sshd restarts only after `sshd -t` validates the whole configuration.
- Not yet built: restricting sshd by source address. Machines are reached over their public address, both from Mothership and from Brains that bootstrap new machines, and Brain egress addresses change as Brains come and go. A static `AllowUsers` list would lock Brain-driven provisioning out. The restriction needs Brain-to-new-machine SSH over the private underlay, plus Mothership's source prefixes carried to the Brains in a versioned configuration field.

Further hardening paths:

- OpenSSH CA-signed user certificates with short lifetimes and constrained sudoers entries for lifecycle commands.
- Provider command-session systems such as GCP OS Login or AWS SSM-style APIs, so lifecycle work can use centralized IAM and audit logs instead of inbound SSH.

## Mothership connectivity

Cluster records support only `mothershipConnectivity.kind=ssh`; omitted connectivity is SSH. The tunnel-provider connectivity kind, its gateway and its system container were removed. A stored cluster record that still names `tunnelProvider` fails closed when Mothership loads it, with a message naming the removed connectivity; recreate that cluster with SSH connectivity. Brain state that carries a tunnel-provider configuration is rejected at load, and the retired wire topics are refused.

A cluster created with a `managementEndpoint` is controlled through that public IPv6 address and port first. The connection runs the existing AEGIS transport (Noise with a PSK, then AEGIS-128L records) and additionally proves both static keys, so only the Mothership that created the cluster and that cluster's Brain can complete it. At `createCluster` Mothership generates its own static key, the cluster's static key and the PSK, keeps its half in the registry with the same care as bootstrap SSH private keys, and delivers the cluster's half to the master Brain over the bootstrap path; Mothership wipes its copy of the cluster's private key once the Brain accepts it. If the endpoint is unreachable, times out or fails authentication, Mothership logs one line and falls back automatically to SSH and the master's unix control socket. Bootstrap control never uses the endpoint, and dev and test clusters keep SSH or the local socket unless created with one.

### Operator devices

A phone, tablet or Mac can view and manage a cluster with its own key. The cluster needs a management endpoint, and every Brain must run a release that supports devices.

1. `addDevice` opens an invitation for one role and prints a QR code. The code holds the cluster's addresses and public key and a one-time secret. It expires in 10 minutes. If a device's network cannot route to the cluster, name up to four TCP forwarders to the endpoint port, for example `addDevice dev admin 192.0.2.7:43143`; the device tries them first. A forwarder needs no trust: it carries only encrypted traffic, and the device still checks the cluster's key.
2. The device scans it, generates its own key pair, connects and shows a six-digit code. The code depends on the device's key, so another device cannot show the same one.
3. `approveDevice` takes that code and enrolls the device. The QR code alone enrolls nothing. If a second device uses the same QR code before approval, the invitation closes.

The Brains store each device's public key, name and role, and no secret. Open invitations live only in the master Brain's memory, so a master change ends them.

| Role | Can do |
| --- | --- |
| `viewer` | Read cluster, application, purchase, subnet and DNS reports |
| `operator` | Also read logs and task results, change machine budgets, cancel deployments, and read or acknowledge credential notices |
| `admin` | Also invite, approve, list and revoke devices |

The master checks the role on every request. No device can deploy, change membership, upgrade Prodigy or touch credentials; those stay with Mothership's own key. `revokeDevice` closes the device's connections and refuses its key. Every Brain admits devices by itself, so the command succeeds only once all of them hold the change. Otherwise its answer names each Brain that has not confirmed it. Requests above `viewer`, and refused requests, are logged with the device's ID and name.

Once a device is enrolled, the replicated state uses a format that earlier releases cannot read. Revoke every device before returning a Brain to an earlier release.

## Cleanup and residual resources

Provider cleanup should remove or account for:

- instances;
- volumes/disks;
- templates;
- NICs;
- IP addresses;
- VPCs/VNets/subnets;
- resource groups or tags used for run ownership.

Runbooks should record post-cleanup checks for residual resources.
