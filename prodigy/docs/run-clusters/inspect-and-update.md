# Inspect and update a cluster

Set a real stored cluster name, application name, and approved runtime input before operating on a cluster:

```bash
CLUSTER_NAME=example-test
APPLICATION_NAME=my-app
UPDATE_INPUT="$PWD/prodigy.aarch64.bundle.tar.zst"
mothership clusterReport "$CLUSTER_NAME"
mothership applicationReport "$CLUSTER_NAME" "$APPLICATION_NAME"
mothership containerLogs "$CLUSTER_NAME" "$APPLICATION_NAME"
```

Stage a runtime update with an approved binary or bundle:

```bash
mothership planUpgrade "$CLUSTER_NAME" "$UPDATE_INPUT" "$SOURCE_BUNDLE" "$OPERATION_ID"
mothership updateProdigy "$CLUSTER_NAME" "$UPDATE_INPUT" "$OPERATION_ID" --brain-concurrency 1
```

`--brain-concurrency` accepts `1` or `2` and defaults to `1`. It limits follower Brain upgrades in progress; the current master hands off and upgrades last. A follower must rejoin with the expected bundle, recover its owned container inventory, and acknowledge the current durable authority before its slot can be reused. Worker Neurons remain serial. The selected limit is durable for the operation; a retry must use the same bundle and limit.

A follower whose host restarts before its upgrade, or whose install rolls back, can rejoin on the source bundle. The master then commands it again, and no other follower takes its slot. After three such returns the rollout stops and the `failure` field of `mothership upgradeRolloutReport "$CLUSTER_NAME"` names that Brain. Correct the cause on its machine, then restart Prodigy there: each restart gives it one more attempt. `updateProdigy` cannot retry a cluster whose Brains already run different bundles.

The master itself moves last, after handing over to an upgraded Brain. If its own install fails it tries again a few times. If it still runs the source bundle after about five minutes, the same `failure` field says so: restart Prodigy on that machine, and the new master upgrades it.

On each machine, the updated Prodigy also brings `/etc/systemd/system/prodigy.service` to the text of its release and has systemd reread it. It never restarts the service, so a change to the unit counts from the next start of Prodigy. A unit that was edited by hand is left as it is, and Prodigy says so in its log at each start. Put your own settings in `/etc/systemd/system/prodigy.service.d/`: Prodigy does not touch that directory. After a rollback, the earlier release runs with the newer unit.

Both the installed master and its Brain peers must support this option (binary version 24 or newer). The receiving Brain checks every current authenticated peer before accepting explicit concurrency. Mothership also requires the exact durable upgrade-admission operation; selecting concurrency cannot bypass release or cluster readiness checks. A new bundle cannot change an older master's rollout behavior, and the command never falls back to a legacy simultaneous update. Upgrading a legacy fleet first requires a separately qualified bootstrap or maintenance procedure; retained-fleet recovery stops all selected runtimes and is not a serial bootstrap.

Mothership resolves the target architecture and rejects unsupported or unapproved bundle input before it contacts the cluster. A staging response does not attest workload health. After an update, wait for `clusterReport` to show all expected runtimes and applications healthy, then verify the application's normal traffic path. Concurrency `2` can temporarily leave a three-Brain cluster with only its incumbent master; neither setting alone guarantees uninterrupted application service. The proposed evaluation shorthand, `./try-prodigy update`, is candidate-only until a clean-room result is recorded.

An OS update drains its machine only when every other member of each stateful shard group on it is healthy, runtime-ready and not held by recovery, and, unless the plan moves constructively, only when those members are a majority. Otherwise another eligible machine goes first and the update is retried within a minute. The cluster report's `rolloutHold` for that deployment then names the machine, the shard group and the member it waits for (`machine <uuid> OS update waits: ...`). The machine of a Brain also waits while another Brain is away or updates its own system, if the remaining Brains would not be a majority. If that other Brain is retired while the machine drains, the machine returns to service, and its update starts again once a replacement Brain has joined.

The first OS update that fails stops the rollout, and no other machine starts one. An update has failed when its command did not reboot the machine within five minutes, or when the machine came back on a version other than the policy's `targetVersionID`, which must equal the new system's `VERSION_ID` exactly. Such a machine still answers, so it returns to service on the system it runs. A machine that does not come back after its reboot is handled as failed hardware, and it stops the rollout too. `mothership listIssues` names the machine and the reason. Correct the cause, then run `mothership resumeOSUpdates "$CLUSTER_NAME"`. The stop outlives a change of master. If the master changes during an update, the new master waits for the machine too, for up to the same times again. A command that is only slow can still reboot its machine later; Prodigy treats that as an ordinary restart.

The master Brain checks the size and the digest of a stored application image each time it sends it to a machine or to another Brain. If the image is missing or damaged, the master replaces it with a copy from another Brain, and launches wait for that copy. If no Brain sends a good one in time, the launches fail. Until the image is replaced, `rolloutHold` of the deployment names the damage. The cause is usually the disk of the master's machine.

## Disk wear

An SSD is rated for a limited amount of writes. Each machine asks its drives how much of that they have used, right after it joins and then every six hours. `mothership clusterReport` shows the answer under each drive:

```text
wear: 81% of its rated writes used, 1234.5 TB written, 640 GB a day, about 456 days left
```

100% means the rated writes are used up. The total covers the drive's whole life, so a rented server can arrive partly worn. The daily rate and the days left cover only what this machine wrote in the last one to two months. The daily rate appears after three days, and the days left once the percentage has risen by two points in that time.

Not every drive tells all of this. A SAS drive reports only the percentage, and so do some SATA drives. A SATA drive's total and daily rate appear only from 2.2 TB on, because the counter of many models starts over there. A drive without a serial number of its own shows no daily rate and no days left.

`mothership listIssues` and the operator app warn about two things. A drive is nearly worn out when it has used 80% of its rated writes, has about 30 days left at the rate of at least a week, or warns that its spare blocks run out. A drive is failing when it says that it is no longer reliable or accepts no more writes. Prodigy keeps using the machine in both cases. The issue says whether Prodigy replaces the machine or you have to.

Some drives can't be read, and Prodigy then says so instead of guessing: `wear: unknown` with the reason, and one issue named `Disk wear` for the whole cluster. `clusterReport` lists every such drive; the issue names as many as fit. This is the case behind a RAID controller or a USB adapter, for a drive that doesn't answer or is gone, and for a SATA drive that has neither a sound standard statistic nor a wear attribute that Prodigy knows. Virtual and rotating disks have no write limit of their own and show `wear: not tracked`.

If you swap a drive while Prodigy runs, restart Prodigy on that machine. Until then the old drive's wear shows as unknown, and a new drive under another name is not listed.

The master Brain keeps these readings in memory only. After a change of master they return as the machines reconnect. Until a machine does, an open issue about its drives can show older figures. Each machine keeps the two earlier readings that the daily rate needs in `/var/lib/prodigy/disk-wear`.

### Worn machines are replaced automatically

When a drive has used 90% of its rated writes, the master Brain replaces the whole machine. It doesn't ask first, and it replaces one machine at a time:

1. It rents a machine of the same type. If the worn machine runs a Brain, the new one gets a Brain too.
2. It keeps the new machine empty until its own drives are read. If a drive has already used 80%, is failing or runs out of spare blocks, or the machine has less storage than the worn one's databases need, it goes back to the provider and another one is ordered a day later. That pause doubles each time, up to eight days. Drives that can't be read don't hold the replacement up.
3. It moves everything off the worn machine, which keeps serving meanwhile. The new machine keeps room for all of it. If the worn machine runs the master, another Brain takes over.
4. It returns the worn machine once every stateful shard group has all three copies on other machines and, for a Brain, every other Brain holds all application images. The provider deletes the drives with the machine.

A worn machine can hold [data that a former member left behind](../reference/cli.md#data-that-members-left-behind) and that Prodigy keeps because it may be the last copy. The replacement then waits, before it rents anything, and an issue names the application and the reason. It goes on after you delete that data with `deleteStatefulCopy`; use `extractStatefulCopy` first if you may need it. It also waits for a store with a single writer or GPUs that got new members for a change of its CPU cores and has `moveConstructively`: it can't leave a machine until you deploy a new version of it. The issue names it.

**Until the worn machine is returned, the cluster has one machine more than its budget**, usually for a few hours. That machine is only for the replacement: applications and `growMachines` can't use the extra place. A cluster with three Brains has four for that time.

Prodigy does this only for machines that it rented itself, in clusters where it can rent more by itself (AWS and Vultr). Only Vultr bare metal both rents by itself and tells its wear today. In these cases it only warns, and you replace the machine:

- The machine is your own or adopted.
- It runs a Brain, and the cluster has fewer than three.
- A registered subnet or an elastic address belongs to that one machine. If you register one during the replacement, the replacement waits until you register it for another machine.
- The drive runs out of spare blocks or is failing, but has used less than 90%.

A replacement starts, and the worn machine leaves, only while the rest of the cluster is whole: every machine is in service, every Brain is connected, and no other machine change, Prodigy update or OS update is running. OS updates wait until the replacement ends. If another Brain is lost meanwhile, Prodigy replaces that one too, as it always does. After a change of master, the new master goes on where the last one stopped.

If a step makes no progress for 12 hours, no order has brought a new machine in that time, or Prodigy needs a decision from you, `mothership listIssues` and the operator app show an issue named `<machine> replacement` with the reason. **The one decision that Prodigy leaves to you is an order whose outcome it doesn't know**, for example because the master changed while the provider prepared the machine. `mothership listMachinePurchases` shows the order, and `mothership resolveMachinePurchase` settles it. Until then the cluster rents nothing else, not even the successor of a lost Brain. After that the replacement continues.

Runtime update safeguards, OS-update policies, and majority requirements are documented in [Runtime and operations](../runtime.md). Bundle approval is covered by [Security](../security.md).

The merged development line rejects ambiguous master-authority persistence
version 6. The P6 and concurrency branches independently assigned incompatible
layouts to that number. Current P6 version-8 records remain readable; explicit
concurrency uses the cumulative version-9 format. A version-6 source needs a
separately qualified, source-identified conversion or separate-cluster path.
No in-place update from that source is qualified by this merge.
