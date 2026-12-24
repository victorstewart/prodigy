# Runtime constraints and operations

This page is the short runtime reference. Follow task pages for procedures: [private machines](run-clusters/private-machines.md), [cloud](run-clusters/cloud.md), [inspection and update](run-clusters/inspect-and-update.md), and [removal](run-clusters/remove-cluster.md).

## Startup and state

Prodigy requires Linux kernel 7.0 or newer and fails closed on older kernels. First boot receives a seed through `--boot-json-path`, a private file; inline `--boot-json` is rejected because process arguments are visible to every local user; later boots load TidesDB state, normally from `/var/lib/prodigy/state`. A seed includes bootstrap peers, node role, and a control-socket path. Runtime network paths are explicit: `PRODIGY_HOST_INGRESS_EBPF`, optional `--netdev`, `--tunnel-ebpf`/`PRODIGY_TUNNEL_EBPF`, and internal state FDs for transitions.

## Capacity and isolation

Production placement reserves 2 logical CPU cores, 4 GiB memory, and 4 GiB storage by default. Non-production smoke clusters may use `"resourceReservation": "smoke"`, which reserves no memory or storage. The Neuron always keeps the first 2 cores of a machine with more than 2 for the host, so no profile can give containers those cores; a profile may only reserve more. Containers run behind a seccomp floor that denies host-control operations including BPF, mount/namespace mutation, module loading, and host-time control.

Containers run in `containers.slice`, a cpuset root partition over every CPU except the reserved cores. Host tasks never run on its CPUs, and the scheduler load-balances inside it. An isolated-CPU (dedicated) container's slice is a root partition of its own cores. The kernel then removes those cores from every shared container the moment the partition is created, and returns them when it is removed. The Neuron reads every partition back. It refuses a dedicated grant unless the partition is valid and holds exactly the requested cores. The kernel keeps a partition that overlaps another partition "valid", but gives it only the cores left over. When the Neuron moves a dedicated container's cores to make room, it freezes the container for the move and pins every pinned thread to the same index in the new range, the io_uring SQPOLL thread included. If any step fails, it restores the old range and pins. A move holds a container of 260 threads frozen for about 1 to 3 ms. A Neuron that dies during a move leaves the container frozen. The next Neuron thaws it when it adopts the container. Threads keep to the container's cores, but a pinned thread may be left unpinned or on the wrong index until it pins itself again. Kernel 7.1 also accepts the old layout's dedicated partitions, which 7.3 rejects. The conversion gives both kernels the same result. Earlier Neurons made `containers.slice` an `isolated` partition. That left shared containers unbalanced (all threads of a container stayed on one CPU) and every dedicated partition invalid ("Root partition is not allowed with isolated parent"). A Neuron that starts on such a machine converts it in place, and running containers keep running.

A shared-CPU container is not pinned and may not set its own affinity. Its slice lists no CPUs, so it inherits the container cores no dedicated container holds. Its slice carries two limits derived from its requested millicores:

- `cpu.max` is the ceiling: the request's worth of CPU time in every 100 ms period. A container that spends its quota early stalls until the period ends, at most tens of milliseconds.
- `cpu.weight` is the floor: 100 per requested core (the kernel default for one core), clamped to the kernel's 1–10000. Requests under 5 millicores count as 10, and requests over 100 cores count as 100 cores.

The Brain admits shared requests on a machine up to its free cores (owned cores minus those held by dedicated containers) times the cluster's `sharedCPUOvercommitPermille`. The default is 1000 (1.0) and the maximum is 2000 (2.0). A dedicated container is placed only where the shared requests that remain still fit the remaining cores times that ratio. Under full contention, shared containers divide the shared cores in proportion to their requests, so each gets at least its request divided by the ratio. When the machine is quiet, a container may use up to its request. The kernel applies the weights on each CPU. How evenly a container spreads across CPUs depends on how many runnable threads it has; a single-threaded container never gets more than one core.

`runtime.container.cpu_util_pct` is the CPU time used against the container's grant, plus the share of wall time in which one of its threads was waiting for a CPU (the slice's `cpu.pressure` "some" total). The result is capped at 100. A container held to its floor by busier neighbours therefore reads as saturated, not half idle. A container that never waits reads its usage alone.

### Container storage

`/containers` must be a root-owned directory on Btrfs with simple quotas (squota). The installer runs `prodigy --container-storage prepare`. It refuses a `/containers` that is not on Btrfs, and it refuses traditional quotas without converting them. Otherwise it enables simple quotas if they are disabled. **Enabling applies to the entire filesystem**, including the native root when that root hosts `/containers`. The installer never creates a loop image. It remounts an existing legacy `/var/lib/prodigy/containers.btrfs.loop` only when `/containers` is not already on Btrfs.

Neuron itself never enables, disables or converts quotas. At boot it only observes the quota mode. While simple quotas are absent or the filesystem has changed, it admits no new images and existing processes remain supervised. It reports `/containers` as quota-backed image capacity only after re-verifying the mode on the same filesystem. That report carries the filesystem's full size.

Each container's writable root is its own subvolume directly under `/containers`, with a simple-quota limit equal to its `filesystemMB`. The image goes through the following steps:

1. Neuron checks the Discombobulator contract header.
2. It decompresses the payload with `zstd`. Neuron relays the stream into `btrfs receive` with a byte cap equal to the grant and with idle and overall deadlines.
3. The receive runs inside a private directory under `/containers/store`, which a durable ownership intent on the store records.
4. Neuron checks the received read-only subvolume's referenced bytes against the grant, makes the subvolume writable and sets its limit.
5. Neuron renames the subvolume into place.

Admission and publication both check that the grant fits beside the unused grants of the other roots.

An interrupted receive is retired by the next receive in the same process, or after its creator has exited. An in-place update stages the new root beside the live one and swaps the two through a journal that names both roots by subvolume ID. A staged root left without a journal is destroyed once its creator is gone. A member whose roots cannot be verified, or whose old root is still being retired, is held alone and reported to the Brain. Its subvolumes stay untouched.

The Brain funds an in-place update only when the plan's `allowUpdateInPlace` asks for one, the staged root's whole grant fits in free image capacity, and any data growth fits. A download blocked for space fails its waiters and is reported. It is not retried in the background. There is no automatic eviction of retained images. Btrfs also needs global metadata and free space, so a quota alone cannot establish physical fit.

The deployer declares the full budgets in MiB. `filesystemMB` caps the writable artifact subvolume containing `rootfs` and launch metadata. It also bounds regular-file bytes at receive time. A positive `storageMB` requires a separate loop-backed Btrfs filesystem and an exact simple quota on its `data` subvolume mounted at `/storage`. The declared storage includes filesystem metadata, workload peaks, recovery space and reserve. Allow for those costs when sizing. The grant covers raw backing bytes, so a workload cannot fill the entire grant with application data.

Neuron allocates every backing file on an eligible data mount before service and verifies unshared physical extents on ext4, XFS or an already non-CoW Btrfs file. Keep the backing dedicated and avoid external discard, reflinks, snapshots or hole punching. Physical proof ends at the enrolled filesystem. Underlying thin provisioning requires separate capacity planning. On XFS, Neuron attaches each backing file through a descriptor that leaves its timestamps alone, so once the blocks have been written a flush inside the container only flushes the disk, instead of also committing the outer filesystem's log. The file's modified time therefore does not show that its contents changed: never let a backup or copy skip it by that time. ext4 has no such descriptor, and every flush there also commits its journal. Prefer XFS for data mounts that hold databases. Storage already mounted keeps its earlier attachment until it is next mounted. Failed growth can leave a larger reserved file in place to preserve the earlier grant and its data.

Each selected loop device is at least 128 MiB, the smallest Btrfs loop filesystem Prodigy creates. A positive grant below 128 MiB launches on exactly one 128 MiB device, and its `data` simple quota stays at exactly `storageMB`. Brain charges the machine and the device for that backing, `max(storageMB, 128)`, through placement, claims, vertical growth, in-place funding, recovery and capacity reports. Growth inside the backing only raises the quota. Disposable VDC tests must supply `storageDeviceCount` and sufficient `storageDeviceMB`, including outer filesystem overhead. A zero-device fixture cannot launch positive storage through the direct legacy layout. A plan without a payload grant still requires a bounded root filesystem.

#### XFS directory grants

A plan can set `config.storageFilesystem` to `"xfs"` (the default is `"btrfs"`). A **new** data grant is then a directory on the data mount instead of a loop image, so a synced write passes through one filesystem and needs one drive flush. An existing grant keeps the kind it was created with; to move a store, replace its members one at a time and let each refill from its siblings.

- **Data mount:** exactly one, on XFS, mounted with `prjquota`. Neuron refuses the launch otherwise, including after a reboot that lost the mount option. Join several drives below that mount, because Brain charges a grant to every data mount evenly and a directory lives on one.
- **Limit:** each grant is one XFS project whose hard block limit is `storageMB`. Growth raises the limit while the container runs. `statvfs` on `/storage` reports the grant.
- **Space:** a limit reserves nothing. Neuron admits a grant or a growth only when the free space also covers the unused part of every other directory grant on the mount. Keep other writers off the mount.
- **Ownership:** files hold the container's own IDs on disk, and Neuron maps them to its host IDs at mount. A same-machine replacement takes the directory by rename, whatever its size, without reading or changing a file. The parent `.prodigy/container-storage` stays `0700`, because a file owned by a container's root belongs to host root there.
- **Corruption:** XFS checksums its metadata, not file data. Use it only for stores that checksum what they write.
- **Rollout:** update every Brain and Neuron before submitting such a plan. An older one reads the field as a grant too large for any machine.

Runtime tests manipulate namespaces, BPF, cgroups, mounts, and containers. On macOS use the approved Apple Container launcher; on Linux use the supported disposable boundary. The [test-cluster manual flow](../dev/tests/manual/test/README.md) owns setup and cleanup.

## Control-plane commit outcomes

Bounded authority commits are opt-in and disabled by default. In an established two-Brain cluster with this mode enabled, **both Brains must durably acknowledge the change**. If one Brain goes offline, the other cannot commit alone. Some operations also require additional receipts.

Initial enrollment requires a coordinated offline restart after the cluster’s first master election. All voting Brains must agree on the cluster, topology version and voter set. Each must be able to read the enrollment records and start with the same `--authority-commit-timeout-ms=<milliseconds>` value, a positive decimal integer up to 4294967295. Enrollment persists across restarts. Omitting the option resumes the saved policy. A different timeout is rejected. Do not downgrade to an incompatible reader.

Each voter merges the application ID reservations from every voter and keeps the highest allocation cursor. A missing history or conflicting name or ID blocks enrollment. A **prepared** voter has saved the merged reservations and their digest. It becomes **active** and enables bounded commits only after every other voter reports the same digest from its prepared or active state. An active Brain can repeat its saved confirmation after a metadata-only topology revision if the current voter IDs are unchanged and the requesting voter prepared the same digest in the original enrollment. A change in voter membership still blocks that confirmation.

Treat an **indeterminate** result or a missing initial deployment reply as an unknown outcome. A timeout does not prove rejection or rollback. Keep the original operation or deployment ID and inputs. Check the authoritative record before acting. If the result remains unclear, pause instead of submitting a new identity.

- For `cancelDeployment`, repeat the same operation ID, application, active and successor versions, and reason. A matching request can wait for persistence. `alreadyAccepted` confirms acceptance only. Check the phase and durable generation, and wait for `completed` before assuming completion.
- For a task, an identical specification with the same deployment ID can attach to the existing execution while its record is retained. A changed specification conflicts. If the record has expired or the identity conflicts, stop and reconcile before resubmitting.

## Updates and special modes

`updateProdigy` requires a retained `planUpgrade` operation ID, uses an approved bundle and coordinates cluster control-path recovery. `--brain-concurrency 1|2` selects the maximum follower Brains upgrading at once (default `1`); the master upgrades last, and worker Neurons remain serial. The installed Brain fleet must run version 24 or newer to honor this option. Update execution requires the configured Brain and switch majorities. See [Inspect and update a cluster](run-clusters/inspect-and-update.md) for recovery gates and legacy-fleet limits. Bundle approval, credentials, and identity are in [Security](security.md).

Mothership reaches the master Brain over SSH to its control socket (`mothershipConnectivity.kind=ssh`). The tunnel-provider system container was removed; no system-container kind remains valid, and a plan that carries one fails to decode.

For packet-path assumptions see [network packet budgets](network-packet-budgets.md); for application protocol and readiness see [workload lifecycle](understand/workload-lifecycle.md).
