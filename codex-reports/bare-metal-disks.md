# Bare-metal disk qualification

**Result** — Partly done. The device-free inventory regressions passed. Real devices, first boot, the C++ suites and safe automatic retirement during upgrades remain unproven. Do not provision from these results.

**Branch** — prodigy `codex/bare-metal-disks`, base `c0ae978018bbf71f2e90c3b99bc114060bdcdbd5`, last code commit `94d22a90`.

## Changes and origins

- 93380355 adds a KVM-only first-boot fixture and serial CTest registration. It uses a disposable raw copy of the supplied image and grows its ext4 partition and filesystem before boot. No host block device is used as storage. The guest receives the bootstrap unit's user data and a fresh client key via NoCloud. It has no external network. QMP counts guest resets. Each phase has a timeout and only the child process is stopped. The cases check the outcome, partition size, offline filesystem, cloud-init, SSH, both data devices, preserved mount IDs and sentinel files, small root, occupied second disk and watchdog. The occupied disk is compared byte for byte.
- eead741e fixes the initial read-only blind spot introduced in 2e711f11 (2026-12-27). On EROFS the worker resolves the sole matching mount source to its device-mapper name and LVM identity. Only the expected logical volume at each installed path counts immediately. Other sources retain the earlier success requirement. The three consecutive failures and exclusions for a full or slow disk remain. Added cases to `testFailedContainerStorageIsReported`.
- b28b2295 fixes clear faults from 2e711f11 (2026-12-27), with a shell regression under the step 5 exception. Failed group or volume lookups could be read as absence, and failed physical inventory and stripe commands were masked by later pipeline stages. Existing groups with unrelated logical volumes could be cleared, and a missing tag could lead to reformatting a filesystem. The installer now checks query results before using them, rejects ambiguous groups and unexpected volume names, checks for signatures before removal and formatting, and distinguishes new segments from extensions by the planner's grouped output. An interrupted format with a signature but no finished tag now stops for inspection. No new persistent tag or protocol.

## Checks

macOS arm64, using only static checks and simulated shell replies.

```
$ uname -s
Darwin
$ container list --quiet | wc -l
       1
$ python3 tools/verify-docs.py
PASS: 41 documentation pages; local links, anchors, JSON and shell examples; README 389 words
$ sed -n '/void prodigyAppendBareMetalStorageCommand(/,/)SH"_ctv/p' prodigy/remote.bootstrap.h | sed '1,/R"SH(/d;/^)SH"/,$d' | dash -n && echo "dash -n passed"
dash -n passed
$ git diff --check c0ae978 HEAD && bash -n prodigy/dev/tests/prodigy_bare_metal_first_boot_fixture.sh
```

The final command exited 0 with no output. Documentation and installer syntax checks passed both before and after. Checked the fixture without executing it.

```
$ bash -n prodigy/dev/tests/prodigy_bare_metal_first_boot_fixture.sh && python3 - <<'PY'
import ast, pathlib, subprocess
p=pathlib.Path('prodigy/dev/tests/prodigy_bare_metal_first_boot_fixture.sh')
source=p.read_text().split("<<'PY'\n")[1].rsplit('\nPY',1)[0]
compile(source,str(p),'exec')
scripts=[n.args[0].value for n in ast.walk(ast.parse(source)) if isinstance(n,ast.Call) and getattr(n.func,'id','')=='remote' and isinstance(n.args[0],ast.Constant)]
for script in scripts: subprocess.run(['dash','-n'],input=script,check=True)
print('PASS embedded Python and',len(scripts),'guest shell fragments')
PY
PASS embedded Python and 9 guest shell fragments
```

The shell test runs the extracted installer decisions with a disabled command search path and simulated inventory and mutations. A changed result means an attempted mutation in the simulation. The two successful controls exercise finished volumes and unequal segments. An initial development stub incorrectly reported existing volumes immediately after simulated removal. The corrected stub tracks creation. Here are the results with the final test against the unmodified base and branch.

```
$ mkdir -p .run/base/dev/tests
$ cp prodigy/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh .run/base/dev/tests/
$ git show c0ae978:prodigy/remote.bootstrap.h >.run/base/remote.bootstrap.h
$ dash .run/base/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh; echo "status $?"
FAIL bare_metal_inventory_groups (2: changed)
FAIL bare_metal_inventory_duplicate (2: changed)
FAIL bare_metal_inventory_volumes (2: changed)
FAIL bare_metal_inventory_unrelated (2: changed)
FAIL bare_metal_inventory_supply (2: changed)
FAIL bare_metal_inventory_stripes (2: changed)
FAIL bare_metal_inventory_content (2: changed)
FAIL bare_metal_inventory_untagged (2: changed)
PASS bare_metal_inventory_formatted
PASS bare_metal_inventory_unequal_segments
status 1
$ dash prodigy/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh; echo "status $?"
PASS bare_metal_inventory_groups
PASS bare_metal_inventory_duplicate
PASS bare_metal_inventory_volumes
PASS bare_metal_inventory_unrelated
PASS bare_metal_inventory_supply
PASS bare_metal_inventory_stripes
PASS bare_metal_inventory_content
PASS bare_metal_inventory_untagged
PASS bare_metal_inventory_formatted
PASS bare_metal_inventory_unequal_segments
status 0
```

`sh prodigy/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh` printed the same ten PASS lines and exited 0. The Neuron test was written first. The only before/after check possible here for that change was a source check.

```
$ git grep -nF 'result.error != EROFS || it->worked || result.managedVolume' -- prodigy/neuron/storage.check.h; echo "guard search status $?"
guard search status 1
$ git grep -nF 'result.error != EROFS || it->worked || result.managedVolume' -- prodigy/neuron/storage.check.h; echo "guard search status $?"
prodigy/neuron/storage.check.h:146:                        (result.error != EROFS || it->worked || result.managedVolume);
guard search status 0
```

## Not run

Another session owned the Mac's only Linux guest. The Linux disk image baseline, kernel inventory, loop/LVM test including narrower stripes, interruption and missing-disk recovery, and all six C++ suites (Neuron runtime fixes, machine hardware, remote bootstrap, Brain replication credentials, provider rack and HTTP adapter) were not run. No comparison to 89807bc for those suites. No evidence on this run of guest device-mapper, XFS, quota or loop support, so no guest kernel change. No before/after C++ runtime proof of EROFS.

KVM is unavailable on this Mac and no VM may be nested. Run the new fixture only on Linux amd64 with a regular Ubuntu 26.04 cloud image (GPT partition 1 physically last, ext4), the built bootstrap unit, readable 4M OVMF firmware, user namespaces and KVM. Its arguments are the image and unit path. Set `PRODIGY_FIRST_BOOT_OVMF` to the firmware directory if necessary. The image needs the boothook tools at first boot. For installation provide any missing LVM, XFS, Btrfs and fdisk packages and dependencies in `PRODIGY_FIRST_BOOT_DEBS`. Private serial logs stay in the run's own directory under `.run` for diagnosis. No image or guest was started.

## Step 5 independent findings and recommendations

Two fresh readers examined the original `git diff 89807bc c0ae978` independently of the work above. Line numbers here refer to c0ae978 unless indicated. Severity reflects possible consequence, not an observed incident.

- **Critical, ownership.** `prodigy/remote.bootstrap.h:2121,2143,2221–2249`. Any group named prodigy could be treated as an interrupted setup. b28b2295 covers the proven failures above, including a masked partial `pvs` reply at 2224. A same-name group with matching names and raw data without detectable signatures is still indistinguishable from an interrupted install. Require explicit ownership and stable device and group identity before destructive recovery. This needs a decision on how to persist and recognize that evidence.
- **High, disk selection.** `remote.bootstrap.h:2105–2108,2153–2176`. If a partition query fails without output and the kernel exposes no children, the filter can ignore a table signature and reuse the device. A path may also change identity. Prove emptiness explicitly, distinguish an absent label from a failed read and revalidate identity before mutation.
- **High, restart.** `prodigy/iaas/bare.metal.user.data.h:16–35,75–95`. A power loss can leave the unfinished marker that suppresses retries. The installer need not notice it on a bootable machine. Refuse an unfinished shrink and request reinstall. A separate boot partition before root or a partition on RAID may pass the current checks. The fallback also removes the shutdown hook even if something else wrote it. Verify the parent and boot layout and preserve foreign hooks. Actual systemd and cloud-init behavior remains unverified.
- **High, recovery.** `remote.bootstrap.h:2076,2258–2263`. Existing Btrfs at the containers path bypasses the data volume check. An arbitrary existing data mount can also pass. Verify both sources after every interrupted managed installation and distinguish legacy layouts explicitly.
- **Critical, mixed versions.** `prodigy/neuron/neuron.h:3346–3348` and `89807bc:prodigy/brain/brain.h:73052–73059`. The old master handles the storage report as an unconditional hardware failure. If it can serve during rollout or rollback it bypasses the replica checks. Require support on every possible master before enabling these reports. No wire change made.
- **High, concurrent failures.** `prodigy/brain/brain.h:44636,44990–44999,45060–45062,45124–45145` and `prodigy/brain/deployments.h:247–249`. A blocked failure leaves the machine healthy. A different drain or update can count affected replicas and disrupt the remaining good one. Responsive peers with failed storage can still count toward the Brain vote check. Exclude unresolved failures from new placements, votes and disruptive changes while keeping existing copies alive. The two-Brain edge case suggested by one reader is outside ordinary membership (`prodigy/types.h:2731`).
- **High, elections.** `brain.h:41287,44951–44958,73094–73095`. Inventory or election clears previous evidence before a repeated report. A failed peer may be counted or receive mastership in that interval. Preserve unresolved failures until positive evidence arrives and check current peer inventory.
- **Medium, hanging and recovering devices.** `neuron/neuron.h:3287–3290,3312–3331` and `brain/brain.h:40245–40246`. A hanging probe holds up the batch, including other results. Success can stop repeats without clearing the master's earlier warning. Publish completed results independently, report missing progress and affected groups, and signal recovery. Elapsed time alone must never cause retirement.
- **Performance unknown.** `remote.bootstrap.h:2235,2248` and `neuron/storage.check.h:18,40–48`. A 4 KiB write every 10 s averages about 410 bytes/s per written mount. A fixed offset need not touch every stripe. Flush contention and tail latency require measurement. Compare 64, 128 and 256 KiB stripes with representative mixed reads and durable writes, with and without the probe. Record throughput and p99 and p99.9 read and flush latency before changing the default.

No other bugs seen outside these findings.

## Second reading

The independent branch review found that 93380355 (2026-12-27) compared a possibly anonymous Btrfs mount device number to its physical backing device. 94d22a90 compares canonical block sources and checks for exactly two NVMe disks before checking the data layout. Repeated the fixture syntax checks above with the same output. Documentation still passed 41 pages and `git diff --check c0ae978 HEAD` exited 0 with no output.

The review also confirmed that an unrelated **empty** volume group named prodigy presents the same evidence as a run interrupted after group creation. Even a group with no logical volumes could be allocated. Do not treat the signature checks as ownership proof. Rejecting all such groups would break automatic recovery after group creation. An explicit durable ownership marker and a policy for unmarked groups need agreement under rule 15. The watchdog case checks device presence, reset count, final state and QMP watchdog events. It does not independently prove that the guest armed the watchdog during shutdown.

The plain layout portion of the existing unit also ran on macOS, separately from the Linux-only image cases.

```
$ here="$PWD/prodigy/dev/tests" work="$PWD/.run" failed=0 bash -c "$(sed -n '/^# "disk speed extents"/,$p' prodigy/dev/tests/prodigy_bare_metal_disk_unit.sh)"; echo "status $?"
PASS bare_metal_layout_levels_two_equal_disks
PASS bare_metal_layout_uses_one_disk
PASS bare_metal_layout_keeps_32_gib_for_images
PASS bare_metal_layout_stripes_unequal_disks_as_wide_as_it_can
PASS bare_metal_layout_keeps_images_off_the_fastest_disks
PASS bare_metal_layout_ignores_a_slow_disk_without_room
status 0
```
