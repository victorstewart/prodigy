# Bare-metal disk qualification

**Result** — Partly done. All 25 disk-image checks, 10 inventory checks and six C++ programs passed. LVM and first boot remain unverified. Do not provision from these results.

**Branch** — prodigy `codex/bare-metal-disks`, base `c0ae978018bbf71f2e90c3b99bc114060bdcdbd5`, last code commit `aad9aeb3`.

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

`sh prodigy/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh` printed the same ten PASS lines and exited 0. The Neuron test was written first. The first check was a source comparison. The Linux reproduction follows below.

```
$ git grep -nF 'result.error != EROFS || it->worked || result.managedVolume' -- prodigy/neuron/storage.check.h; echo "guard search status $?"
guard search status 1
$ git grep -nF 'result.error != EROFS || it->worked || result.managedVolume' -- prodigy/neuron/storage.check.h; echo "guard search status $?"
prodigy/neuron/storage.check.h:146:                        (result.error != EROFS || it->worked || result.managedVolume);
guard search status 0
```

## Not run

The LVM fixture stopped at its prerequisite check. Loop and Btrfs are present, but device-mapper, XFS and loadable modules are absent. The guest also lacks lvcreate, mkfs.xfs and the mapper control device. Although `container run --help` lists `-k, --kernel <path>`, the required launcher checks the pinned kernel digest and the runner specifies one instance file. A different boot kernel is unavailable in that turn. No kernel or instance changes. Real striped extensions on unequal disks, interruption recovery and missing-disk startup behavior still need a compatible disposable guest.

KVM is unavailable on this Mac and no VM may be nested. Run the new fixture only on Linux amd64 with a regular Ubuntu 26.04 cloud image (GPT partition 1 physically last, ext4), the built bootstrap unit, readable 4M OVMF firmware, user namespaces and KVM. Its arguments are the image and unit path. Set `PRODIGY_FIRST_BOOT_OVMF` to the firmware directory if necessary. The image needs the boothook tools at first boot. For installation provide any missing LVM, XFS, Btrfs and fdisk packages and dependencies in `PRODIGY_FIRST_BOOT_DEBS`. Private serial logs stay in the run's own directory under `.run` for diagnosis. No KVM guest was started.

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

## Linux qualification

The Linux base and original branch were c0ae9780 and 955a52e0. The image test in 2e711f11 (2026-12-27) misread the offset filesystem with dumpe2fs 1.47.4. Both revisions failed the same two checks. 89807bc predates this test. In an isolated copy, added diagnostics to the GPT and DOS cases before each assertion. Both partition sizes, filesystem sizes and retained contents were correct. The block count variable was empty. The test was wrong. aad9aeb3 reads the same superblock with the existing debugfs tool and retains the exact count, partition and content checks. The two focused cases and all 25 final checks passed.

```sh
bash prodigy/dev/tests/prodigy_bare_metal_disk_unit.sh
python3 tools/verify-docs.py
sed -n '/void prodigyAppendBareMetalStorageCommand(/,/)SH"_ctv/p' prodigy/remote.bootstrap.h | sed '1,/R"SH(/d;/^)SH"/,$d' > "$B/installer.sh"
dash -n "$B/installer.sh"
bash prodigy/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh
dash prodigy/dev/tests/prodigy_bare_metal_disk_inventory_unit.sh
```

Identical initial image results at base and branch, first and second labels below. The debug run used `dumpe2fs -h`, `e2fsck -fn` and `debugfs -R 'cat /kept'` with the fixture's offset, followed by `cmp`. Both layouts gave the same diagnostic.

```text
b6base image exit=1
b6 image exit=1
FAIL bare_metal_system_disk_gpt_shrinks_to_48_gib
FAIL bare_metal_system_disk_dos_shrinks_to_48_gib
sectors=100663296 blocks=
dumpe2fs: Unable to resolve '-h'
The filesystem on /dev/vdt is now 12581888 (4k) blocks long.
post-check exit=0
cmp exit=0
b6 diag exit=1
b6 sizes exit=0
b6 fixed-image exit=0
PASS bare_metal_system_disk_gpt_asks_for_one_restart
PASS bare_metal_system_disk_gpt_shrinks_to_48_gib
PASS bare_metal_system_disk_gpt_reports_and_ends_the_shutdown
PASS bare_metal_system_disk_gpt_runs_once
PASS bare_metal_system_disk_dos_asks_for_one_restart
PASS bare_metal_system_disk_dos_shrinks_to_48_gib
PASS bare_metal_system_disk_dos_reports_and_ends_the_shutdown
PASS bare_metal_system_disk_dos_runs_once
PASS bare_metal_system_disk_leaves_a_busy_system_alone
PASS bare_metal_system_disk_keeps_the_partition_when_e2fsck_fails
PASS bare_metal_system_disk_keeps_the_partition_when_resize2fs_fails
PASS bare_metal_system_disk_needs_ext4
PASS bare_metal_system_disk_needs_112_gib
PASS bare_metal_system_disk_needs_to_be_the_last_partition
PASS bare_metal_system_disk_needs_a_nearly_empty_system
PASS bare_metal_system_disk_leaves_a_slower_system_disk
PASS bare_metal_system_disk_ignores_slower_disks
PASS bare_metal_system_disk_starts_normally_when_a_restart_is_refused
PASS bare_metal_system_disk_starts_normally_when_the_restart_does_not_come
PASS bare_metal_layout_levels_two_equal_disks
PASS bare_metal_layout_uses_one_disk
PASS bare_metal_layout_keeps_32_gib_for_images
PASS bare_metal_layout_stripes_unequal_disks_as_wide_as_it_can
PASS bare_metal_layout_keeps_images_off_the_fastest_disks
PASS bare_metal_layout_ignores_a_slow_disk_without_room
```

The first two syntax checks exited 127 (`dash: command not found`). The guest package mirror was unavailable. Built dash 0.5.13.5 inside the guest after verifying the source archive against the Debian source manifest. `./configure --prefix=/root/build/dash-tools/usr; make -j6` exited 0. Both extracted scripts then passed `dash -n` with no output. The new inventory test ran with the original bootstrap header as well. Its eight expected base failures and two successful controls matched the earlier simulation above. The branch passed under both Bash and dash. Documentation output was identical on both revisions.

```text
b6base docs exit=0
b6 docs exit=0
PASS: 41 documentation pages; local links, anchors, JSON and shell examples; README 389 words
b6 base-syntax exit=0
b6 syntax exit=0
b6base inventory exit=1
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
b6 inventory exit=0
b6 posix exit=0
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
```

### Guest storage capabilities

```sh
grep device-mapper /proc/misc
grep -w xfs /proc/filesystems
zgrep -E 'BLK_DEV_DM|XFS_FS|BTRFS_FS|BLK_DEV_LOOP' /proc/config.gz
zgrep -E 'CONFIG_(MD|BLK_DEV_DM|XFS_FS|XFS_QUOTA|BTRFS_FS|BLK_DEV_LOOP|MODULES)[ =]' /proc/config.gz
bash prodigy/dev/tests/prodigy_bare_metal_disk_fixture.sh
```

```text
b6 dm exit=1
b6 xfs exit=1
b6 configfs exit=0
CONFIG_BLK_DEV_LOOP=y
CONFIG_BLK_DEV_LOOP_MIN_COUNT=8
# CONFIG_XFS_FS is not set
CONFIG_BTRFS_FS=y
CONFIG_BTRFS_FS_POSIX_ACL=y
# CONFIG_BTRFS_FS_RUN_SANITY_TESTS is not set
# CONFIG_VXFS_FS is not set
b6 kernel exit=0
# CONFIG_MODULES is not set
CONFIG_BLK_DEV_LOOP=y
# CONFIG_MD is not set
# CONFIG_XFS_FS is not set
CONFIG_BTRFS_FS=y
b6 lvm exit=77
SKIP: the bare metal disk fixture needs root, LVM and device-mapper inside a disposable Linux boundary
```

### C++ runs

On Linux 7.1.3-appledev aarch64, Clang 22.1.6, root in a disposable Apple Container with six CPUs and 24 GiB. Each revision used a separate source archive under `$B/src` and a separate build. The following commands use `$B=/root/build/<label>` for the corresponding output label. The local package cache was seeded from the runner. Ninja ran with a memory guard. Each test used a fresh mount and network namespace, checked against the guest parent, with private temporary mounts and loopback up.

```sh
export CC=clang CXX=clang++ CMAKE_BUILD_PARALLEL_LEVEL=6 CARGO_BUILD_JOBS=6 MAKEFLAGS=-j6 DEPOS_LINUX_ISOLATION=host
cmake -S "$B/src/prodigy/dev" -B "$B/build" -GNinja \
  -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics \
  -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$B/lb" -DDEPOS_ROOT="$B/depos-root" \
  -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$B/release-depofiles" \
  -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Release -DPROJECT_ENABLE_TESTS=ON \
  -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL
# In each test namespace, from "$B/build", with the unit name in $unit.
# A suffix after ".unit" or "_unit" gives PRODIGY_TEST_ONLY. Otherwise it was unset.
bash "$B/src/prodigy/dev/tests/prodigy_test_pid_namespace.sh" "$B/build/$unit"
```

```sh
# b6base before and after transplanting the new assertions
ninja -C "$B/build" -j6 -k0 prodigy_neuron_runtime_fixes_unit
# b6
ninja -C "$B/build" -j6 -k0 prodigy_neuron_runtime_fixes_unit prodigy_machine_hardware_unit prodigy_remote_bootstrap_unit prodigy_provider_rack_unit prodigy_vultr_http_unit prodigy_pingpong_container_artifact
ninja -C "$B/build" -j6 -k0 prodigy_brain_replication_credentials_unit
```

All configurations and builds exited 0. Basics a3d0fa0b. The hardware unit used an isolated virtual Ethernet pair. Replication compiled alone. `nm -C` showed malloc and mi_malloc at one address in each executable. The old prefix is the branch test on the base, omitting the new volume classifier and third result field because the old probe only knew path and error. The base failed precisely the two installed-volume expectations. All six final programs exited 0. No other failure called for comparison with 89807bc. No speed measurements, provider calls or real-device changes.

```text
b6base prodigy_neuron_runtime_fixes_unit exit=0
passed=239 failed=0
b6base old-prodigy_neuron_runtime_fixes_unit exit=1
FAIL: only the installed logical volumes must be writable from the first check
FAIL: only the installed logical volumes must be writable from the first check
passed=267 failed=2
b6 prodigy_neuron_runtime_fixes_unit exit=0
passed=269 failed=0
b6 prodigy_machine_hardware_unit exit=0
b6 prodigy_remote_bootstrap_unit exit=0
b6 prodigy_provider_rack_unit exit=0
b6 prodigy_vultr_http_unit exit=0
b6 prodigy_brain_replication_credentials_unit exit=0
```

### Replication test coverage

The final replication program exited 0 with three Neuron wormhole checks skipped. The PID wrapper creates a private init inside the test's network namespace. The guard compares against that init and prints the message below. The outer runner separately verified that the test namespace differed from the guest parent. The dedicated XDP attachment fixture is outside this task's test list.

```text
SKIP: neuron wormhole checks refused (running in the host network namespace); prodigy_brain_neuron_wormholes_isolated_unit.sh runs them
```

### Follow-up on the skipped checks

On Prodigy `fce7b85e`, the dedicated runner completed the checks skipped by the general replication program. The Mac's pinned Apple guest ran Linux 7.1.3-appledev on aarch64, Clang 22.1.6, six CPUs and 24 GiB. The outer runner verified a separate network and mount namespace, mounted a private BPF filesystem and entered a PID namespace and delegated scope. The repository runner then created its own private namespaces and test interface. The two allocator symbols shared an address.

```text
$ cmake -S "$src/prodigy/dev" -B "$build" -GNinja -DPRODIGY_DEV_BASICS_SOURCE_MODE=LOCAL -DPRODIGY_BASICS_LOCAL_REPO_DIR=/mnt/basics -DPRODIGY_BASICS_LOCAL_BUILD_ROOT="$top/lb" -DPROJECT_ENABLE_TESTS=ON -DCMAKE_JOB_POOLS=compilers=2 -DCMAKE_JOB_POOL_COMPILE=compilers -DPRODIGY_DEPOS_GIT_URL=file:///root/depos -DDEPOS_ROOT="$DEPOS_ROOT" -DPRODIGY_RELEASE_DEPOFILE_CACHE_DIR="$top/release" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
-- Configuring done (48.8s)
$ ninja -C "$build" -j6 -k0 prodigy_brain_replication_credentials_unit
build rc=0
$ PRODIGY_DEV_ALLOW_BPF_ATTACH=1 bash "$src/prodigy/dev/tests/prodigy_brain_neuron_wormholes_isolated_unit.sh" "$build/prodigy_brain_replication_credentials_unit"
NEURON_WORMHOLES_RESULT passed=76 failed=0
exit=0
```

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

An independent follow-up review verified the disk test blob and found that the replication exit code omitted the three skipped XDP checks. Added the guard output and its namespace context above.
