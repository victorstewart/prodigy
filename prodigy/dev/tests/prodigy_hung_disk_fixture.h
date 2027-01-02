#pragma once

#include <linux/magic.h>

// Only the fixture arms this one-shot rendezvous. Stop precisely between
// reserving A's first backing file and syncing it. The worker then calls the
// real fsync on the suspended device, without a synthetic delay or result.
static std::atomic<dev_t> suspendBeforeSync = 0;
static std::atomic<bool> diskSuspended = false;

static void requestDiskChange(const char *request)
{
  char ack = 0;
  if (::write(9, request, std::strlen(request)) != ssize_t(std::strlen(request)) ||
      ::read(8, &ack, 1) != 1 || ack != '.') ::_exit(1);
}

extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd)
{
  struct stat file = {};
  dev_t target = suspendBeforeSync.load();
  if (target && !::fstat(fd, &file) && file.st_dev == target && S_ISREG(file.st_mode) &&
      file.st_size >= (128LL << 20) && suspendBeforeSync.compare_exchange_strong(target, 0))
  {
    requestDiskChange("suspend\n");
    diskSuspended = true;
  }
  return __real_fsync(fd);
}

static int testHungDisk(TestSuite& suite)
{
  // No unwinding across pending coroutines on failure. The outer shell
  // observes EOF and always resumes the device before cleaning its mounts.
  auto check = [&](bool ok, const char *name) {
    if (!suite.require(ok, name)) ::_exit(1);
  };
  const auto work = std::filesystem::path(btrfsContainersRoot).parent_path();
  std::string paths;
  dev_t firstDevice = 0;
  for (const char *name : {"a", "b", "c"})
  {
    const auto path = work / name;
    struct stat info = {};
    struct statfs fs = {};
    check(std::filesystem::canonical(path) == path && !::stat(path.c_str(), &info) &&
          !::statfs(path.c_str(), &fs) && fs.f_type == XFS_SUPER_MAGIC && std::filesystem::is_empty(path),
          "hung_disk_private_xfs_mount");
    if (paths.empty()) firstDevice = info.st_dev;
    else paths += ':';
    paths += path.string();
  }
  check(::fcntl(8, F_SETFD, FD_CLOEXEC) == 0 && ::fcntl(9, F_SETFD, FD_CLOEXEC) == 0 &&
        !::setenv("PRODIGY_DEV_MODE", "1", 1) && !::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", paths.c_str(), 1),
        "hung_disk_fixture_channels_and_mounts");
  String failure;
  check(ContainerManager::prepareContainerStorageRoot(failure) && ContainerManager::bootContainerStorage(),
        "hung_disk_container_root");
  ArtifactRing ring;
  TestNeuron neuron = {};
  thisNeuron = &neuron;
  check(neuron.startForArtifactTest(btrfsString("store")), "hung_disk_worker_ready");
  Vector<String> mounts;
  ContainerManager::collectConfiguredContainerStorageMountPaths(mounts);
  check(mounts.size() == 3 && mounts[0].equals(String((work / "a").c_str())), "hung_disk_inventory");
  auto silent = [&] { return neuron.storageMountSilent(mounts[0]); };
  auto seed = [&](Container& member, uint128_t uuid, uint8_t fragment) {
    member.plan.uuid = uuid;
    member.plan.fragment = fragment;
    member.plan.isStateful = true;
    member.plan.config.applicationID = 62'994;
    member.plan.config.versionID = 1;
    member.plan.config.storageMB = 384;
    member.plan.config.containerBlobSHA256.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    member.plan.config.containerBlobBytes = 1234;
    check(prodigyDeriveContainerHostIDs(member.plan, member.userID, member.executionHostID), "hung_disk_member_ids");
    member.name.assignItoa(uuid);
  };
  auto measure = [&](const char *stage, const std::function<bool()>& done) {
    const auto start = std::chrono::steady_clock::now();
    const double gap = runRingMeasuringGaps(ring, done, 180'000);
    std::fprintf(stderr, "HUNG_DISK stage=%s elapsedMs=%.1f worstRingGapMs=%.1f failure=%s\n",
                 stage, millisecondsSince(start), gap, failure.c_str());
    check(!ring.timedOut && gap <= 50, "hung_disk_ring_responsive");
  };
  Container striped = {}, healthy = {}, restarted = {};
  seed(striped, 72001, 1);
  seed(healthy, 72002, 2);
  seed(restarted, striped.plan.uuid, striped.plan.fragment);
  // A cold start has a mapped execution owner and an empty cgroup.
  const auto empty = std::filesystem::path(ContainerStoreTestRoot::path()) / "hung-restart";
  check(std::filesystem::create_directory(empty) && (std::ofstream(empty / "cgroup.events") << "populated 0\n"),
        "hung_disk_cold_cgroup");
  restarted.cgroup = ::open(empty.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  check(restarted.cgroup >= 0, "hung_disk_open_cgroup");
  StorageStepTask first, next, restart;
  String firstFailure;
  suspendBeforeSync = firstDevice;
  bool launched = false, checking = false, removing = false;
  auto suspendedAt = std::chrono::steady_clock::now();
  measure("grant-and-remove", [&] {
    if (!launched)
    {
      launched = true;
      first.start([&] { return ContainerManager::prepareGrantedContainerStorageAsync(&striped, &firstFailure, false); });
    }
    check(!first.completed, "hung_disk_first_grant_still_waiting");
    if (!diskSuspended) return false;
    if (!checking)
    {
      checking = true;
      suspendedAt = std::chrono::steady_clock::now();
      neuron.driveStorageCheck();
      // Queued for all three disks, because A is not silent yet.
      next.start([&] { return ContainerManager::prepareGrantedContainerStorageAsync(&healthy, &failure, false); });
    }
    check(millisecondsSince(suspendedAt) <= 60'000, "hung_disk_healthy_work_within_one_minute");
    check(silent() || !next.completed, "hung_disk_new_grant_waits_until_the_disk_is_silent");
    if (!next.completed) return false;
    if (!removing)
    {
      check(next.result && healthy.storageLoopDevices.size() == 2 &&
            healthy.storageLoopDevices[0].mountPath.equals(mounts[1]) && healthy.storageLoopDevices[1].mountPath.equals(mounts[2]),
            "hung_disk_new_grant_uses_both_answering_mounts");
      healthy.deleteStorageOnCleanUp = true;
      ContainerManager::teardownContainerStorage(&healthy);
      removing = true;
    }
    return !healthy.storageTurnHeld;
  });
  check(healthy.storageRootPath.size() && !std::filesystem::exists(healthy.storageRootPath.c_str()), "hung_disk_healthy_root_removed");
  for (unsigned i : {1u, 2u})
  {
    String image;
    prodigyContainerStorageBackingFilePathForMount(mounts[i], healthy.name, image);
    check(!std::filesystem::exists(image.c_str()), "hung_disk_healthy_backing_removed");
  }
  check(millisecondsSince(suspendedAt) <= 60'000, "hung_disk_healthy_teardown_within_one_minute");
  requestDiskChange("resume\n");
  measure("first-resumed", [&] { return first.completed && !silent(); });
  if (!first.result) std::fprintf(stderr, "HUNG_DISK first grant: %s\n", firstFailure.c_str());
  check(first.result && striped.storageLoopDevices.size() == 3, "hung_disk_first_grant_finishes");

  // As on reboot the old mount and its autoclear loops go away. A fresh
  // Container has only the plan and the durable grant to recover from.
  const auto kept = std::filesystem::path(striped.storagePayloadPath.c_str()) / "kept";
  // The test process writes on behalf of the container.
  check((std::ofstream(kept) << "retained") && ::chown(kept.c_str(), striped.executionHostID, striped.executionHostID) == 0,
        "hung_disk_write_owned_data");
  check(!::umount2(striped.storageRootPath.c_str(), 0), "hung_disk_drop_old_mount");
  requestDiskChange("suspend\n");
  bool requested = false;
  auto waiting = std::chrono::steady_clock::now();
  measure("cold-wait", [&] {
    if (!silent()) return false;
    if (!requested)
    {
      requested = true;
      restart.start([&] { return ContainerManager::prepareGrantedContainerStorageAsync(&restarted, &failure, true); });
      waiting = std::chrono::steady_clock::now();
    }
    check(!restart.completed, "hung_disk_cold_restart_waits");
    return millisecondsSince(waiting) >= 2000;
  });
  requestDiskChange("resume\n");
  measure("cold-resumed", [&] { return restart.completed && !silent(); });
  std::string text;
  std::ifstream(kept) >> text;
  check(restart.result && restarted.storageLoopDevices.size() == 3 && text == "retained", "hung_disk_retains_data");
  restarted.deleteStorageOnCleanUp = true;
  ContainerManager::teardownContainerStorage(&restarted);
  runRingUntil(ring, [&] { return !restarted.storageTurnHeld && neuron.quiesceArtifactIOForTest(); });
  check(!ring.timedOut, "hung_disk_quiesced");
  ::close(std::exchange(restarted.cgroup, -1));
  thisNeuron = nullptr;
  return EXIT_SUCCESS;
}
