#pragma once

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <mntent.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <types/types.containers.h>
#include <prodigy/neuron/container.storage.layout.h>

// Notices container storage that has failed for good, which the machine
// itself survives: a failed disk makes XFS shut down and Btrfs read-only.
// Check each filesystem independently so a hung disk cannot stop the others.
constexpr static uint32_t prodigyStorageCheckIntervalMs = 10'000;
constexpr static uint32_t prodigyStorageCheckSilentMs = 20'000;
// A failure stands once this many checks in a row met it.
constexpr static uint32_t prodigyStorageCheckFailures = 3;
constexpr static uint32_t prodigyStorageFailureRepeatMs = 60'000;

class ProdigyStorageCheckResult
{
public:

  String path;
  int error = 0;
  bool managedVolume = false;
};

// Only the two LVM devices the installer mounts here must be writable
// from boot. A mount point alone says nothing about its owner.
static inline bool prodigyStorageVolumeMatches(const String& path, std::string_view name, std::string_view uuid)
{
  return uuid.starts_with("LVM-") &&
         ((path.equal(ContainerStoreRoot::productionContainers) && name == "prodigy-containers") ||
          (path.equal(prodigyDataVolumeMountPath) && name == "prodigy-data"));
}

// Called on the probe worker only after EROFS. Resolve mapper aliases by
// block device number. Ambiguous or unavailable inventory proves nothing.
static inline bool prodigyManagedStorageVolume(const String& path)
{
  if (!path.equal(ContainerStoreRoot::productionContainers) && !path.equal(prodigyDataVolumeMountPath)) return false;
  FILE *mounts = setmntent("/proc/thread-self/mounts", "r");
  if (!mounts) return false;
  struct mntent entry = {};
  char buffer[8192];
  std::string source;
  unsigned matches = 0;
  while (getmntent_r(mounts, &entry, buffer, sizeof(buffer)))
  {
    if (path.size() != strlen(entry.mnt_dir) || memcmp(path.data(), entry.mnt_dir, path.size()) != 0) continue;
    ++matches;
    source = entry.mnt_fsname;
  }
  const bool complete = feof(mounts) && !ferror(mounts);
  endmntent(mounts);
  struct stat device = {};
  if (!complete || matches != 1 || ::stat(source.c_str(), &device) != 0 || !S_ISBLK(device.st_mode)) return false;
  const auto dm = "/sys/dev/block/" + std::to_string(major(device.st_rdev)) + ":" +
                  std::to_string(minor(device.st_rdev)) + "/dm/";
  std::ifstream nameFile(dm + "name"), uuidFile(dm + "uuid");
  std::string name, uuid;
  return std::getline(nameFile, name) && std::getline(uuidFile, uuid) && prodigyStorageVolumeMatches(path, name, uuid);
}

// 0, or the error of using the filesystem at `path`. A data mount that holds
// container storage is also written and flushed, as its databases do.
static inline int prodigyCheckStorage(const String& path, bool planned = false)
{
  const std::string mount(reinterpret_cast<const char *>(path.data()), path.size());
  struct statvfs filesystem = {};
  if (::statvfs(mount.c_str(), &filesystem) != 0) return errno;
  if (filesystem.f_flag & ST_RDONLY) return EROFS;

  const std::string directory = mount + "/.prodigy";
  if (::access(directory.c_str(), F_OK) != 0)
  {
    if (errno != ENOENT) return errno;
    if (!planned) return 0;
    // Check writes even if the first grant stalls before creating its files.
    if (::mkdir(directory.c_str(), 0755) != 0 && errno != EEXIST) return errno;
  }
  const int fd = ::open((directory + "/storage-check").c_str(), O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return errno;
  char block[4096] = {};
  int error = 0;
  if (const ssize_t written = ::pwrite(fd, block, sizeof(block), 0); written != ssize_t(sizeof(block)))
    error = written < 0 ? errno : ENOSPC;
  else if (::fdatasync(fd) != 0) error = errno;
  ::close(fd);
  return error;
}

// One whole check of the filesystem at `result.path`, on its own worker.
static inline void prodigyRunStorageCheck(ProdigyStorageCheckResult& result, bool planned)
{
  result.error = prodigyCheckStorage(result.path, planned);
  if (result.error == EROFS) result.managedVolume = prodigyManagedStorageVolume(result.path);
}

// Only what a filesystem answers after its disk failed. A full, slow or
// hanging filesystem never counts: that machine may be healthy.
static inline bool prodigyStorageErrorIsFailure(int error)
{
  switch (error)
  {
    case EIO:
    case ENODEV:
    case ENXIO:
    case EROFS:
    case ESHUTDOWN:
    case EREMOTEIO:
    case EUCLEAN: // XFS and ext4 report corruption with it.
      return true;
    default:
      return false;
  }
}

class ProdigyStorageHealth
{
private:

  class Mount
  {
  public:

    String path;
    bool worked = false;
    uint32_t failures = 0;
    int error = 0;
  };

  Vector<Mount> mounts;

public:

  void note(const ProdigyStorageCheckResult& result)
  {
    auto it = std::find_if(mounts.begin(), mounts.end(), [&](const Mount& mount) { return mount.path.equals(result.path); });
    if (it == mounts.end())
    {
      mounts.emplace_back().path.assign(result.path);
      it = mounts.end() - 1;
    }
    it->error = result.error;
    it->worked = it->worked || result.error == 0;
    // Other filesystems can be intentionally read-only.
    const bool failed = prodigyStorageErrorIsFailure(result.error) &&
                        (result.error != EROFS || it->worked || result.managedVolume);
    it->failures = failed ? it->failures + 1 : 0;
  }

  // The first mount whose failure stands.
  bool failure(String& path, int& error) const
  {
    for (const Mount& mount : mounts)
    {
      if (mount.failures < prodigyStorageCheckFailures) continue;
      path.assign(mount.path);
      error = mount.error;
      return true;
    }
    return false;
  }
};

// What a detached worker owns: never the Neuron.
class ProdigyStorageCheckHandoff
{
public:

  int64_t startedMs = 0;
  ProdigyStorageCheckResult result;
  // The Ring can read the immutable path while the worker writes the error.
  std::atomic<bool> ready = false;
};
