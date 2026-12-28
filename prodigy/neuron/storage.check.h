#pragma once

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <types/types.containers.h>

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
};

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
    // An operator can mount a filesystem read-only.
    const bool failed = prodigyStorageErrorIsFailure(result.error) && (result.error != EROFS || it->worked);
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
