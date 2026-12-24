#pragma once

#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <linux/magic.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>

#include <prodigy/bundle.artifact.h>

// XFS's own ABI (fs/xfs/libxfs/xfs_fs.h). The kernel's exported headers do
// not carry it, and only xfsprogs' development package otherwise does.
struct ProdigyXFSHandleRequest {
  uint32_t fd;
  void *path;
  uint32_t openFlags;
  void *inputHandle;
  uint32_t inputLength;
  void *outputHandle;
  uint32_t *outputLength;
};
#if defined(__LP64__)
static_assert(sizeof(ProdigyXFSHandleRequest) == 56);
#endif
constexpr unsigned long prodigyXFSFDToHandle = _IOWR('X', 106, ProdigyXFSHandleRequest);
constexpr unsigned long prodigyXFSOpenByHandle = _IOWR('X', 107, ProdigyXFSHandleRequest);

// A loop device turns every flush into a full fsync of its backing file, and
// every write through an ordinary descriptor moves that file's timestamps. On
// XFS the pair commits the filesystem log once per flush, even when the write
// only replaced reserved, already written blocks. That commit costs several
// times the flush itself.
//
// A descriptor XFS opened by handle leaves the timestamps alone, so the same
// fsync commits the log only while the file has a real change in it, such as
// an extent written for the first time, and otherwise only flushes the disk.
// Every flush still reaches the disk before the loop reports it complete.
//
// Returns a descriptor for the same inode, or a negative one with errno when the backing
// is not on XFS or the kernel refuses. The ordinary descriptor is then equally
// durable, only slower. The image's modified time no longer advances.
static inline ProdigyBundleArtifactFD prodigyOpenXFSBackingWithoutTimestamps(int backing, const char *parentDirectory)
{
  ProdigyBundleArtifactFD refused, quiet;
  struct statfs filesystem = {};
  if (fstatfs(backing, &filesystem) != 0) return refused;
  if (filesystem.f_type != XFS_SUPER_MAGIC)
  {
    errno = EOPNOTSUPP;
    return refused;
  }

  alignas(uint64_t) unsigned char handle[64] = {};
  uint32_t length = sizeof(handle);
  ProdigyXFSHandleRequest request = {};
  request.fd = uint32_t(backing);
  request.outputHandle = handle;
  request.outputLength = &length;
  if (ioctl(backing, prodigyXFSFDToHandle, &request) != 0) return refused;

  // The kernel opens handles only through a directory of the same filesystem.
  ProdigyBundleArtifactFD directory;
  directory = open(parentDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (directory < 0) return refused;
  request = {};
  request.openFlags = O_RDWR;
  request.inputHandle = handle;
  request.inputLength = length;
  quiet = ioctl(directory, prodigyXFSOpenByHandle, &request);
  // This open ignores O_CLOEXEC.
  if (quiet < 0 || fcntl(quiet, F_SETFD, FD_CLOEXEC) != 0) return refused;

  struct stat original = {}, reopened = {};
  if (fstat(backing, &original) != 0 || fstat(quiet, &reopened) != 0) return refused;
  if (original.st_dev != reopened.st_dev || original.st_ino != reopened.st_ino)
  {
    errno = ESTALE;
    return refused;
  }
  return quiet;
}
