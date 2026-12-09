#pragma once

#include <prodigy/container.inplace.update.h>
#include <prodigy/neuron/container.storage.ownership.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// Reads the identity an in-place artifact root keeps across rename
// (prodigyContainerArtifactRootIdentity) from the filesystem.
static inline bool prodigyReadContainerArtifactRootIdentity(const char *path, uint64_t& identity)
{
  struct stat status = {};
  if (::lstat(path, &status) != 0 || S_ISDIR(status.st_mode) == false) return false;
  uint64_t subvolume = 0;
  if (uint64_t(status.st_ino) == prodigyBtrfsSubvolumeRootInode)
  {
    int root = ::open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) return false;
    subvolume = ProdigyStorageOwnership::subvolumeID(root);
    ::close(root);
  }
  identity = prodigyContainerArtifactRootIdentity(uint64_t(status.st_ino), subvolume);
  return true;
}
