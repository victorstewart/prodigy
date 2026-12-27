#pragma once

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <linux/dqblk_xfs.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/quota.h>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

#include <prodigy/bundle.artifact.h>

// Container storage as a plain directory on an XFS data mount.
//
//   <mount>/.prodigy/container-storage/            0700 root, lock and scan point
//   <mount>/.prodigy/container-storage/<name>.xfs  the grant, one XFS project
//   <mount>/.prodigy/container-storage/<name>.xfs/data  mounted at /storage
//
// The project's hard block limit is the grant. New entries inherit the
// project, and a container cannot leave it: the kernel changes a project ID
// only for the initial user namespace.
//
// On disk, ID 0 is the user the container's process runs as (runAsID), and a
// container that runs as another user than root has its root under that user's
// number. Every other ID is the container's own. The grant is mounted at the
// container's storage root through an ID mapping that adds its host ID range,
// so a successor with another range or another runAsID mounts the same data
// and owns it without touching one file. Set-user-ID files therefore belong
// to host root on disk: only the 0700 parent and the nosuid mount keep them
// out of reach. Keep both.
namespace ProdigyXFSStorage {
inline constexpr char parentName[] = ".prodigy/container-storage";
inline constexpr std::string_view grantSuffix = ".xfs";
inline constexpr std::string_view stagingPrefix = ".new-";
inline constexpr std::string_view retiredPrefix = ".dead-";
// Projects an administrator numbers by hand start low. Stay well above them.
inline constexpr uint32_t firstProject = 0x50000000;
inline constexpr uint64_t blockBytes = 512; // struct fs_disk_quota counts these

inline bool fail(const char *&error, const char *reason)
{
  error = reason;
  return false;
}

inline int quotaControl(int fd, unsigned command, uint32_t id, void *argument)
{
  return int(syscall(SYS_quotactl_fd, fd, QCMD(command, PRJQUOTA), id, argument));
}

// True only while the filesystem both counts and enforces project quotas.
// Without enforcement a limit is stored and silently ignored.
inline bool enforcesProjectQuota(int fd)
{
  struct statfs filesystem = {};
  if (fstatfs(fd, &filesystem) != 0 || filesystem.f_type != XFS_SUPER_MAGIC) return false;
  struct fs_quota_statv state = {};
  state.qs_version = FS_QSTATV_VERSION1;
  constexpr uint16_t required = FS_QUOTA_PDQ_ACCT | FS_QUOTA_PDQ_ENFD;
  return quotaControl(fd, Q_XGETQSTATV, 0, &state) == 0 && (state.qs_flags & required) == required;
}

inline bool enforcesProjectQuota(const std::string& mount)
{
  ProdigyBundleArtifactFD fd;
  fd = open(mount.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  return fd >= 0 && enforcesProjectQuota(fd);
}

struct Usage {
  uint64_t limit = 0;
  uint64_t used = 0;
};

inline bool readUsage(int fd, uint32_t project, Usage& usage)
{
  struct fs_disk_quota quota = {};
  usage = {};
  // No record yet: nothing is charged to this project and nothing limits it.
  if (quotaControl(fd, Q_XGETQUOTA, project, &quota) != 0) return errno == ENOENT;
  usage.limit = quota.d_blk_hardlimit * blockBytes;
  usage.used = quota.d_bcount * blockBytes;
  return true;
}

inline bool writeLimit(int fd, uint32_t project, uint64_t bytes)
{
  struct fs_disk_quota quota = {};
  quota.d_version = FS_DQUOT_VERSION;
  quota.d_flags = FS_PROJ_QUOTA;
  quota.d_id = project;
  quota.d_fieldmask = FS_DQ_BHARD | FS_DQ_BSOFT;
  quota.d_blk_hardlimit = bytes / blockBytes;
  return quotaControl(fd, Q_XSETQLIM, project, &quota) == 0;
}

// The project of a directory whose new entries inherit it, or 0.
inline uint32_t inheritedProject(int directory)
{
  struct fsxattr attributes = {};
  if (ioctl(directory, FS_IOC_FSGETXATTR, &attributes) != 0 || !(attributes.fsx_xflags & FS_XFLAG_PROJINHERIT)) return 0;
  return attributes.fsx_projid;
}

inline bool setInheritedProject(int directory, uint32_t project)
{
  struct fsxattr attributes = {};
  if (ioctl(directory, FS_IOC_FSGETXATTR, &attributes) != 0) return false;
  attributes.fsx_projid = project;
  attributes.fsx_xflags |= FS_XFLAG_PROJINHERIT;
  return ioctl(directory, FS_IOC_FSSETXATTR, &attributes) == 0;
}

// Growth promised to a grant before its limit rises, kept on the grant itself
// so that it survives a restart. 0 when there is none.
inline constexpr char reservedAttribute[] = "trusted.prodigy.reserved";

inline uint64_t readReserved(int grant)
{
  uint64_t bytes = 0;
  return fgetxattr(grant, reservedAttribute, &bytes, sizeof(bytes)) == ssize_t(sizeof(bytes)) ? bytes : 0;
}

inline int openDirectoryAt(int parent, const char *name)
{
  return openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

// The grants of one mount, held under an exclusive lock from the space check
// until the space is claimed. Loop images allocated on the same mount take it
// too, because a directory grant's unused bytes look free to them.
class Grants {
public:
  bool open(const std::string& mountPath, bool create, const char *&error)
  {
    path = mountPath + "/" + parentName;
    if (create)
    {
      std::error_code ignored;
      std::filesystem::create_directories(path, ignored);
    }
    directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat owner = {};
    if (directory < 0 || fstat(directory, &owner) != 0 || owner.st_uid != geteuid())
      return fail(error, "container storage directory is unavailable or not owned by Neuron");
    if ((owner.st_mode & 07777) != 0700 && fchmod(directory, 0700) != 0)
      return fail(error, "container storage directory cannot be made private");
    while (flock(directory, LOCK_EX) != 0)
      if (errno != EINTR) return fail(error, "container storage directory cannot be locked");
    return true;
  }

  int fd() const { return directory; }
  const std::string& root() const { return path; }

  // Calls visit(name, project, grant) for each directory grant, staged and
  // retired ones included: all of them hold a project, and may hold blocks.
  template <typename Visit>
  bool each(Visit&& visit, const char *&error) const
  {
    const int listing = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *stream = listing < 0 ? nullptr : fdopendir(listing);
    if (!stream)
    {
      if (listing >= 0) close(listing);
      return fail(error, "container storage directory cannot be listed");
    }
    bool ready = true;
    errno = 0;
    while (ready)
    {
      errno = 0;
      const struct dirent *entry = readdir(stream);
      if (!entry)
      {
        ready = errno == 0;
        break;
      }
      const std::string_view name(entry->d_name);
      if (!name.ends_with(grantSuffix)) continue;
      ProdigyBundleArtifactFD grant;
      grant = openDirectoryAt(directory, entry->d_name);
      if (grant < 0)
      {
        ready = errno == ENOENT;
        continue;
      }
      ready = visit(name, inheritedProject(grant), int(grant));
    }
    closedir(stream);
    return ready || fail(error, "container storage grants cannot be read");
  }

  // A limit reserves nothing. Admit `bytes` more only while the free space
  // also covers what every existing grant may still write. The filesystem's
  // own metadata grows with its data, so a small share is withheld.
  bool fits(uint64_t bytes, const char *&error) const
  {
    uint64_t promised = 0;
    if (enforcesProjectQuota(directory) &&
        !each([&](std::string_view, uint32_t project, int grant) {
          Usage usage;
          if (!project) return true;
          if (!readUsage(directory, project, usage)) return false;
          const uint64_t held = std::max(usage.limit, readReserved(grant));
          if (held > usage.used) promised += held - usage.used;
          return true;
        }, error)) return false;
    struct statvfs space = {};
    if (fstatvfs(directory, &space) != 0) return fail(error, "container storage free space is unavailable");
    const uint64_t free = uint64_t(space.f_bavail) * space.f_frsize;
    const uint64_t usable = free - free / 256;
    if (promised > usable || bytes > usable - promised)
    {
      errno = ENOSPC;
      return fail(error, "container storage does not fit beside the space already promised to other grants");
    }
    return true;
  }

  // Removes what an interrupted creation or deletion left. Neither name can
  // be a live grant, and the lock excludes a creation still in progress.
  void sweep() const
  {
    const char *ignored = nullptr;
    std::vector<std::string> stale;
    (void)each([&](std::string_view name, uint32_t, int) {
      if (name.starts_with(stagingPrefix) || name.starts_with(retiredPrefix)) stale.emplace_back(name);
      return true;
    }, ignored);
    for (const std::string& name : stale) erase(name);
  }

  void erase(const std::string& name) const
  {
    uint32_t project = 0;
    {
      ProdigyBundleArtifactFD grant;
      grant = openDirectoryAt(directory, name.c_str());
      if (grant >= 0) project = inheritedProject(grant);
    }
    std::error_code error;
    std::filesystem::remove_all(path + "/" + name, error);
    if (!error && project) (void)writeLimit(directory, project, 0);
  }

  bool freeProject(uint32_t& project, const char *&error) const
  {
    uint32_t highest = firstProject - 1;
    if (!each([&](std::string_view, uint32_t used, int) {
          if (used > highest) highest = used;
          return true;
        }, error)) return false;
    for (uint32_t candidate = highest + 1; candidate >= firstProject && candidate != UINT32_MAX; ++candidate)
    {
      Usage usage;
      if (!readUsage(directory, candidate, usage)) return fail(error, "project quota records are unavailable");
      // A project outside this directory may own files or a limit already.
      if (usage.limit || usage.used) continue;
      project = candidate;
      return true;
    }
    return fail(error, "no free project ID for container storage");
  }

private:
  ProdigyBundleArtifactFD directory;
  std::string path;
};

inline std::string mountOf(const std::string& grantPath)
{
  const std::string tail = std::string("/") + parentName + "/";
  const size_t at = grantPath.rfind(tail);
  return at == std::string::npos ? std::string() : grantPath.substr(0, at);
}

inline std::string nameOf(const std::string& grantPath)
{
  return grantPath.substr(grantPath.rfind('/') + 1);
}

// Builds the grant under a staging name and publishes it whole, so a grant
// that exists always has its project, its limit and its data directory.
inline bool create(const std::string& grantPath, uint64_t bytes, const char *&error)
{
  const std::string name = nameOf(grantPath), staging = std::string(stagingPrefix) + name;
  Grants grants;
  if (!grants.open(mountOf(grantPath), true, error)) return false;
  if (!enforcesProjectQuota(grants.fd())) return fail(error, "XFS container storage requires a mount with prjquota");
  grants.sweep();
  uint32_t project = 0;
  if (!grants.fits(bytes, error) || !grants.freeProject(project, error)) return false;

  bool ready = mkdirat(grants.fd(), staging.c_str(), 0711) == 0;
  ProdigyBundleArtifactFD grant, data;
  if (ready) grant = openDirectoryAt(grants.fd(), staging.c_str());
  ready = ready && grant >= 0 && fchmod(grant, 0711) == 0 && setInheritedProject(grant, project) &&
      writeLimit(grant, project, bytes) && mkdirat(grant, "data", 0755) == 0;
  if (ready) data = openDirectoryAt(grant, "data");
  ready = ready && data >= 0 && inheritedProject(data) == project && fsync(data) == 0 && fsync(grant) == 0 &&
      renameat2(grants.fd(), staging.c_str(), grants.fd(), name.c_str(), RENAME_NOREPLACE) == 0 && fsync(grants.fd()) == 0;
  if (ready) return true;
  const int saved = errno;
  grants.erase(staging);
  errno = saved;
  return fail(error, "could not create XFS container storage");
}

// Takes the grant's name away first, so an interrupted deletion is swept
// later and can never be mounted as a partial grant.
inline bool destroy(const std::string& grantPath, const char *&error)
{
  const std::string name = nameOf(grantPath), retired = std::string(retiredPrefix) + name;
  Grants grants;
  if (!grants.open(mountOf(grantPath), false, error)) return false;
  if (renameat2(grants.fd(), name.c_str(), grants.fd(), retired.c_str(), RENAME_NOREPLACE) != 0)
    return errno == ENOENT || fail(error, "could not retire XFS container storage");
  (void)fsync(grants.fd());
  grants.erase(retired);
  return true;
}

// Sets the grant's limit, or proves that it is exactly `bytes`. Reserve a
// larger one first. A limit that reaches the reservation, or a shrink, ends it.
inline bool enforceLimit(int grant, uint64_t bytes, bool apply)
{
  const uint32_t project = inheritedProject(grant);
  Usage usage;
  if (!bytes || project < firstProject || !enforcesProjectQuota(grant) || !readUsage(grant, project, usage)) return false;
  if (apply)
  {
    const uint64_t before = usage.limit, reserved = readReserved(grant);
    if (!writeLimit(grant, project, bytes)) return false;
    if (reserved && (bytes >= reserved || bytes < before) && fremovexattr(grant, reservedAttribute) != 0) return false;
  }
  return readUsage(grant, project, usage) && usage.limit == bytes;
}

// The limit of a mounted grant's directory, or 0.
inline uint64_t readLimit(int grant)
{
  const uint32_t project = inheritedProject(grant);
  Usage usage;
  return project >= firstProject && enforcesProjectQuota(grant) && readUsage(grant, project, usage) ? usage.limit : 0;
}

// Holds the space for a larger limit without raising it: the successor of a
// running container may need it only much later. Repeating it is free.
inline bool reserveGrowth(const std::string& grantPath, uint64_t bytes, const char *&error)
{
  Grants grants;
  Usage usage;
  if (!grants.open(mountOf(grantPath), false, error)) return false;
  ProdigyBundleArtifactFD grant;
  grant = openDirectoryAt(grants.fd(), nameOf(grantPath).c_str());
  const uint32_t project = grant < 0 ? 0 : inheritedProject(grant);
  if (!project || !readUsage(grants.fd(), project, usage)) return fail(error, "XFS container storage has no project quota");
  const uint64_t held = std::max({usage.limit, usage.used, readReserved(grant)});
  if (bytes <= held) return true;
  if (!grants.fits(bytes - held, error)) return false;
  return (fsetxattr(grant, reservedAttribute, &bytes, sizeof(bytes), 0) == 0 && fsync(grant) == 0) ||
         fail(error, "container storage growth cannot be recorded");
}

// The IDs on disk against the host's, one extent per line. ID 0 on disk is
// the user the container runs as, and trades places with its root.
inline std::string idMapping(uint32_t hostID, uint16_t runAsID)
{
  std::string mapping;
  auto extent = [&](uint32_t disk, uint32_t container, uint32_t count) {
    if (count) mapping += std::to_string(disk) + " " + std::to_string(hostID + container) + " " + std::to_string(count) + "\n";
  };
  constexpr uint32_t ids = 65'535;
  if (!runAsID) extent(0, 0, ids);
  else
  {
    extent(0, runAsID, 1);
    extent(1, 1, runAsID - 1u);
    extent(runAsID, 0, 1);
    extent(runAsID + 1u, runAsID + 1u, ids - runAsID - 1u);
  }
  return mapping;
}

// A user namespace with that mapping, for an idmapped mount. The child that
// carries it only sleeps: after a raw clone of a threaded process nothing
// else is safe.
inline int openMappingNamespace(uint32_t hostID, uint16_t runAsID)
{
  const pid_t child = pid_t(syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, nullptr, nullptr, nullptr, nullptr));
  if (child == 0)
    for (;;) syscall(SYS_ppoll, nullptr, 0, nullptr, nullptr, 0);
  if (child < 0) return -1;
  const std::string process = "/proc/" + std::to_string(child);
  const std::string mapping = idMapping(hostID, runAsID);
  bool ready = true;
  for (const char *file : {"/uid_map", "/gid_map"})
  {
    ProdigyBundleArtifactFD map;
    map = open((process + file).c_str(), O_WRONLY | O_CLOEXEC);
    ready = ready && map >= 0 && write(map, mapping.data(), mapping.size()) == ssize_t(mapping.size());
  }
  int fd = ready ? open((process + "/ns/user").c_str(), O_RDONLY | O_CLOEXEC) : -1;
  const int saved = errno;
  (void)kill(child, SIGKILL);
  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  errno = saved;
  return fd;
}

// Mounts the grant at `target` for a container whose IDs start at hostID and
// whose process runs as runAsID.
inline bool mountGrant(const std::string& grantPath, const std::string& target, uint32_t hostID, uint16_t runAsID,
                       const char *&error)
{
  if (!hostID || runAsID == UINT16_MAX) return fail(error, "XFS container storage refuses an identity ID mapping");
  ProdigyBundleArtifactFD space, tree;
  space = openMappingNamespace(hostID, runAsID);
  if (space < 0) return fail(error, "could not create the container storage ID mapping");
  tree = int(syscall(SYS_open_tree, AT_FDCWD, grantPath.c_str(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_SYMLINK_NOFOLLOW));
  struct mount_attr attributes = {};
  attributes.attr_set = MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
  attributes.userns_fd = uint64_t(int(space));
  if (tree < 0 || syscall(SYS_mount_setattr, int(tree), "", AT_EMPTY_PATH, &attributes, sizeof(attributes)) != 0)
    return fail(error, "could not map container storage ownership");
  if (syscall(SYS_move_mount, int(tree), "", AT_FDCWD, target.c_str(), MOVE_MOUNT_F_EMPTY_PATH) != 0)
    return fail(error, "could not mount XFS container storage");
  return true;
}
} // namespace ProdigyXFSStorage
