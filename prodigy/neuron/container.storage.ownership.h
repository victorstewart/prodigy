#pragma once

#include <prodigy/bundle.artifact.h>
#include <services/bitsery.h>
#include <linux/btrfs.h>
#include <linux/openat2.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/syscall.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

// Neuron owns the private loop filesystem before the application starts. A
// replacement changes its execution UID; the entire data subvolume must move
// to that UID, not just its root. Keep the original subvolume until logical
// readback has qualified the replacement. No application path is an input.
namespace ProdigyStorageOwnership {
struct Receipt {
  uint32_t version = 1;
  uint128_t container = 0;
  uint64_t deployment = 0;
  String artifact;
  uint64_t artifactBytes = 0;
  uint128_t filesystem = 0;
  uint64_t source = 0;
  uint64_t copy = 0;
  uint32_t sourceUID = 0;
  uint32_t targetUID = 0;
  uint8_t phase = 0; // 0: source sealed, 1: snapshot, 2: verified, 3: exchanged
  String manifest;
};
template <typename S> static void serialize(S&& s, Receipt& r) {
  s.value4b(r.version); s.value16b(r.container); s.value8b(r.deployment);
  s.text1b(r.artifact, 64); s.value8b(r.artifactBytes);
  s.value16b(r.filesystem); s.value8b(r.source); s.value8b(r.copy);
  s.value4b(r.sourceUID); s.value4b(r.targetUID); s.value1b(r.phase);
  s.text1b(r.manifest, 64);
}
#if defined(PRODIGY_STORAGE_OWNERSHIP_TESTING)
static size_t rememberedLevels = 65'536;
static uint8_t interruptAfterPhase = 255;
static inline bool checkpoint(uint8_t phase) {
  if (interruptAfterPhase != phase) return true;
  interruptAfterPhase = 255;
  return false;
}
#else
static constexpr size_t rememberedLevels = 65'536;
static inline bool checkpoint(uint8_t) { return true; }
#endif
struct Entry { std::string path; struct stat metadata {}; };
struct Tree {
  std::vector<Entry> entries;
  std::vector<std::string> sockets; // Bound by a process that is gone: not data.
  uint32_t priorUID = 0; // The first owner to replace, below the top directory if there is one.
  uint32_t topUID = 0;   // The top directory's owner, if it is to be replaced.
  String manifest;
};
// Whose files may move to the target user. Container root can give files to
// other users of its namespace: only a tree that is all its own, as one host
// user, moves. A container with a runAsID has no capability and can only ever
// have written as that user.
struct Owners {
  static constexpr int32_t unknown = -1;
  uint32_t target;
  uint16_t runAsID;
  int32_t previous; // runAsID of the container that last had the storage

  Owners(uint32_t target, uint16_t runAsID = 0, int32_t previous = unknown)
      : target(target), runAsID(runAsID), previous(previous) {}
  bool valid() const { return runAsID < 65'535 && target > runAsID && (target - runAsID) % 65'535 == 0; }
  bool holds(const struct stat& metadata) const {
    if (runAsID) return metadata.st_uid == target && metadata.st_gid == target;
    return metadata.st_uid >= target && metadata.st_uid - target < 65'535 &&
        metadata.st_gid >= target && metadata.st_gid - target < 65'535;
  }
  // Prodigy gives the top directory to each container it starts, so without
  // the previous plan (a restart) its owner still tells that runAsID.
  void resolve(const struct stat& top) {
    if (previous == unknown) previous = holds(top) ? runAsID : int32_t(top.st_uid % 65'535);
  }
  bool singleUser() const { return runAsID && previous > 0; }
  // Older Neurons did not convert the files of runAsID containers, so those of
  // several generations can lie side by side. Each is known by its user inside
  // the container: root, the previous runAsID or the next one.
  const char *refusal(uint32_t uid, uint32_t& prior) const {
    const uint32_t user = uid % 65'535;
    if (uid < 65'535 || (previous <= 0 && (user || (prior && prior != uid))))
      return "it does not belong to the user that owns the rest of the storage";
    if (user && user != uint32_t(previous) && user != runAsID) return "it belongs to a user this application did not run as";
    if (!prior) prior = uid;
    return nullptr;
  }
};
// What a conversion takes: it lists every entry and reads all data back.
static constexpr size_t maximumEntries = 100'000;
static constexpr uint32_t maximumExtents = 100'000;
static constexpr uint64_t maximumLogicalBytes = 8ULL << 30;
static inline bool fail(String *error, const char *message) {
  if (error) error->assign(message);
  return false;
}
// Names the refused entry as the application sees it. The application chose
// the name, so what a report could not print is escaped and a long one is cut.
static inline bool refuse(String *error, const std::string& path, const char *reason) {
  if (!error) return false;
  error->assign("storage ownership cannot move /storage");
  if (!path.empty()) error->append('/');
  constexpr char hex[] = "0123456789abcdef";
  for (size_t index = 0; index < path.size(); ++index) {
    if (index == 512) { error->append("..."_ctv); break; }
    const uint8_t byte = uint8_t(path[index]);
    if (byte >= 0x20 && byte != 0x7f && byte != '\\') { error->append(char(byte)); continue; }
    error->append("\\x"_ctv); error->append(hex[byte >> 4]); error->append(hex[byte & 15]);
  }
  error->append(": "_ctv);
  error->append(reinterpret_cast<const uint8_t *>(reason), strlen(reason));
  return false;
}
static inline const char *unsafeEntry(const struct stat& metadata, bool singleUser = false) {
  if (!S_ISDIR(metadata.st_mode) && !S_ISREG(metadata.st_mode)) return "only directories and regular files can change owner";
  if (metadata.st_mode & 07000) return "it has a set-ID or sticky mode bit";
  if (!singleUser && metadata.st_mode & 0022) return "it is writable by its group or by others";
  if (!metadata.st_uid || metadata.st_uid != metadata.st_gid) return "its user and group are not the application's";
  if (S_ISREG(metadata.st_mode) && metadata.st_nlink > 1) return "it has more than one hard link";
  return nullptr;
}
static inline int openEntry(int root, const std::string& path, bool directory) {
  if (path.empty()) return dup(root);
  open_how how {};
  how.flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (directory ? O_DIRECTORY : 0); // Never wait for a FIFO's writer.
  how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
  return int(syscall(SYS_openat2, root, path.c_str(), &how, sizeof(how)));
}
// live: an application still runs on the tree, so entries come and go.
static inline bool collect(int root, int directory, const std::string& prefix,
                           dev_t device, const Owners& owners, Tree& tree, String *error, bool live) {
  if (std::count(prefix.begin(), prefix.end(), '/') > 32)
    return refuse(error, prefix, "it is nested too deeply");
  if (tree.entries.size() >= maximumEntries)
    return refuse(error, prefix, "the storage has more than 100000 files and directories");
  struct stat metadata {};
  if (fstat(directory, &metadata) || metadata.st_dev != device)
    return refuse(error, prefix, "it is not on the storage's own filesystem");
  if (live && !metadata.st_nlink) return true;
  if (const char *reason = unsafeEntry(metadata, owners.singleUser())) return refuse(error, prefix, reason);
  // UID conversion would otherwise silently change named ACL/capability
  // semantics. Ordinary application-owned trees require no conversion.
  for (const char *attribute : {"security.capability", "system.posix_acl_access", "system.posix_acl_default"}) {
    ssize_t bytes = fgetxattr(directory, attribute, nullptr, 0);
    if (bytes > 0 || (bytes < 0 && errno != ENODATA && errno != ENOTSUP))
      return refuse(error, prefix, "it has an access control list or file capabilities");
  }
  if (metadata.st_uid != owners.target) {
    // The top directory may belong to a later container than the files.
    if (const char *reason = owners.refusal(metadata.st_uid, prefix.empty() ? tree.topUID : tree.priorUID))
      return refuse(error, prefix, reason);
  }
  tree.entries.push_back({prefix, metadata});
  if (S_ISREG(metadata.st_mode)) return true;
  DIR *stream = fdopendir(openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (!stream) return refuse(error, prefix, "the directory cannot be read");
  std::vector<std::string> names;
  errno = 0;
  while (dirent *entry = readdir(stream)) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    names.emplace_back(entry->d_name);
  }
  const int readError = errno;
  closedir(stream);
  if (readError) return refuse(error, prefix, "the directory cannot be read");
  std::sort(names.begin(), names.end());
  for (const auto& name : names) {
    std::string path = prefix.empty() ? name : prefix + "/" + name;
    struct stat childMetadata {};
    if (fstatat(directory, name.c_str(), &childMetadata, AT_SYMLINK_NOFOLLOW)) {
      if (live && errno == ENOENT) continue;
      return refuse(error, path, "its metadata cannot be read");
    }
    const bool plain = S_ISDIR(childMetadata.st_mode) || S_ISREG(childMetadata.st_mode);
    if (S_ISSOCK(childMetadata.st_mode)) { tree.sockets.push_back(path); continue; }
    if (!plain) return refuse(error, path, unsafeEntry(childMetadata));
    int child = openEntry(root, path, false);
    if (child < 0) {
      if (live && errno == ENOENT) continue;
      return refuse(error, path, "it cannot be opened");
    }
    bool ready = collect(root, child, path, device, owners, tree, error, live);
    close(child);
    if (!ready) return false;
  }
  return true;
}
// Whether the application already owns every entry. Each restart asks this of
// whatever the application made, so there is no limit on it: one directory is
// open at a time, and of those above it only the position to go on from is
// kept. That is kept for the nearest rememberedLevels; further up, the place
// is found again by the inode of the directory just left.
static inline bool ownsEverything(int root, const Owners& owners, bool& owned, String *error) {
  struct Level { ino_t inode; long position; };
  std::deque<Level> above;
  size_t depth = 0;
  struct stat here {};
  DIR *stream = nullptr;
  bool ready = !fstat(root, &here);
  const dev_t device = here.st_dev;
  auto enter = [&](int directory, ino_t inode) {
    DIR *opened = directory >= 0 && !fstat(directory, &here) && here.st_dev == device && (!inode || here.st_ino == inode)
        ? fdopendir(directory) : nullptr;
    if (!opened && directory >= 0) close(directory);
    if (stream) closedir(stream);
    stream = opened;
    return opened != nullptr;
  };
  constexpr int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
  owned = owners.holds(here);
  ready = ready && enter(openat(root, ".", flags), here.st_ino);
  while (ready && owned) {
    errno = 0;
    if (dirent *entry = readdir(stream)) {
      if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
      struct stat metadata {};
      ready = !fstatat(dirfd(stream), entry->d_name, &metadata, AT_SYMLINK_NOFOLLOW);
      owned = !ready || owners.holds(metadata);
      if (!ready || !owned || !S_ISDIR(metadata.st_mode) || metadata.st_dev != device) continue;
      above.push_back({here.st_ino, telldir(stream)});
      if (above.size() > rememberedLevels) above.pop_front();
      ++depth;
      ready = enter(openat(dirfd(stream), entry->d_name, flags), metadata.st_ino);
      continue;
    }
    ready = !errno;
    if (!ready || !depth) break;
    --depth;
    const ino_t left = here.st_ino;
    ready = enter(openat(dirfd(stream), "..", flags), above.empty() ? 0 : above.back().inode);
    if (ready && !above.empty()) {
      seekdir(stream, above.back().position);
      above.pop_back();
    } else if (ready) {
      dirent *entry;
      while ((entry = readdir(stream)) && entry->d_ino != left) {}
      ready = entry != nullptr;
    }
  }
  if (stream) closedir(stream);
  return ready || fail(error, "storage ownership cannot be read from every directory");
}
// Hands each of a file's data extents to visit, within what may be read back.
template <typename Visit>
static inline const char *walkExtents(int file, off_t size, uint64_t& logicalBytes, Visit&& visit) {
  constexpr const char *unreadable = "its data cannot be read back";
  off_t offset = 0;
  uint32_t extents = 0;
  while (offset < size) {
    errno = 0;
    const off_t start = lseek(file, offset, SEEK_DATA);
    if (start >= size || (start < 0 && errno == ENXIO)) return nullptr;
    const off_t end = start < 0 ? -1 : std::min(lseek(file, start, SEEK_HOLE), size);
    if (start < offset || end <= start) return unreadable;
    if (++extents > maximumExtents) return "the file has more than 100000 data extents";
    if (uint64_t(end - start) > maximumLogicalBytes - logicalBytes) return "the storage holds more than 8 GiB of data";
    logicalBytes += uint64_t(end - start);
    if (!visit(start, end)) return unreadable;
    offset = end;
  }
  return nullptr;
}
static inline bool inspect(int root, Owners owners, Tree& tree, bool hash, String *error, bool ownershipOnly = false, bool live = false) {
  tree = {};
  struct stat metadata {};
  if (fstat(root, &metadata) || !S_ISDIR(metadata.st_mode))
    return fail(error, "storage ownership payload is not a directory");
  if (ownershipOnly) {
    bool owned = false;
    if (!ownsEverything(root, owners, owned, error)) return false;
    tree.priorUID = !owned;
    return true;
  }
  owners.resolve(metadata);
  if (!collect(root, root, "", metadata.st_dev, owners, tree, error, live)) return false;
  if (!tree.priorUID) tree.priorUID = tree.topUID;
  if (!hash) return true;
  EVP_MD_CTX *digest = EVP_MD_CTX_new();
  if (!digest) return fail(error, "storage ownership digest allocation failed");
  bool ready = EVP_DigestInit_ex(digest, EVP_sha256(), nullptr) == 1;
  uint64_t logicalBytes = 0;
  std::array<uint8_t, 65536> bytes {};
  for (const auto& entry : tree.entries) {
    const bool directory = S_ISDIR(entry.metadata.st_mode);
    std::string identity = std::to_string(entry.path.size()) + ":" + entry.path + ":" +
        std::to_string(entry.metadata.st_mode & 0777) + ":" +
        std::to_string(directory ? 0 : entry.metadata.st_size) + (directory ? ":d\n" : ":f\n");
    ready = ready && EVP_DigestUpdate(digest, identity.data(), identity.size()) == 1;
    if (directory) continue;
    int file = openEntry(root, entry.path, false);
    if (file < 0) { ready = false; break; }
    // HSE reserves very large sparse files. Hash the size and the kernel's
    // data extents, including their offsets; do not materialize or read holes.
    const char *reason = walkExtents(file, entry.metadata.st_size, logicalBytes, [&](off_t start, off_t end) {
      std::string extent = std::to_string(start) + ":" + std::to_string(end - start) + "\n";
      bool same = EVP_DigestUpdate(digest, extent.data(), extent.size()) == 1;
      off_t position = start;
      while (same && position < end) {
        ssize_t count = pread(file, bytes.data(), size_t(std::min<off_t>(bytes.size(), end - position)), position);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        position += count;
        same = EVP_DigestUpdate(digest, bytes.data(), size_t(count)) == 1;
      }
      return same;
    });
    close(file);
    if (reason) { EVP_MD_CTX_free(digest); return refuse(error, entry.path, reason); }
  }
  std::array<uint8_t, 32> hashBytes {};
  unsigned size = 0;
  ready = ready && EVP_DigestFinal_ex(digest, hashBytes.data(), &size) == 1 && size == hashBytes.size();
  EVP_MD_CTX_free(digest);
  if (!ready) return fail(error, "storage ownership logical readback failed");
  constexpr char hex[] = "0123456789abcdef";
  for (uint8_t byte : hashBytes) { tree.manifest.append(hex[byte >> 4]); tree.manifest.append(hex[byte & 15]); }
  return true;
}
// Whether transfer() would take this storage, asked while its application
// still runs: a refusal must come before that application is stopped. A
// socket is not a refusal, transfer() leaves it behind. Like transfer(), it
// opens every entry, which takes seconds on a large tree: never on the Ring.
static inline bool transferable(int root, const Owners& owners, String *error) {
  Tree tree;
  // The first look may lose its way in a changing tree; the second names why.
  if (inspect(root, owners, tree, false, nullptr, true) && !tree.priorUID) return true;
  if (!inspect(root, owners, tree, false, error, false, true)) return false;
  uint64_t logicalBytes = 0;
  for (const auto& entry : tree.entries) {
    if (!S_ISREG(entry.metadata.st_mode)) continue;
    int file = openEntry(root, entry.path, false);
    if (file < 0 && errno == ENOENT) continue;
    const char *reason = file < 0 ? "it cannot be opened" :
        walkExtents(file, entry.metadata.st_size, logicalBytes, [](off_t, off_t) { return true; });
    if (file >= 0) close(file);
    if (reason) return refuse(error, entry.path, reason);
  }
  return true;
}
static inline bool normalize(int root, uint32_t source, const Owners& owners, String *error) {
  const uint32_t target = owners.target;
  Tree tree;
  // The top directory is converted last, so it may be the only one left.
  if (!inspect(root, owners, tree, false, error) ||
      (owners.previous <= 0 && tree.priorUID && tree.priorUID != source && tree.priorUID != tree.topUID))
    return fail(error, "storage ownership copy identity differs");
  for (auto it = tree.entries.rbegin(); it != tree.entries.rend(); ++it) {
    int file = openEntry(root, it->path, S_ISDIR(it->metadata.st_mode));
    struct stat now {};
    bool ready = file >= 0 && !fstat(file, &now) && now.st_ino == it->metadata.st_ino &&
        now.st_dev == it->metadata.st_dev && now.st_uid == it->metadata.st_uid &&
        !fchown(file, target, target) && !fchmod(file, it->metadata.st_mode & 0777) && !fsync(file);
    if (file >= 0) close(file);
    if (!ready) return fail(error, "storage ownership copy normalization failed");
  }
  for (const auto& path : tree.sockets) {
    const size_t slash = path.rfind('/');
    int parent = openEntry(root, slash == std::string::npos ? std::string() : path.substr(0, slash), true);
    bool ready = parent >= 0 && !unlinkat(parent, path.c_str() + (slash == std::string::npos ? 0 : slash + 1), 0) && !fsync(parent);
    if (parent >= 0) close(parent);
    if (!ready) return fail(error, "storage ownership copy normalization failed");
  }
  return true;
}
static inline bool filesystemID(int root, uint128_t& identity) {
  btrfs_ioctl_fs_info_args info {};
  if (ioctl(root, BTRFS_IOC_FS_INFO, &info)) return false;
  memcpy(&identity, info.fsid, sizeof(identity));
  return identity != 0;
}
static inline uint64_t subvolumeID(int root) {
  btrfs_ioctl_get_subvol_info_args info {};
  // Linux 7.x returns 1, with the info filled in, for every subvolume below
  // the top level: the positive btrfs_search_slot result for its backref
  // leaks out. Only a negative result is a failure.
  return ioctl(root, BTRFS_IOC_GET_SUBVOL_INFO, &info) < 0 ? 0 : info.treeid;
}
static inline bool writeReceipt(int root, const std::string& name, Receipt& receipt, String *error) {
  String encoded;
  if (!BitseryEngine::serialize(encoded, receipt)) return fail(error, "storage ownership receipt encoding failed");
  const std::string temporary = name + ".pending";
  int file = openat(root, temporary.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  struct stat metadata {};
  bool ready = file >= 0 && !fstat(file, &metadata) && S_ISREG(metadata.st_mode) &&
      metadata.st_uid == geteuid() && metadata.st_nlink == 1 && !(metadata.st_mode & 0077) && !ftruncate(file, 0);
  size_t written = 0;
  while (ready && written < encoded.size()) {
    ssize_t count = write(file, encoded.data() + written, encoded.size() - written);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) { ready = false; break; }
    written += size_t(count);
  }
  ready = ready && !fsync(file);
  if (file >= 0) close(file);
  if (!ready || renameat(root, temporary.c_str(), root, name.c_str()) || fsync(root))
    return fail(error, "storage ownership receipt publication failed");
  return true;
}
static inline bool readReceipt(int root, const std::string& name, Receipt& receipt, bool& exists, String *error) {
  int file = openat(root, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  exists = file >= 0;
  if (file < 0) return errno == ENOENT || fail(error, "storage ownership receipt cannot be opened");
  struct stat metadata {};
  bool ready = !fstat(file, &metadata) && S_ISREG(metadata.st_mode) && metadata.st_uid == geteuid() &&
      metadata.st_nlink == 1 && !(metadata.st_mode & 0077) && metadata.st_size > 0 && metadata.st_size <= 1024;
  String encoded;
  std::array<uint8_t, 1024> bytes {};
  ssize_t count = ready ? read(file, bytes.data(), bytes.size()) : -1;
  close(file);
  if (!ready || count != metadata.st_size) return fail(error, "storage ownership receipt metadata differs");
  encoded.assign(bytes.data(), size_t(count));
  return BitseryEngine::deserializeSafe(encoded, receipt) || fail(error, "storage ownership receipt is malformed");
}

// ran is set while data is the tree this container, with a runAsID, already ran on.
template <typename Snapshot>
static bool convert(int root, const String& rootPath, uint128_t container, uint64_t deployment, Owners owners,
                    const String& artifact, uint64_t artifactBytes, Snapshot&& snapshot, bool& ran, String *error) {
  const uint32_t target = owners.target;
  if (!container || !deployment || !owners.valid() ||
      !prodigyIsSHA256HexDigest(artifact) || !artifactBytes) return fail(error, "storage ownership authority is invalid");
  uint128_t filesystem = 0;
  if (!filesystemID(root, filesystem)) return fail(error, "storage ownership backend is not Btrfs");
  String suffix; suffix.assignItoa(container);
  std::string receiptName = ".ownership-" + std::string(suffix.c_str()) + ".v1";
  std::string copyName = ".ownership-" + std::string(suffix.c_str()) + ".source";
  int data = openat(root, "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (data < 0) return fail(error, "storage ownership data subvolume is unavailable");
  const uint64_t dataID = subvolumeID(data);
  Receipt receipt;
  bool exists = false;
  struct stat top {};
  bool ready = readReceipt(root, receiptName, receipt, exists, error) &&
      (!fstat(data, &top) || fail(error, "storage ownership data subvolume is unavailable"));
  if (!ready) { close(data); return false; }
  ran = owners.runAsID && owners.previous == Owners::unknown && owners.holds(top) && (!exists || receipt.source == dataID);
  owners.resolve(top); // From here on also for the copy, whose top directory changes.
  if (!exists) {
    Tree tree;
    ready = inspect(data, owners, tree, false, error, true);
    if (!ready || !tree.priorUID) { close(data); return ready; }
    ready = (!ran || transferable(data, owners, error)) && inspect(data, owners, tree, true, error);
    receipt.container = container; receipt.deployment = deployment; receipt.filesystem = filesystem;
    receipt.artifact = artifact; receipt.artifactBytes = artifactBytes;
    receipt.source = dataID; receipt.sourceUID = tree.priorUID; receipt.targetUID = target; receipt.manifest = tree.manifest;
    ready = ready && dataID && writeReceipt(root, receiptName, receipt, error) && checkpoint(0);
  }
  close(data);
  if (!ready) return false;
  if (receipt.version != 1 || receipt.container != container || receipt.deployment != deployment ||
      receipt.filesystem != filesystem || receipt.artifact != artifact || receipt.artifactBytes != artifactBytes ||
      receipt.targetUID != target || !receipt.sourceUID ||
      receipt.sourceUID == target || !receipt.source || receipt.phase > 3 || !prodigyIsSHA256HexDigest(receipt.manifest))
    return fail(error, "storage ownership receipt authority differs");
  int copy = openat(root, copyName.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (receipt.phase == 0) {
    if (dataID != receipt.source) { if (copy >= 0) close(copy); return fail(error, "storage ownership source identity differs"); }
    if (copy < 0) {
      if (errno != ENOENT) return fail(error, "storage ownership snapshot path is unsafe");
      String sourcePath(rootPath); sourcePath.append("/data"_ctv);
      String copyPath(rootPath); copyPath.append("/"_ctv); copyPath.append(copyName.c_str());
      if (!snapshot(sourcePath, copyPath, error)) return false;
      copy = openat(root, copyName.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    Tree tree;
    ready = copy >= 0 && inspect(copy, owners, tree, true, error) && tree.manifest == receipt.manifest &&
        tree.priorUID == receipt.sourceUID && (receipt.copy = subvolumeID(copy)) != 0 && receipt.copy != receipt.source;
    receipt.phase = 1;
    ready = ready && !fsync(root) && writeReceipt(root, receiptName, receipt, error) && checkpoint(1);
    if (!ready) { if (copy >= 0) close(copy); return fail(error, "storage ownership snapshot verification failed"); }
  }
  data = openat(root, "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (copy < 0 || data < 0) { if (copy >= 0) close(copy); if (data >= 0) close(data); return fail(error, "storage ownership publication identities are unavailable"); }
  uint128_t dataFilesystem = 0, copyFilesystem = 0;
  if (!filesystemID(data, dataFilesystem) || !filesystemID(copy, copyFilesystem) ||
      dataFilesystem != filesystem || copyFilesystem != filesystem) {
    close(data); close(copy);
    return fail(error, "storage ownership subvolume belongs to another filesystem");
  }
  uint64_t currentData = subvolumeID(data), currentCopy = subvolumeID(copy);
  if (currentData == receipt.copy && currentCopy == receipt.source && receipt.phase >= 2) {
    // An exchange can be durable before its final receipt. Once committed,
    // ordinary application writes may change the manifest, never the owner.
    Tree tree;
    ready = inspect(data, owners, tree, receipt.phase != 3, error, receipt.phase == 3) && !tree.priorUID &&
        (receipt.phase == 3 || tree.manifest == receipt.manifest);
    receipt.phase = 3;
    ready = ready && writeReceipt(root, receiptName, receipt, error);
  } else if (currentData == receipt.source && currentCopy == receipt.copy && receipt.phase < 3) {
    Tree sourceTree, copyTree;
    ready = inspect(data, owners, sourceTree, true, error) && sourceTree.manifest == receipt.manifest &&
        sourceTree.priorUID == receipt.sourceUID && normalize(copy, receipt.sourceUID, owners, error) &&
        inspect(copy, owners, copyTree, true, error) && !copyTree.priorUID && copyTree.manifest == receipt.manifest;
    receipt.phase = 2;
    ready = ready && writeReceipt(root, receiptName, receipt, error) && checkpoint(2);
    if (ready) {
      ready = !renameat2(root, "data", root, copyName.c_str(), RENAME_EXCHANGE);
      if (ready) ran = false;
      ready = ready && !fsync(root) && checkpoint(3);
    }
    if (ready) { receipt.phase = 3; ready = writeReceipt(root, receiptName, receipt, error); }
  } else ready = false;
  close(data); close(copy);
  return ready || fail(error, "storage ownership atomic publication failed");
}

// Retires the original subvolume a completed transfer kept, once the copy it
// published is proven live: the caller runs this only after the container
// that published it reported healthy from that copy. Only a completed
// exchange qualifies (phase 3, data is the recorded copy and the kept path is
// the recorded source), so the live data subvolume is never the one removed.
// The receipt goes first: a crash then leaves an unreferenced source, which a
// later call removes. A transfer always writes its receipt before it creates
// the source, so a source without a receipt is such a leftover. True when
// nothing is left to retire.
static bool retireSource(int root, uint128_t container, String *error) {
  if (!container) return fail(error, "storage ownership authority is invalid");
  String suffix; suffix.assignItoa(container);
  std::string receiptName = ".ownership-" + std::string(suffix.c_str()) + ".v1";
  std::string copyName = ".ownership-" + std::string(suffix.c_str()) + ".source";
  Receipt receipt;
  bool exists = false;
  if (!readReceipt(root, receiptName, receipt, exists, error)) return false;
  if (exists && receipt.phase != 3) return true; // A transfer is still in progress.
  int data = openat(root, "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (data < 0) return fail(error, "storage ownership data subvolume is unavailable");
  const uint64_t dataID = subvolumeID(data);
  close(data);
  int source = openat(root, copyName.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (source < 0) {
    if (errno != ENOENT) return fail(error, "storage ownership source path is unsafe");
    if (exists) return fail(error, "storage ownership receipt names a missing source");
    return true;
  }
  const uint64_t sourceID = subvolumeID(source);
  close(source);
  if (!dataID || !sourceID || dataID == sourceID) return fail(error, "storage ownership source identity differs");
  if (exists) {
    if (receipt.version != 1 || receipt.container != container || receipt.copy != dataID || receipt.source != sourceID)
      return fail(error, "storage ownership receipt authority differs");
    if (unlinkat(root, receiptName.c_str(), 0) || fsync(root)) return fail(error, "storage ownership receipt retirement failed");
  }
  struct btrfs_ioctl_vol_args_v2 args = {};
  args.flags = BTRFS_SUBVOL_SPEC_BY_ID;
  args.subvolid = sourceID;
  if (ioctl(root, BTRFS_IOC_SNAP_DESTROY_V2, &args) || fsync(root)) return fail(error, "storage ownership source retirement failed");
  return true;
}

// snapshot(source, target) is the existing ContainerManager Btrfs snapshot owner.
// The caller has already verified the canonical backend and an empty cgroup.
template <typename Snapshot>
static bool transfer(int root, const String& rootPath, uint128_t container, uint64_t deployment, const Owners& owners,
                     const String& artifact, uint64_t artifactBytes, Snapshot&& snapshot, String *error) {
  bool ran = false;
  String reason;
  if (convert(root, rootPath, container, deployment, owners, artifact, artifactBytes, snapshot, ran, &reason)) return true;
  if (!ran) {
    if (error) *error = std::move(reason);
    return false;
  }
  // An older Neuron started this container without converting its files. If
  // they cannot be converted, it restarts on them as it did there: only its
  // successor is refused, while it still serves. The copy was not published,
  // and is a leftover to retire once its receipt is gone.
  basics_log("storage ownership left as an older Neuron started it container=%llu reason=%s\n",
             (unsigned long long)container, reason.c_str());
  String suffix; suffix.assignItoa(container);
  (void)unlinkat(root, (".ownership-" + std::string(suffix.c_str()) + ".v1").c_str(), 0);
  (void)retireSource(root, container, nullptr);
  return true;
}
} // namespace ProdigyStorageOwnership
