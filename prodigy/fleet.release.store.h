#pragma once

// Where a Brain keeps the fleet's catalogue, its cluster's progress and the
// container images that no deployment of this cluster has yet
// (prodigy/fleet.release.h).
//
// Each entry is one file, replaced as a whole, so a change costs what changed
// and nothing has to be opened, compacted or handed over around an update.
// Entries hold credentials: the directory and its files are readable by their
// owner alone. Images are public within the machine, like those of
// ContainerStore, and lie beside them, where an image has room.
//
// Everything here blocks. A live Brain calls it on ArtifactIO's worker.

#include <cerrno>
#include <charconv>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <sys/stat.h>
#include <unistd.h>

#include <prodigy/bundle.artifact.h>
#include <prodigy/directory.tree.h>
#include <prodigy/fleet.release.h>
#include <services/vault.h>

struct ProdigyFleetProgressRows {
  Vector<ProdigyFleetReleaseProgress> rows;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetProgressRows& rows)
{
  serializer.container(rows.rows, prodigyFleetCatalogueLimit, [](auto& nested, ProdigyFleetReleaseProgress& row) { nested.object(row); });
}

// A container image that is kept until a deployment stores it.
struct ProdigyFleetImage {
  String sha256;
  uint64_t bytes = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetImage& image)
{
  serializer.text1b(image.sha256, 64);
  serializer.value8b(image.bytes);
}

class ProdigyFleetReleaseStore {
public:

  struct Change {
    std::map<uint32_t, ProdigySignedFleetEntry> put; // by ProdigyFleetEntry::key
    Vector<uint32_t> removed;
    bool hasRows = false;
    ProdigyFleetProgressRows progress;

    bool empty(void) const
    {
      return put.empty() && removed.empty() && !hasRows;
    }
  };

  struct Contents {
    std::map<uint32_t, ProdigySignedFleetEntry> entries; // as they were on disk; their signatures are not checked here
    ProdigyFleetProgressRows progress;
    Vector<ProdigyFleetImage> images;
    uint32_t damaged = 0;              // files that could not be read
  };

private:

  String entryDirectory;
  String imageDirectory;

  static constexpr char temporaryPrefix[] = ".writing.";
  static constexpr char entryPrefix[] = "entry.";
  static constexpr char imagePrefix[] = "image.";
  static constexpr char progressName[] = "progress";

  static bool fail(String *failure, const char *what, const String& path)
  {
    const int error = errno;
    if (failure != nullptr) failure->snprintf<"{} {}: {}"_ctv>(String(what), path, String(std::strerror(error)));
    return false;
  }

  static String within(const String& directory, const char *prefix, const String& name = {})
  {
    String path = {};
    path.assign(directory);
    path.append('/');
    path.append(prefix, std::strlen(prefix));
    path.append(name);
    return path;
  }

  static bool ensureDirectory(const String& directory, mode_t mode, String *failure)
  {
    if (!prodigyEnsureDirectoryTree(directory, mode, failure)) return false;
    String path = {};
    path.assign(directory);
    // One made with another umask, or by hand, is brought in line too.
    return ::chmod(path.c_str(), mode) == 0 || fail(failure, "could not restrict", path);
  }

  static bool syncDirectory(const String& directory, String *failure)
  {
    String path = {};
    path.assign(directory);
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return fail(failure, "could not open", path);
    const bool ok = ::fsync(fd) == 0 || fail(failure, "could not sync", path);
    ::close(fd);
    return ok;
  }

  // Leaves the directory unsynced, so that several files need one sync.
  static bool replaceFile(const String& directory, const String& finalPath, const String& bytes, mode_t mode, String *failure)
  {
    String temporary = within(directory, temporaryPrefix, "XXXXXX"_ctv);
    temporary.addNullTerminator();
    const int fd = ::mkostemp(reinterpret_cast<char *>(temporary.data()), O_CLOEXEC);
    if (fd < 0) return fail(failure, "could not create a file in", directory);
    bool ok = ::fchmod(fd, mode) == 0;
    for (uint64_t written = 0; ok && written < bytes.size();)
    {
      const ssize_t result = ::write(fd, bytes.data() + written, size_t(bytes.size() - written));
      if (result > 0) written += uint64_t(result);
      else if (result == 0 || errno != EINTR) ok = false;
    }
    ok = ok && ::fsync(fd) == 0;
    if (!ok) (void)fail(failure, "could not write", finalPath);
    ::close(fd);
    String target = {};
    target.assign(finalPath);
    if (ok && ::rename(reinterpret_cast<const char *>(temporary.data()), target.c_str()) != 0) ok = fail(failure, "could not replace", target);
    if (!ok) (void)::unlink(reinterpret_cast<const char *>(temporary.data()));
    return ok;
  }

  static bool removeFile(const String& path, String *failure)
  {
    String target = {};
    target.assign(path);
    return ::unlink(target.c_str()) == 0 || errno == ENOENT || fail(failure, "could not remove", target);
  }

  static bool readFile(const String& path, uint64_t offset, uint64_t maximum, String& bytes)
  {
    bytes.clear();
    String source = {};
    source.assign(path);
    const int fd = ::open(source.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat metadata = {};
    bool ok = ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) && uint64_t(metadata.st_size) >= offset;
    const uint64_t wanted = ok ? std::min<uint64_t>(uint64_t(metadata.st_size) - offset, maximum) : 0;
    if (wanted != 0 && !bytes.reserve(wanted)) ok = false;
    while (ok && bytes.size() < wanted)
    {
      const ssize_t result = ::pread(fd, bytes.data() + bytes.size(), size_t(wanted - bytes.size()), off_t(offset + bytes.size()));
      if (result > 0) bytes.resize(bytes.size() + uint64_t(result));
      else if (result == 0 || errno != EINTR) ok = false;
    }
    ::close(fd);
    if (!ok) bytes.clear();
    return ok;
  }

  // Calls visit(name) for every file of the directory, which may remove it.
  template <typename Visit>
  static bool eachFile(const String& directory, Visit&& visit, String *failure)
  {
    String path = {};
    path.assign(directory);
    DIR *open = ::opendir(path.c_str());
    if (open == nullptr) return errno == ENOENT || fail(failure, "could not open", path);
    while (const struct dirent *entry = ::readdir(open))
      if (std::strcmp(entry->d_name, ".") != 0 && std::strcmp(entry->d_name, "..") != 0) visit(entry->d_name);
    ::closedir(open);
    return true;
  }

  static bool startsWith(const char *name, const char *prefix)
  {
    return std::strncmp(name, prefix, std::strlen(prefix)) == 0;
  }

  String entryPath(uint32_t key) const
  {
    String name = {};
    name.snprintf<"{itoa}"_ctv>(uint64_t(key));
    return within(entryDirectory, entryPrefix, name);
  }

public:

  ProdigyFleetReleaseStore(const String& entries, const String& images)
  {
    entryDirectory.assign(entries);
    imageDirectory.assign(images);
  }

  String imagePath(const String& sha256) const
  {
    return within(imageDirectory, imagePrefix, sha256);
  }

  // At startup, before anything else uses the store.
  bool load(Contents& contents, String *failure = nullptr)
  {
    contents = {};
    const auto abandoned = [](const char *name) { return startsWith(name, temporaryPrefix); };
    if (!eachFile(entryDirectory, [&](const char *name) {
          const String path = within(entryDirectory, name);
          if (abandoned(name)) (void)removeFile(path, nullptr);
          String bytes = {};
          if (std::strcmp(name, progressName) == 0)
          {
            if (!readFile(path, 0, UINT32_MAX, bytes) || !BitseryEngine::deserializeSafe(bytes, contents.progress))
            {
              contents.progress = {};
              ++contents.damaged;
            }
          }
          else if (startsWith(name, entryPrefix))
          {
            ProdigySignedFleetEntry entry = {};
            uint32_t key = 0;
            const char *digits = name + sizeof(entryPrefix) - 1, *end = name + std::strlen(name);
            const auto parsed = std::from_chars(digits, end, key);
            if (parsed.ec == std::errc {} && parsed.ptr == end && readFile(path, 0, UINT32_MAX, bytes) &&
                BitseryEngine::deserializeSafe(bytes, entry)) contents.entries.insert_or_assign(key, std::move(entry));
            else ++contents.damaged;
          }
          Vault::secureClearString(bytes);
        }, failure)) return false;
    return eachFile(imageDirectory, [&](const char *name) {
      const String path = within(imageDirectory, name);
      if (abandoned(name)) (void)removeFile(path, nullptr);
      if (!startsWith(name, imagePrefix)) return;
      const String sha256(name + sizeof(imagePrefix) - 1);
      String target = {};
      target.assign(path);
      struct stat metadata = {};
      if (prodigyIsSHA256HexDigest(sha256) && ::stat(target.c_str(), &metadata) == 0 && S_ISREG(metadata.st_mode))
        contents.images.push_back(ProdigyFleetImage {sha256, uint64_t(metadata.st_size)});
    }, failure);
  }

  // Forgets every entry and the progress. An image without an entry is dropped
  // by itself.
  bool clear(String *failure = nullptr)
  {
    bool removed = true;
    return eachFile(entryDirectory, [&](const char *name) {
             if (startsWith(name, entryPrefix) || startsWith(name, temporaryPrefix) || std::strcmp(name, progressName) == 0)
               removed = removeFile(within(entryDirectory, name), failure) && removed;
           }, failure) && removed;
  }

  // Repeating a change that failed half way completes it.
  bool save(const Change& change, String *failure = nullptr)
  {
    if (change.empty()) return true;
    if (!ensureDirectory(entryDirectory, 0700, failure)) return false;
    for (const auto& [key, entry] : change.put)
    {
      ProdigySignedFleetEntry owned = entry;
      String bytes = {};
      BitseryEngine::serialize(bytes, owned);
      const bool ok = replaceFile(entryDirectory, entryPath(key), bytes, 0600, failure);
      Vault::secureClearString(bytes);
      Vault::secureClearString(owned.bytes);
      if (!ok) return false;
    }
    if (change.hasRows)
    {
      ProdigyFleetProgressRows rows = change.progress;
      String bytes = {};
      BitseryEngine::serialize(bytes, rows);
      if (!replaceFile(entryDirectory, within(entryDirectory, progressName), bytes, 0600, failure)) return false;
    }
    for (uint32_t key : change.removed)
      if (!removeFile(entryPath(key), failure)) return false;
    return syncDirectory(entryDirectory, failure);
  }

  bool saveImage(const String& sha256, const String& image, String *failure = nullptr)
  {
    String digest = {};
    if (!prodigyIsSHA256HexDigest(sha256) || !prodigyComputeSHA256Hex(image, digest, failure) || !digest.equals(sha256))
    {
      if (failure != nullptr && failure->empty()) failure->assign("the container image does not have the digest its release names"_ctv);
      return false;
    }
    return ensureDirectory(imageDirectory, 0755, failure) && replaceFile(imageDirectory, imagePath(sha256), image, 0644, failure) &&
           syncDirectory(imageDirectory, failure);
  }

  static bool readImage(const String& path, uint64_t offset, uint64_t bytes, String& output)
  {
    return readFile(path, offset, bytes, output) && output.size() == bytes;
  }

  bool removeImages(const Vector<String>& digests, String *failure = nullptr)
  {
    for (const String& sha256 : digests)
      if (!prodigyIsSHA256HexDigest(sha256) || !removeFile(imagePath(sha256), failure)) return false;
    return true;
  }
};
