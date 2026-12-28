#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <prodigy/remote.bootstrap.h>
#include <prodigy/version.h>

// Extracts a stateful copy: the machine packs it into one tar and sends that
// over SSH, followed by a line with the length and digest of what it sent.

static constexpr std::string_view mothershipStatefulCopyTrailerTag = "prodigy-copy-v1 ";
// The tag, a SHA-256 in hex, a space, twenty digits and a newline.
static constexpr size_t mothershipStatefulCopyTrailerBytes = 16 + 64 + 1 + 20 + 1;

// The machine keeps the copy while this runs: the Neuron deletes one only with
// an exclusive lock on its record. It never waits for that lock, and a launch
// that takes the storage over replaces the record. Nothing here writes.
static inline void mothershipBuildStatefulCopyExtractScript(uint128_t containerUUID, uint64_t deploymentID, uint32_t shardGroup, String& command,
                                                            const char *containersRoot = "/containers")
{
  command.clear();
  String uuid;
  uuid.assignItoa(containerUUID);
  command.snprintf_add<"uuid={} deployment={itoa} group={itoa}\n"_ctv>(uuid, deploymentID, uint64_t(shardGroup));
  command.append("root='"_ctv);
  command.append(containersRoot);
  command.append("'\n"_ctv);
  command.append(R"SCRIPT(
set -euo pipefail
export LC_ALL=C
fail() { echo "$1" >&2; exit 1; }
record=$root/.stateful-storage/$uuid
[ -f "$record" ] && [ ! -L "$record" ] || fail 'the machine has no record of this copy'
exec 9<"$record"
flock -s -w 10 9 || fail 'the machine is deleting this copy'
read -r version recorded_uuid recorded_deployment recorded_group storage_mb since <&9
[ "$version $recorded_uuid $recorded_deployment $recorded_group" = "v1 $uuid $deployment $group" ] || fail 'the record names another copy'
[ "$since" != 0 ] || fail 'a container uses this copy'
images=()
while IFS= read -r image; do images+=("$image"); done <&9
storage=$root/storage/$uuid
unused() {
  [ "$record" -ef /dev/fd/9 ] || fail 'a container took this copy over'
  [ ! -e "$root/.storage-teardowns/$uuid" ] || fail 'the machine is deleting this copy'
  while read -r _ mounted _; do
    case $mounted in "$storage"|"$storage"/*) fail 'this copy is mounted, so a container may use it';; esac
  done < /proc/self/mounts
  for backing in /sys/block/loop*/loop/backing_file; do
    [ -r "$backing" ] || continue
    read -r device < "$backing" || continue
    for image in ${images[@]+"${images[@]}"}; do [ "$device" != "$image" ] || fail 'a container uses this copy'; done
  done
}
state() {
  if [ ${#images[@]} = 0 ]; then find "$storage" -printf '%p %i %s %T@ %C@\n' | sort | sha256sum
  else stat -c '%i %s %Y %Z' -- "${images[@]}"; fi
}
unused
members=("${record#/}")
if [ ${#images[@]} = 0 ]; then
  [ -d "$storage" ] && [ ! -L "$storage" ] || fail 'the storage of this copy is gone'
  members+=("${storage#/}")
fi
for image in ${images[@]+"${images[@]}"}; do
  [ -f "$image" ] && [ ! -L "$image" ] || fail "an image of this copy is not there: $image"
  members+=("${image#/}")
done
before=$(state)
exec 4>&1
totals=$({ { nice -n 19 tar -C / --format=posix --sparse --numeric-owner --xattrs --xattrs-include='*' -cf - -- "${members[@]}" | tee /dev/fd/6 >&4; } 6>&1 |
  { tee /dev/fd/7 | sha256sum >&8; } 7>&1 | wc -c; } 8>&1)
unused
[ "$before" = "$(state)" ] || fail 'this copy changed while it was read'
digest= length=
while read -r value rest; do
  if [ ${#value} = 64 ]; then digest=$value; else length=$value; fi
done <<< "$totals"
[ ${#digest} = 64 ] && [ -n "$length" ] || fail 'the machine could not compute the digest'
printf 'prodigy-copy-v1 %s %020d\n' "$digest" "$length" >&4
)SCRIPT"_ctv);
}

// The login shell of the machine may be another one.
static inline void mothershipBuildStatefulCopyExtractCommand(uint128_t containerUUID, uint64_t deploymentID, uint32_t shardGroup, String& command)
{
  String script;
  mothershipBuildStatefulCopyExtractScript(containerUUID, deploymentID, shardGroup, script);
  command.assign("[ \"$(id -u)\" = 0 ] || { echo 'the SSH user is not root' >&2; exit 1; }; exec bash -c "_ctv);
  prodigyAppendShellSingleQuoted(command, script);
}

// The machine lists a copy, or deletes one, only from this version on, and an
// older master closes the connection at the question.
static inline bool mothershipMasterKnowsStatefulCopies(const ClusterStatusReport& report)
{
  for (const MachineStatusReport& machine : report.machineReports)
  {
    if (!machine.currentMaster) continue;
    uint32_t version = 0;
    return prodigyParseUnsignedDecimalString(machine.runningProdigyVersion, version) && version >= ProdigyStatefulCopiesMinimumVersion;
  }
  return false;
}

// Puts each copy under its machine, and returns the text for those of
// machines that the report doesn't have.
static inline String mothershipAttachStatefulCopies(ClusterStatusReport& report, const StatefulCopies& listed)
{
  String others;
  for (const StatefulCopyReport& copy : listed.copies)
  {
    String machineUUID;
    machineUUID.assignItoh(copy.machineUUID);
    const auto machine = std::find_if(report.machineReports.begin(), report.machineReports.end(), [&](const MachineStatusReport& candidate) {
      return candidate.machineUUID.equals(machineUUID);
    });
    if (machine != report.machineReports.end())
    {
      machine->statefulCopies.push_back(copy);
      continue;
    }
    others.snprintf_add<"machine={} "_ctv>(machineUUID);
    copy.stringify(others);
  }
  if (listed.omitted) others.snprintf_add<"statefulCopies omitted={itoa}\n"_ctv>(listed.omitted);
  return others;
}

struct MothershipStatefulCopyArguments {
  uint128_t machineUUID = 0;
  uint128_t containerUUID = 0;
  bool acceptLastCopy = false;
  std::string file;
};

// [name|clusterUUID] [machineUUID] [containerUUID] [optional acceptLastCopy],
// or with the new file in the last place to extract.
static inline bool mothershipParseStatefulCopyArguments(int argc, const char *const argv[], bool extract, MothershipStatefulCopyArguments& parsed)
{
  parsed = {};
  if (argc < (extract ? 4 : 3) || argc > 4 || !argv[0] || !argv[0][0] || !argv[1] || !argv[2] ||
      !prodigyParseCanonicalHex128(String(argv[1]), parsed.machineUUID) || !prodigyParseCanonicalHex128(String(argv[2]), parsed.containerUUID)) return false;
  if (argc == 3) return true;
  if (!argv[3] || !argv[3][0]) return false;
  if (extract) parsed.file = argv[3];
  else if (std::strcmp(argv[3], "acceptLastCopy") == 0) parsed.acceptLastCopy = true;
  else return false;
  return true;
}

// Receives the stream into a new file that only its owner can read. Until the
// whole of it is verified and on disk it has another name, and it is deleted
// if anything fails.
class MothershipStatefulCopyFile {
public:

  ~MothershipStatefulCopyFile() { discard(); }

  bool open(const std::string& path, String& failure)
  {
    target = path;
    struct stat existing = {};
    if (target.empty() || target.back() == '/') return fail("name a new file", failure);
    if (::lstat(target.c_str(), &existing) == 0) return fail("already exists, and an extract never replaces a file", failure);
    if (errno != ENOENT) return failErrno("cannot be created", failure);
    partial = target + ".partial-XXXXXX";
    fd = ::mkstemp(partial.data()); // 0600
    if (fd < 0)
    {
      partial.clear();
      return failErrno("cannot be created", failure);
    }
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    digest.reset(EVP_MD_CTX_new());
    return digest && EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) == 1 ? true : fail("cannot be verified: no SHA-256", failure);
  }

  // The last bytes may be the trailer, so they wait.
  bool receive(const uint8_t *bytes, uint64_t size, String& failure)
  {
    tail.append(reinterpret_cast<const char *>(bytes), size);
    if (tail.size() <= mothershipStatefulCopyTrailerBytes) return true;
    const size_t ready = tail.size() - mothershipStatefulCopyTrailerBytes;
    if (!write(tail.data(), ready, failure)) return false;
    tail.erase(0, ready);
    return true;
  }

  bool finish(String& failure)
  {
    std::string expected(mothershipStatefulCopyTrailerTag);
    std::array<uint8_t, EVP_MAX_MD_SIZE> computed = {};
    unsigned int size = 0;
    if (EVP_DigestFinal_ex(digest.get(), computed.data(), &size) != 1) return fail("cannot be verified", failure);
    char text[32];
    for (unsigned int index = 0; index < size; ++index)
    {
      std::snprintf(text, sizeof(text), "%02x", computed[index]);
      expected += text;
    }
    std::snprintf(text, sizeof(text), " %020llu\n", (unsigned long long)length);
    expected += text;
    if (tail.size() != mothershipStatefulCopyTrailerBytes || !tail.starts_with(mothershipStatefulCopyTrailerTag))
      return fail("is incomplete: the machine did not finish it", failure);
    if (tail != expected) return fail("differs from what the machine sent", failure);
    if (::fsync(fd) != 0) return failErrno("cannot be written", failure);
    const int closed = ::close(fd);
    fd = -1;
    if (closed != 0) return failErrno("cannot be written", failure);
    // Never replaces a file that someone made meanwhile. Not every file
    // system has links.
    if (::link(partial.c_str(), target.c_str()) == 0) (void)::unlink(partial.c_str());
    else
    {
      struct stat existing = {};
      if (errno == EEXIST || (errno != EPERM && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) || ::lstat(target.c_str(), &existing) == 0 ||
          ::rename(partial.c_str(), target.c_str()) != 0) return failErrno("cannot be given its name", failure);
    }
    partial.clear();
    const size_t slash = target.rfind('/');
    const int directory = ::open(slash == std::string::npos ? "." : target.substr(0, slash + 1).c_str(), O_RDONLY | O_CLOEXEC);
    if (directory >= 0)
    {
      (void)::fsync(directory);
      ::close(directory);
    }
    return true;
  }

  uint64_t bytes(void) const { return length; }

  void discard(void)
  {
    if (fd >= 0) ::close(std::exchange(fd, -1));
    if (!partial.empty()) (void)::unlink(partial.c_str());
    partial.clear();
  }

private:

  struct DigestFree { void operator()(EVP_MD_CTX *context) const { EVP_MD_CTX_free(context); } };
  std::string target, partial, tail;
  int fd = -1;
  uint64_t length = 0;
  std::unique_ptr<EVP_MD_CTX, DigestFree> digest;

  bool write(const char *bytes, size_t size, String& failure)
  {
    if (EVP_DigestUpdate(digest.get(), bytes, size) != 1) return fail("cannot be verified", failure);
    for (size_t offset = 0; offset < size;)
    {
      const ssize_t written = ::write(fd, bytes + offset, size - offset);
      if (written < 0 && errno == EINTR) continue;
      if (written <= 0) return failErrno("cannot be written", failure);
      offset += size_t(written);
    }
    length += size;
    return true;
  }

  bool fail(const char *reason, String& failure) const
  {
    failure.assign(target.c_str());
    failure.append(' ');
    failure.append(reason);
    return false;
  }

  bool failErrno(const char *reason, String& failure) const
  {
    const int error = errno;
    (void)fail(reason, failure);
    failure.append(": "_ctv);
    failure.append(std::strerror(error));
    return false;
  }
};
