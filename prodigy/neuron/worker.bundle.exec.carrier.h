#pragma once

#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <services/memfd.h>

struct ProdigyWorkerBundleExecCarrierIdentity {
  static constexpr char name[] = "prodigy-worker-bundle-exec";
  static constexpr char selector[] = "PRODIGY_INTERNAL_WORKER_BUNDLE_EXEC_FD";
  static constexpr uint32_t maximumBytes = 1024 * 1024;
};

// The control connections of the running containers and what each stream still
// holds. Written after quiescence, unlike the transition proof above.
struct ProdigyContainerControlExecCarrierIdentity {
  static constexpr char name[] = "prodigy-container-controls-exec";
  static constexpr char selector[] = "PRODIGY_INTERNAL_CONTAINER_CONTROLS_EXEC_FD";
  static constexpr uint32_t maximumBytes = 256 * 1024 * 1024;
};

// One sealed memfd that a process passes to the image it execs.
template <typename Identity>
class ProdigyExecCarrier {
  static constexpr const auto& name = Identity::name;
  static constexpr const auto& selector = Identity::selector;
  static constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;

  static bool ownsDescriptor(int fd)
  {
    char descriptor[48], observed[80];
    if (fd < 3) return false;
    std::snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
    const ssize_t length = ::readlink(descriptor, observed, sizeof(observed));
    char expected[80];
    const int expectedLength = std::snprintf(expected, sizeof(expected), "/memfd:%s (deleted)", name);
    return length == ssize_t(expectedLength) && std::memcmp(observed, expected, size_t(length)) == 0;
  }

public:
  static constexpr uint32_t maximumBytes = Identity::maximumBytes;

  // The predecessor keeps close-on-exec while the installer may spawn a
  // child. Only its final direct exec may inherit the descriptor.
  static int create(const String& payload)
  {
    if (payload.empty() || payload.size() > maximumBytes) return -1;
    const int fd = Memfd::create(name, MFD_ALLOW_SEALING | MFD_CLOEXEC);
    if (fd >= 3 && Memfd::writeAll(fd, payload) && ::fchmod(fd, 0400) == 0 &&
        ::fcntl(fd, F_ADD_SEALS, seals) == 0) return fd;
    if (fd >= 0) ::close(fd);
    return -1;
  }

  static bool read(int fd, String& payload)
  {
    payload.clear();
    struct stat info = {};
    const int observedSeals = ::fcntl(fd, F_GET_SEALS);
    return ownsDescriptor(fd) && observedSeals >= 0 && (observedSeals & seals) == seals &&
        ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_nlink == 0 &&
        info.st_uid == ::geteuid() && (info.st_mode & 0777) == 0400 &&
        info.st_size > 0 && uint64_t(info.st_size) <= maximumBytes &&
        ::lseek(fd, 0, SEEK_SET) == 0 && Memfd::readAll(fd, payload) &&
        payload.size() == uint64_t(info.st_size);
  }

  static bool prepareExecSelector(int fd, String& entry)
  {
    const int flags = ::fcntl(fd, F_GETFD);
    if (!ownsDescriptor(fd) || flags < 0 || !(flags & FD_CLOEXEC)) return false;
    describeExecSelector(fd, entry);
    return true;
  }

  static void describeExecSelector(int fd, String& entry)
  {
    entry.assign(selector);
    entry.append('=');
    char value[24];
    std::snprintf(value, sizeof(value), "%d", fd);
    entry.append(value, std::strlen(value));
  }

  static bool isExecSelector(const char *entry)
  {
    constexpr size_t bytes = sizeof(selector) - 1;
    return std::strncmp(entry, selector, bytes) == 0 && entry[bytes] == '=';
  }

  static bool makeInheritable(int fd)
  {
    const int flags = ::fcntl(fd, F_GETFD);
    return ownsDescriptor(fd) && flags >= 0 && ::fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) == 0;
  }

  static bool exposeForExec(int fd)
  {
    char value[24];
    std::snprintf(value, sizeof(value), "%d", fd);
    if (::setenv(selector, value, 1) != 0) return false;
    if (makeInheritable(fd)) return true;
    (void)::unsetenv(selector);
    return false;
  }

  static bool revokeForExec(int fd)
  {
    if (!ownsDescriptor(fd)) return false;
    const int flags = ::fcntl(fd, F_GETFD);
    if (flags < 0 || ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0) return false;

    const char *value = std::getenv(selector);
    if (!value) return true;
    const char *end = value + std::strlen(value);
    int selectedFD = -1;
    const auto parsed = std::from_chars(value, end, selectedFD);
    const bool matched = parsed.ec == std::errc{} && parsed.ptr == end && selectedFD == fd;
    // The descriptor is already cloaked. Clear even malformed or replaced
    // selector text so an aborted attempt cannot poison a later process exec.
    return ::unsetenv(selector) == 0 && matched;
  }

  static bool selected() { return std::getenv(selector) != nullptr; }

  // Call before the successor manipulates any runtime or launches a child.
  // The selector is not evidence. The named, sealed descriptor and exact
  // process identity in its bounded payload are independently checked.
  static bool takeInherited(String& payload)
  {
    payload.clear();
    const char *value = std::getenv(selector);
    if (!value) return true;
    const char *end = value + std::strlen(value);
    int fd = -1;
    const auto parsed = std::from_chars(value, end, fd);
    const bool haveDescriptor = parsed.ec == std::errc{} && parsed.ptr == end && ownsDescriptor(fd);
    const bool removed = ::unsetenv(selector) == 0;
    if (!haveDescriptor) return false;
    const bool verified = removed && ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && read(fd, payload);
    ::close(fd);
    return verified;
  }

  static bool readKernelBootID(String& bootID)
  {
    bootID.clear();
    const int fd = ::open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    char value[38] = {};
    const ssize_t bytes = ::read(fd, value, sizeof(value));
    ::close(fd);
    if (bytes != 37 || value[36] != '\n') return false;
    for (uint32_t i = 0; i < 36; ++i)
    {
      const bool hyphen = i == 8 || i == 13 || i == 18 || i == 23;
      if (hyphen ? value[i] != '-' :
          !((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f'))) return false;
    }
    bootID.assign(value, 36);
    return true;
  }
};

using ProdigyWorkerBundleExecCarrier = ProdigyExecCarrier<ProdigyWorkerBundleExecCarrierIdentity>;
using ProdigyContainerControlExecCarrier = ProdigyExecCarrier<ProdigyContainerControlExecCarrierIdentity>;
