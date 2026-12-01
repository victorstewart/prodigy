#pragma once

#include <charconv>
#include <cstdint>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <unistd.h>

// Returns a diagnostic if any part of the cgroup update cannot be verified.
template<typename ReadLimit, typename WriteLimit>
inline const char *prodigyApplyContainerMemoryLimit(uint32_t memoryMiB,
                                                   ReadLimit readLimit, WriteLimit writeLimit)
{
  auto parseBytes = [](std::string_view text, uint64_t& value) {
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc() && parsed.ptr == end;
  };

  const uint64_t targetBytes = uint64_t(memoryMiB) * 1024 * 1024;
  const std::string target = std::to_string(targetBytes);
  const std::string oldMax = readLimit("memory.max");
  const std::string oldLow = readLimit("memory.low");
  const std::string oldHigh = readLimit("memory.high");
  uint64_t oldMaxBytes = 0;
  if (memoryMiB == 0 || oldLow.empty() || oldHigh.empty() ||
      (oldMax != "max" && !parseBytes(oldMax, oldMaxBytes)))
    return "could not read the current container memory limits";

  if (oldMax == "max" || targetBytes < oldMaxBytes)
  {
    uint64_t usage = 0;
    if (!parseBytes(readLimit("memory.current"), usage) || usage >= targetBytes)
      return "container memory usage is at or above the requested hard limit";
  }

  if (writeLimit("memory.low", target) && writeLimit("memory.high", target) &&
      (oldMax == target || writeLimit("memory.max", target)))
    return nullptr;

  // A write can change a limit even when its readback fails. Restore every
  // changed control, including the hard limit, and verify them individually.
  auto restore = [&](const char *name, const std::string& original) {
    return readLimit(name) == original || writeLimit(name, original);
  };
  const bool restoredMax = restore("memory.max", oldMax);
  const bool restoredHigh = restore("memory.high", oldHigh);
  const bool restoredLow = restore("memory.low", oldLow);
  if (!restoredMax || !restoredHigh || !restoredLow)
    return "could not restore and verify the original container memory limits";
  return "could not apply and verify the container memory limits";
}

inline const char *prodigyApplyContainerMemoryLimitAt(int sliceFD, uint32_t memoryMiB)
{
  auto readLimit = [&](const char *name) -> std::string {
    const int fd = openat(sliceFD, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    char buffer[32];
    const ssize_t size = read(fd, buffer, sizeof(buffer));
    close(fd);
    if (size <= 0 || size == ssize_t(sizeof(buffer))) return {};
    return std::string(buffer, size_t(size) - size_t(buffer[size - 1] == '\n'));
  };
  auto writeLimit = [&](const char *name, const std::string& bytes) {
    // Avoid synchronous reclaim when updating the cgroup of a running app.
    const int fd = openat(sliceFD, name, O_WRONLY | O_TRUNC | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    const bool written = write(fd, bytes.data(), bytes.size()) == ssize_t(bytes.size());
    close(fd);
    return written && readLimit(name) == bytes;
  };
  return prodigyApplyContainerMemoryLimit(memoryMiB, readLimit, writeLimit);
}
