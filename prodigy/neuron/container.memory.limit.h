#pragma once

#include <charconv>
#include <cstdint>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <unistd.h>

// A container's working set is the cgroup v2 charge (memory.current) minus
// memory.stat's inactive_file: the page cache the kernel reclaims first when
// the cgroup approaches memory.high or memory.max. This is the kubelet and
// cAdvisor working-set definition. It starts from the charged total the limit
// is enforced against, so anon, kernel, sock, shmem and any later charge type
// stay counted without enumerating memory.stat fields that differ between
// kernels; only the one clearly reclaimable bucket is removed. Hot file pages
// on the active list stay counted because evicting them costs the workload.
inline bool prodigyParseCgroupUnsigned(std::string_view text, uint64_t& value)
{
  while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) text.remove_suffix(1);
  const auto end = text.data() + text.size();
  const auto parsed = std::from_chars(text.data(), end, value);
  return !text.empty() && parsed.ec == std::errc() && parsed.ptr == end;
}

inline bool prodigyMemoryStatValue(std::string_view memoryStat, std::string_view key, uint64_t& value)
{
  while (!memoryStat.empty())
  {
    const size_t newline = memoryStat.find('\n');
    std::string_view line = memoryStat.substr(0, newline);
    memoryStat.remove_prefix(newline == std::string_view::npos ? memoryStat.size() : newline + 1);
    if (line.size() <= key.size() || line.substr(0, key.size()) != key || line[key.size()] != ' ') continue;
    return prodigyParseCgroupUnsigned(line.substr(key.size() + 1), value);
  }
  return false;
}

// Fails closed: without both files no working set is reported, rather than
// reporting the page-cache-inclusive charge as used memory.
inline bool prodigyContainerMemoryWorkingSetBytes(std::string_view memoryCurrent, std::string_view memoryStat,
                                                  uint64_t& workingSetBytes)
{
  uint64_t current = 0;
  uint64_t inactiveFile = 0;
  if (!prodigyParseCgroupUnsigned(memoryCurrent, current) ||
      !prodigyMemoryStatValue(memoryStat, "inactive_file", inactiveFile)) return false;
  // memory.stat is per-CPU batched and can briefly exceed the charge.
  workingSetBytes = inactiveFile < current ? current - inactiveFile : 0;
  return true;
}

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

  // A shrink is judged against the same working set the memory scaler sees.
  // The kernel reclaims the excluded inactive page cache under the new limit.
  if (oldMax == "max" || targetBytes < oldMaxBytes)
  {
    uint64_t workingSet = 0;
    if (!prodigyContainerMemoryWorkingSetBytes(readLimit("memory.current"), readLimit("memory.stat"), workingSet) ||
        workingSet >= targetBytes)
      return "container memory working set is at or above the requested hard limit";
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
  // Limits fit in one short read; memory.stat is a few KiB of key/value lines.
  auto readLimit = [&](const char *name) -> std::string {
    const int fd = openat(sliceFD, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    std::string contents;
    char buffer[4096];
    ssize_t size = 0;
    while ((size = read(fd, buffer, sizeof(buffer))) > 0 && contents.size() < 65536)
      contents.append(buffer, size_t(size));
    close(fd);
    if (size < 0 || contents.empty() || contents.size() >= 65536) return {};
    if (contents.back() == '\n') contents.pop_back();
    return contents;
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
