#pragma once

#include <cstdint>
#include <fcntl.h>
#include <string>
#include <unistd.h>

// A shared-CPU container is not pinned: it runs on the machine's whole
// container CPU set and its share is its slice's cgroup v2 cpu.max quota,
// requested millicores times 1000 microseconds of CPU per one-second period.
constexpr static uint64_t prodigySharedCPUQuotaPeriodUS = 1'000'000;

inline std::string prodigySharedCPUQuotaString(uint64_t requestedMillis)
{
  return std::to_string(requestedMillis * 1'000) + " " + std::to_string(prodigySharedCPUQuotaPeriodUS);
}

// Rewrite a running shared-CPU slice's quota in place and read it back.
// Returns nullptr on success, otherwise why the quota was not applied.
inline const char *prodigyApplySharedCPUQuotaAt(int sliceFD, uint64_t requestedMillis)
{
  if (sliceFD < 0) return "container cgroup slice is unavailable";
  if (requestedMillis == 0 || requestedMillis > UINT32_MAX) return "shared CPU quota is out of range";
  const std::string quota = prodigySharedCPUQuotaString(requestedMillis);
  // O_TRUNC is what a shell redirect uses on cgroupfs; it also keeps a plain
  // file fixture exact.
  const int fd = openat(sliceFD, "cpu.max", O_WRONLY | O_TRUNC | O_CLOEXEC);
  if (fd < 0) return "failed to open container cpu.max";
  const ssize_t written = write(fd, quota.data(), quota.size());
  close(fd);
  if (written != ssize_t(quota.size())) return "failed to write container cpu.max";

  const int readFD = openat(sliceFD, "cpu.max", O_RDONLY | O_CLOEXEC);
  if (readFD < 0) return "failed to read back container cpu.max";
  char buffer[64] = {};
  const ssize_t got = read(readFD, buffer, sizeof(buffer) - 1);
  close(readFD);
  std::string observed(buffer, got > 0 ? size_t(got) : 0);
  while (!observed.empty() && (observed.back() == '\n' || observed.back() == ' ')) observed.pop_back();
  return observed == quota ? nullptr : "container cpu.max did not take the requested quota";
}
