#pragma once

// One reading of this machine's load counters, taken when an operator device
// asks (NeuronTopic::machineLoad). Counters only: the Brain turns two readings
// into rates.

#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string_view>
#include <sys/statvfs.h>
#include <unistd.h>
#include <prodigy/operator.monitoring.h>

// Reads the unsigned number at the start of text, past spaces, and moves on.
static inline bool prodigyLoadNumber(std::string_view& text, uint64_t& value)
{
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
  if (text.empty() || text.front() < '0' || text.front() > '9') return false;
  value = 0;
  while (!text.empty() && text.front() >= '0' && text.front() <= '9')
  {
    value = value * 10 + uint64_t(text.front() - '0');
    text.remove_prefix(1);
  }
  return true;
}

// The first line of /proc/stat: user nice system idle iowait irq softirq steal
// (guest time is already part of user).
static inline bool prodigyParseLoadCPU(std::string_view text, uint64_t& busy, uint64_t& total)
{
  if (!text.starts_with("cpu ")) return false;
  text = text.substr(4, text.find('\n') == std::string_view::npos ? std::string_view::npos : text.find('\n') - 4);
  uint64_t fields[8] = {};
  uint32_t count = 0;
  while (count < 8 && prodigyLoadNumber(text, fields[count])) ++count;
  if (count < 4) return false;
  total = 0;
  for (uint64_t field : fields) total += field;
  busy = total - fields[3] - fields[4];
  return true;
}

static inline bool prodigyParseLoadMemory(std::string_view text, uint64_t& totalBytes, uint64_t& availableBytes)
{
  const auto field = [&](std::string_view name, uint64_t& bytes) {
    const size_t at = text.starts_with(name) ? 0 : text.find(std::string("\n") + std::string(name));
    if (at == std::string_view::npos) return false;
    std::string_view rest = text.substr(at + (text[at] == '\n') + name.size());
    if (!prodigyLoadNumber(rest, bytes)) return false;
    bytes *= 1024;
    return true;
  };
  return field("MemTotal:", totalBytes) && field("MemAvailable:", availableBytes);
}

// One interface of /proc/net/dev.
static inline bool prodigyParseLoadNetwork(std::string_view text, std::string_view interface, uint64_t& receivedBytes, uint64_t& sentBytes)
{
  while (!text.empty())
  {
    const size_t end = text.find('\n');
    std::string_view line = text.substr(0, end);
    text = end == std::string_view::npos ? std::string_view {} : text.substr(end + 1);
    while (!line.empty() && line.front() == ' ') line.remove_prefix(1);
    if (interface.empty() || !line.starts_with(interface) || line.size() <= interface.size() || line[interface.size()] != ':') continue;
    line.remove_prefix(interface.size() + 1);
    uint64_t fields[9] = {};
    for (uint64_t& value : fields)
      if (!prodigyLoadNumber(line, value)) return false;
    receivedBytes = fields[0];
    sentBytes = fields[8];
    return true;
  }
  return false;
}

static inline std::string prodigyReadLoadFile(const char *path, size_t limit)
{
  std::string text;
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return text;
  char buffer[4096];
  while (text.size() < limit)
  {
    const ssize_t count = ::read(fd, buffer, sizeof(buffer));
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) break;
    text.append(buffer, size_t(count));
  }
  (void)::close(fd);
  return text;
}

// A counter that cannot be read stays 0, which the Brain shows as unknown.
static inline void prodigySampleMachineLoad(const String& interface, const String& storageRoot, MachineLoadSample& sample)
{
  (void)prodigyParseLoadCPU(prodigyReadLoadFile("/proc/stat", 4096), sample.cpuBusyTicks, sample.cpuTotalTicks);
  (void)prodigyParseLoadMemory(prodigyReadLoadFile("/proc/meminfo", 8192), sample.memoryTotalBytes, sample.memoryAvailableBytes);
  (void)prodigyParseLoadNetwork(prodigyReadLoadFile("/proc/net/dev", 1024 * 1024),
                                std::string_view(reinterpret_cast<const char *>(interface.data()), interface.size()),
                                sample.receivedBytes, sample.sentBytes);
  struct statvfs storage = {};
  const std::string root(reinterpret_cast<const char *>(storageRoot.data()), storageRoot.size());
  if (::statvfs(root.c_str(), &storage) == 0)
  {
    sample.storageTotalBytes = uint64_t(storage.f_blocks) * storage.f_frsize;
    sample.storageFreeBytes = uint64_t(storage.f_bavail) * storage.f_frsize;
  }
}
