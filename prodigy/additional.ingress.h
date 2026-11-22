#pragma once

#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>

#include <networking/includes.h>

static inline bool prodigyInterfaceDeviceNameValid(const char *name, size_t size)
{
  if (!size || size >= IF_NAMESIZE) return false;
  for (size_t i = 0; i < size; ++i) { const char c = name[i]; if (!(c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return false; }
  return true;
}

// The selection is a root-owned host policy, shared by the Neuron that
// attaches it and Mothership's narrowly scoped retirement tool.
static inline bool prodigyResolveOptionalInterfaceDevice(const char *path, String& device, String *failureReport = nullptr)
{
  device.clear();
  int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    if (errno == ENOENT) return true;
    if (failureReport) failureReport->snprintf<"optional interface configuration open failed errno={itoa}"_ctv>(uint32_t(errno));
    return false;
  }
  struct stat metadata = {};
  char value[IF_NAMESIZE + 2] = {};
  ssize_t bytes = ::read(fd, value, sizeof(value));
  const int readErrno = errno;
  const bool safe = ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_uid == 0 &&
                    (metadata.st_mode & 0022) == 0 && metadata.st_nlink == 1 && bytes > 0 && bytes < ssize_t(sizeof(value));
  ::close(fd);
  if (!safe) { if (failureReport) failureReport->snprintf<"optional interface configuration rejected errno={itoa}"_ctv>(uint32_t(readErrno)); return false; }
  if (value[bytes - 1] == '\n') { --bytes; value[bytes] = '\0'; }
  if (!prodigyInterfaceDeviceNameValid(value, size_t(bytes)) || value[bytes] != '\0') { if (failureReport) failureReport->assign("optional interface name is invalid"_ctv); return false; }
  device.assign(value, bytes);
  return true;
}

static inline bool prodigyInstallFleetPrivateOverlayDevice(const char *directory, const String& name)
{
#ifdef __linux__
  const auto *raw = reinterpret_cast<const char *>(name.data());
  if (!prodigyInterfaceDeviceNameValid(raw, name.size())) return false;
  const std::string path = std::string(directory) + "/private-overlay-interface";
  String existing; if (!prodigyResolveOptionalInterfaceDevice(path.c_str(), existing)) return false;
  if (!existing.empty()) return existing == name;
  if (::mkdir(directory, 0755) != 0 && errno != EEXIST) return false;
  int parent = ::open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW); struct stat info = {};
  if (parent < 0) return false;
  if (::fstat(parent, &info) != 0 || info.st_uid != 0 || (info.st_mode & 0022)) { ::close(parent); return false; }
  std::string temp = std::string(directory) + "/.private-overlay-XXXXXX"; int fd = ::mkostemp(temp.data(), O_CLOEXEC);
  if (fd < 0) { ::close(parent); return false; }
  const std::string value = std::string(raw, name.size()) + "\n";
  bool written = ::write(fd, value.data(), value.size()) == ssize_t(value.size()) && ::fsync(fd) == 0;
  if (::close(fd) != 0) written = false;
  const char *base = temp.data() + temp.find_last_of('/') + 1;
  const bool installed = written && (::renameat2(parent, base, parent, "private-overlay-interface", RENAME_NOREPLACE) == 0 || errno == EEXIST);
  ::unlinkat(parent, base, 0); const bool durable = installed && ::fsync(parent) == 0; ::close(parent);
  return durable && prodigyResolveOptionalInterfaceDevice(path.c_str(), existing) && existing == name;
#else
  (void)directory; (void)name; return false;
#endif
}

static inline bool prodigyResolveOptionalAdditionalIngressDevice(String& device, String *failureReport = nullptr)
{
  return prodigyResolveOptionalInterfaceDevice("/etc/prodigy/additional-ingress-interface", device, failureReport);
}

// A physical private-overlay link is separately selected from the decrypted
// tunnel veth above. Both selections are root-owned files: no control-plane
// input may choose a host attachment point.
static inline bool prodigyResolveOptionalPrivateOverlayDevice(String& device, String *failureReport = nullptr)
{
  return prodigyResolveOptionalInterfaceDevice("/etc/prodigy/private-overlay-interface", device, failureReport);
}
