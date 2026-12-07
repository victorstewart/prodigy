#pragma once

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <networking/includes.h>

// First-boot inputs carry bootstrap SSH keys and cluster authority. They are
// accepted only from private files: process arguments are readable by every
// local user through /proc/<pid>/cmdline.

class ProdigyStartupArguments {
public:

  bool haveNetdev = false;
  String netdev;
  String bootJSONPath;
  String transportTLSJSONPath;
  bool persistOnly = false;
  bool printBootState = false;
  bool resetBrainSnapshot = false;
};

// Arguments that the runtime itself consumes later (for example --isolated)
// are left for Prodigy::prepare.
static inline bool prodigyParseStartupArguments(int argc, char *argv[], ProdigyStartupArguments& arguments, String& failure)
{
  arguments = {};
  failure.clear();

  for (int i = 1; i < argc; ++i)
  {
    const char *arg = argv[i];

    if (std::strncmp(arg, "--netdev=", 9) == 0)
    {
      arguments.haveNetdev = true;
      arguments.netdev.assign(arg + 9);
    }
    else if (std::strcmp(arg, "--boot-json") == 0 || std::strncmp(arg, "--boot-json=", 12) == 0)
    {
      failure.assign("--boot-json is not accepted because process arguments are visible to every local user; use --boot-json-path with a private file"_ctv);
      return false;
    }
    else if (std::strncmp(arg, "--boot-json-path=", 17) == 0)
    {
      arguments.bootJSONPath.assign(arg + 17);
    }
    else if (std::strcmp(arg, "--persist-only") == 0)
    {
      arguments.persistOnly = true;
    }
    else if (std::strncmp(arg, "--transport-tls-json-path=", 26) == 0)
    {
      arguments.transportTLSJSONPath.assign(arg + 26);
    }
    else if (std::strcmp(arg, "--reset-brain-snapshot") == 0)
    {
      arguments.resetBrainSnapshot = true;
    }
    else if (std::strcmp(arg, "--print-boot-state") == 0)
    {
      arguments.printBootState = true;
    }
  }

  return true;
}

constexpr uint64_t prodigyPrivateInputFileMaximumBytes = 1024ULL * 1024ULL;

// Reads a boot or transport TLS input. The file must be a regular file (never
// a symlink, FIFO, or device) owned by this user that no other user can
// rewrite, and no larger than 1 MiB.
static inline bool prodigyReadPrivateInputFile(const String& path, String& content, String& failure)
{
  content.clear();
  failure.clear();

  String pathText = {};
  pathText.assign(path);
  int fd = ::open(pathText.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
  if (fd < 0)
  {
    failure.snprintf<"failed to open {} errno={itoa}"_ctv>(path, uint64_t(errno));
    return false;
  }

  struct stat status = {};
  if (::fstat(fd, &status) != 0)
  {
    failure.snprintf<"failed to inspect {} errno={itoa}"_ctv>(path, uint64_t(errno));
    ::close(fd);
    return false;
  }

  if (S_ISREG(status.st_mode) == false)
  {
    failure.snprintf<"{} must be a regular file"_ctv>(path);
    ::close(fd);
    return false;
  }

  if (status.st_uid != ::geteuid())
  {
    failure.snprintf<"{} must be owned by the current user"_ctv>(path);
    ::close(fd);
    return false;
  }

  if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0)
  {
    failure.snprintf<"{} must not be group or world writable"_ctv>(path);
    ::close(fd);
    return false;
  }

  if (status.st_size < 0 || uint64_t(status.st_size) > prodigyPrivateInputFileMaximumBytes)
  {
    failure.snprintf<"{} exceeds the 1 MiB input limit"_ctv>(path);
    ::close(fd);
    return false;
  }

  char buffer[4096] = {};
  for (;;)
  {
    ssize_t readBytes = ::read(fd, buffer, sizeof(buffer));
    if (readBytes < 0 && errno == EINTR)
    {
      continue;
    }
    if (readBytes < 0)
    {
      failure.snprintf<"failed to read {} errno={itoa}"_ctv>(path, uint64_t(errno));
      ::close(fd);
      content.clear();
      return false;
    }
    if (readBytes == 0)
    {
      break;
    }
    // The file may grow after fstat; the limit applies to what is read.
    if (content.size() + uint64_t(readBytes) > prodigyPrivateInputFileMaximumBytes)
    {
      failure.snprintf<"{} exceeds the 1 MiB input limit"_ctv>(path);
      ::close(fd);
      content.clear();
      return false;
    }
    content.append(reinterpret_cast<const uint8_t *>(buffer), uint64_t(readBytes));
  }

  ::close(fd);
  return true;
}
