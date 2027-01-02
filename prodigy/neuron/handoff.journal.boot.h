#pragma once

#include <prodigy/containerstore.h>

struct ProdigyHandoffJournalBoot {
  // The journal names live programs, hooks and bpffs pins; none survives a
  // reboot. A sidecar records the boot that wrote it. A journal written by a
  // bundle that predates the sidecar has none and is treated as current.
  static String bootPath(const String& journalPath)
  {
    String result(journalPath);
    result.append(".boot"_ctv);
    return result;
  }

  static bool readBootID(const String& bootIDPath, String& bootID)
  {
    bootID.clear();
    String terminatedPath(bootIDPath);
    const int fd = ::open(terminatedPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    char value[64] = {};
    ssize_t count;
    do { count = ::read(fd, value, sizeof(value)); } while (count < 0 && errno == EINTR);
    (void)::close(fd);
    if (count < 36) return false;
    bootID.assign(value, 36);
    return true;
  }

  static bool currentBootID(String& bootID)
  {
    return readBootID("/proc/sys/kernel/random/boot_id"_ctv, bootID);
  }

  static bool recordedBeforeThisBoot(const String& journalPath)
  {
    String recorded = {}, current = {};
    return readBootID(bootPath(journalPath), recorded) && currentBootID(current) && recorded.equals(current) == false;
  }

  static bool persistBytes(const String& journalPath, const String& bytes, String& failure)
  {
    // Record the boot first: a journal is never newer than its boot record.
    String bootID = {};
    if (currentBootID(bootID))
    {
      if (!ContainerStore::atomicWriteRuntimeFile(bootPath(journalPath), bootID, &failure)) return false;
    }
    else if (!ContainerStore::removeRuntimeFile(bootPath(journalPath), &failure))
    {
      return false;
    }
    return ContainerStore::atomicWriteRuntimeFile(journalPath, bytes, &failure);
  }

  static bool remove(const String& journalPath, String& failure)
  {
    return ContainerStore::removeRuntimeFile(journalPath, &failure) &&
           ContainerStore::removeRuntimeFile(bootPath(journalPath), &failure);
  }
};
