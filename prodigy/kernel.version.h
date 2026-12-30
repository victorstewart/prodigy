#pragma once

#include <charconv>
#include <cstdint>
#include <cstring>
#include <string_view>

// Ring needs Linux 7.1 for incremental receive buffers and inline timer values.
// Linux 7.2.0 to 7.2.13 and 7.3.0 to 7.3.1 can lose the wake-up of a
// DEFER_TASKRUN ring, which every Ring is, and leave it asleep with work
// waiting. prodigy_dev_test_cluster.sh applies the same rule.
#define PRODIGY_SUPPORTED_KERNELS "Linux 7.1, 7.2.14 or later in 7.2, 7.3.2 or later in 7.3, or 7.4 and newer"

static inline bool prodigyKernelReleaseSupported(std::string_view release)
{
  uint32_t version[3] = {};
  const char *cursor = release.data();
  const char *end = cursor + release.size();
  for (uint32_t part = 0; part < 3; ++part)
  {
    auto [next, error] = std::from_chars(cursor, end, version[part]);
    if (error != std::errc())
    {
      return false;
    }
    cursor = next;
    if (cursor == end || *cursor != '.')
    {
      // 7.4-rc1 and 7.4 have no patch number, but a minor number is required.
      if (part == 0) return false;
      break;
    }
    ++cursor;
  }

  const auto [major, minor, patch] = version;
  if (major != 7) return major > 7;
  if (minor == 2) return patch >= 14;
  if (minor == 3) return patch >= 2;
  return minor >= 1;
}
