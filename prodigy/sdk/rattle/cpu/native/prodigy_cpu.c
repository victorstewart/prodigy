/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

/* The affinity calls that Rattle's library lacks. A mask is cpu_set_t's 1024 bits. */

#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(cpu_set_t) == 128, "cpu_set_t has 1024 bits");

/* 0, or an errno. */
int32_t prodigy_cpu_set_affinity(const uint8_t mask[128])
{
  cpu_set_t set;
  memcpy(&set, mask, sizeof(set));
  return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : errno;
}

int32_t prodigy_cpu_get_affinity(uint8_t mask[128])
{
  cpu_set_t set;
  CPU_ZERO(&set);
  if (sched_getaffinity(0, sizeof(set), &set) != 0)
  {
    return errno;
  }
  memcpy(mask, &set, sizeof(set));
  return 0;
}
