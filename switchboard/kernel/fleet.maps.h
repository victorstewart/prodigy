#pragma once

#include <switchboard/common/fleet.route.h>
#include <switchboard/kernel/csum.h>

// Maps and helpers of the packets that cross between clusters of a fleet. The
// wire format and what a router admits are in switchboard/common/fleet.wrap.h.

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, SWITCHBOARD_FLEET_COUNTERS);
  __type(key, __u32);
  __type(value, __u64);
} flt_count SEC(".maps");

__attribute__((__always_inline__)) static inline void switchboardFleetCount(__u32 counter)
{
  __u64 *value = bpf_map_lookup_elem(&flt_count, &counter);
  if (value != NULL)
  {
    *value += 1;
  }
}

// CLOCK_TAI runs at most 37 seconds ahead of Unix time; a receiver allows an
// hour.
__attribute__((__always_inline__)) static inline __u32 switchboardFleetEpochNow(void)
{
  return switchboardFleetEpochAt(bpf_ktime_get_tai_ns());
}

__attribute__((__always_inline__)) static inline const __u8 *switchboardFleetKeyAt(
    const __u8 keys[SWITCHBOARD_FLEET_KEY_EPOCHS][SWITCHBOARD_FLEET_WRAP_KEY_BYTES], __u32 first, __u32 epoch)
{
  __u32 index = epoch - first;
  barrier_var(index);
  return index < SWITCHBOARD_FLEET_KEY_EPOCHS ? keys[index] : NULL;
}

// The headers in front of a container's packet, as they leave and arrive.
struct switchboard_fleet_frame {
  struct ipv6hdr outer;
  struct udphdr udp;
  struct switchboard_fleet_wrap wrap;
  struct ipv6hdr inner;
};
_Static_assert(__builtin_offsetof(struct switchboard_fleet_frame, inner) == SWITCHBOARD_FLEET_WRAP_OVERHEAD,
               "the wrapper adds SWITCHBOARD_FLEET_WRAP_OVERHEAD bytes");

// The wrapper's UDP checksum, from the headers alone. A transport segment whose
// own checksum is right, or that still waits for the device to fill it in,
// sums to the complement of its pseudo-header, so the payload need not be read
// (Linux calls this local checksum offload). `innerSum` is that complement
// plus the sum of the inner network header.
__attribute__((__always_inline__)) static inline __sum16 switchboardFleetChecksum(const struct ipv6hdr *outer,
                                                                                   const struct udphdr *udp,
                                                                                   const struct switchboard_fleet_wrap *wrap,
                                                                                   __u32 innerSum)
{
  __s64 sum = bpf_csum_diff(NULL, 0, (__be32 *)&outer->saddr, 32, innerSum);
  if (sum < 0)
  {
    return 0;
  }
  const __u16 *words = (const __u16 *)wrap;
  __u64 total = (__u32)sum;
  total += (__u32)udp->len + bpf_htons(IPPROTO_UDP) + udp->source + udp->dest + udp->len;
  total += (__u32)words[0] + words[1] + words[2] + words[3];
  total = (total & 0xffffffffu) + (total >> 32);
  total = (total & 0xffffu) + (total >> 16);
  total = (total & 0xffffu) + (total >> 16);
  total = (total & 0xffffu) + (total >> 16);
  const __u16 checksum = (__u16)~total;
  return checksum == 0 ? 0xffff : checksum;
}

// An inner IPv6 header and its transport segment. Both addresses and the length
// are in the header and, complemented, in the segment's sum, so they cancel.
__attribute__((__always_inline__)) static inline __u32 switchboardFleetInnerSumIPv6(const struct ipv6hdr *inner)
{
  const __u16 *words = (const __u16 *)inner;
  return (__u32)words[0] + words[1] + words[3] + (__u16)~bpf_htons(inner->nexthdr);
}

// An inner IPv4 header sums to zero, being checked itself.
__attribute__((__always_inline__)) static inline __u32 switchboardFleetInnerSumIPv4(const struct iphdr *inner)
{
  __u32 pseudo = (inner->saddr & 0xffffu) + (inner->saddr >> 16) + (inner->daddr & 0xffffu) + (inner->daddr >> 16) +
                 bpf_htons(inner->protocol) + bpf_htons((__u16)(bpf_ntohs(inner->tot_len) - sizeof(*inner)));
  pseudo = (pseudo & 0xffffu) + (pseudo >> 16);
  pseudo = (pseudo & 0xffffu) + (pseudo >> 16);
  return (__u16)~pseudo;
}
