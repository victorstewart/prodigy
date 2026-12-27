#pragma once

#include <switchboard/kernel/fleet.maps.h>

// What a router of this cluster admits at the gateway address.

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, struct switchboard_fleet_receive);
  __uint(max_entries, SWITCHBOARD_FLEET_CLUSTERS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} flt_recv SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct switchboard_fleet_config);
  __uint(max_entries, 1);
} flt_config SEC(".maps");

// This cluster's tag and gateway, or NULL when it is in no fleet.
__attribute__((__always_inline__)) static inline const struct switchboard_fleet_config *switchboardFleetConfig(void)
{
  __u32 zero = 0;
  const struct switchboard_fleet_config *config = bpf_map_lookup_elem(&flt_config, &zero);
  return config != NULL && config->tag != 0 ? config : NULL;
}

__attribute__((__always_inline__)) static inline bool switchboardFleetKeyAccepted(const struct switchboard_fleet_receive *sender,
                                                                                  const __u8 key[SWITCHBOARD_FLEET_WRAP_KEY_BYTES])
{
  const __u32 now = switchboardFleetEpochNow();
  // The current hour first: nearly every packet stops there.
  const __u8 *current = switchboardFleetKeyAt(sender->keys, sender->first_epoch, now);
  if (current != NULL && bpf_memcmp(current, key, SWITCHBOARD_FLEET_WRAP_KEY_BYTES) == 0) return true;
  const __u8 *previous = switchboardFleetKeyAt(sender->keys, sender->first_epoch, now - 1u);
  if (previous != NULL && bpf_memcmp(previous, key, SWITCHBOARD_FLEET_WRAP_KEY_BYTES) == 0) return true;
  const __u8 *next = switchboardFleetKeyAt(sender->keys, sender->first_epoch, now + 1u);
  return next != NULL && bpf_memcmp(next, key, SWITCHBOARD_FLEET_WRAP_KEY_BYTES) == 0;
}

// Judges the outer headers of a packet sent to the gateway. `available` counts
// the bytes from the outer IPv6 header on. The kind of the wrapper, or 0 for a
// packet to drop, already counted. A fragment has another next header, so it
// never passes. The UDP checksum may be zero and is not verified: a damaged
// wrapper fails its key or address check, and a damaged inner packet fails the
// checksum its own receiver verifies.
__attribute__((__always_inline__)) static inline __u8 switchboardFleetAdmit(const struct ipv6hdr *outer,
                                                                            const struct udphdr *udp,
                                                                            const struct switchboard_fleet_wrap *wrap,
                                                                            __u32 available)
{
  const __u32 payload = bpf_ntohs(outer->payload_len);
  const __u8 kind = wrap->version_kind & 0xfu;
  if (outer->version != 6 || outer->nexthdr != IPPROTO_UDP || udp->dest != bpf_htons(SWITCHBOARD_FLEET_WRAP_PORT) ||
      udp->len != outer->payload_len || payload <= sizeof(*udp) + sizeof(*wrap) || available < sizeof(*outer) + payload ||
      switchboardFleetWrapKindValid(kind) == false || wrap->version_kind != switchboardFleetWrapVersionKind(kind))
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_MALFORMED);
    return 0;
  }
  __u32 tag = wrap->source_tag;
  const struct switchboard_fleet_receive *sender = bpf_map_lookup_elem(&flt_recv, &tag);
  if (sender == NULL)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_UNKNOWN_SENDER);
    return 0;
  }
  if (switchboardFleetKeyAccepted(sender, wrap->key) == false)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_WRONG_KEY);
    return 0;
  }
  return kind;
}

// The inner packet of a `container` wrapper: whole, and between the clusters
// the wrapper says.
__attribute__((__always_inline__)) static inline bool switchboardFleetContainerPacketValid(const struct ipv6hdr *outer,
                                                                                           const struct switchboard_fleet_wrap *wrap,
                                                                                           const struct ipv6hdr *inner,
                                                                                           __u8 localTag)
{
  if (inner->version == 6 &&
      (__u32)bpf_ntohs(inner->payload_len) + SWITCHBOARD_FLEET_WRAP_OVERHEAD == bpf_ntohs(outer->payload_len) &&
      switchboardFleetWrapContainerAddressesValid(wrap->source_tag, localTag, inner->saddr.s6_addr, inner->daddr.s6_addr))
  {
    return true;
  }
  switchboardFleetCount(SWITCHBOARD_FLEET_WRONG_ADDRESS);
  return false;
}
