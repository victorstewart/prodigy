#pragma once

#include <switchboard/kernel/maps.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_overlay_egress_device6_key);
  __type(value, struct switchboard_overlay_egress_device6_value);
  __uint(max_entries, 64);
} ovl_egdev6 SEC(".maps");

__attribute__((__always_inline__)) static inline struct switchboard_overlay_egress_device6_value *
overlayEgressDevice6Lookup(const __u8 source[16])
{
  if (source == NULL) return NULL;
  struct switchboard_overlay_egress_device6_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  return bpf_map_lookup_elem(&ovl_egdev6, &key);
}

__attribute__((__always_inline__)) static inline bool overlayLinkLocal(const __u8 address[16])
{
  return address[0] == 0xfe && (address[1] & 0xc0) == 0x80;
}

// An IPv4 source address uses the same table in its IPv4-mapped form.
__attribute__((__always_inline__)) static inline struct switchboard_overlay_egress_device6_value *
overlayEgressDevice4Lookup(__be32 source)
{
  struct switchboard_overlay_egress_device6_key key = {};
  key.source[10] = 0xff;
  key.source[11] = 0xff;
  bpf_memcpy(key.source + 12, &source, sizeof(source));
  return bpf_map_lookup_elem(&ovl_egdev6, &key);
}

// The MTU of each device ovl_egdev6 names, by interface index.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, 64);
} ovl_egmtu SEC(".maps");

// A machine can receive public traffic on one device and reach its siblings
// over another. A route's envelope must leave on the device that holds its
// outer source address: no other link leads to the next hop. NULL when that is
// the current device, or when no row names one.
__attribute__((__always_inline__)) static inline struct switchboard_overlay_egress_device6_value *
overlayOtherEgressDevice(const struct switchboard_overlay_machine_route *route, __u32 currentIfindex)
{
  if (route == NULL) return NULL;
  struct switchboard_overlay_egress_device6_value *device =
      route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 ? overlayEgressDevice6Lookup(route->source6)
                                                             : overlayEgressDevice4Lookup(route->source4);
  return device != NULL && device->ifindex != 0 && device->ifindex != currentIfindex ? device : NULL;
}

// The MTU of that other device. Zero when the envelope stays on the current
// one, or when its MTU is not known.
__attribute__((__always_inline__)) static inline __u32 overlayOtherEgressMTU(const struct switchboard_overlay_machine_route *route,
                                                                             __u32 currentIfindex)
{
  struct switchboard_overlay_egress_device6_value *device = overlayOtherEgressDevice(route, currentIfindex);
  if (device == NULL) return 0;
  __u32 ifindex = device->ifindex;
  const __u32 *mtu = bpf_map_lookup_elem(&ovl_egmtu, &ifindex);
  return mtu != NULL ? *mtu : 0;
}

// The largest public packet the wormhole envelope can carry on this route.
__attribute__((__always_inline__)) static inline __u32 overlayWormholeInnerMTU(const struct switchboard_overlay_machine_route *route,
                                                                               __u32 currentIfindex)
{
  const __u32 mtu = overlayOtherEgressMTU(route, currentIfindex);
  return mtu != 0 ? switchboardPacketBudgetWormholeInnerMTU(mtu) : WORMHOLE_PUBLIC_INGRESS_L3_MTU;
}

// Sends an envelope a host hook just built to the device its route leaves on.
// TC_ACT_OK when that is the device the hook serves: the caller transmits as
// before. The gateway MAC belongs to the primary device, so a gateway route
// elsewhere takes its next hop from the kernel's neighbour table.
__attribute__((__always_inline__)) static inline int overlayRedirectToOtherDevice(struct __sk_buff *skb)
{
  void *end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (void *)(long)skb->data;
  if ((void *)(eth + 1) > end) return TC_ACT_OK;
  struct switchboard_overlay_egress_device6_value *device = NULL;
  if (eth->h_proto == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *outer6 = (void *)(eth + 1);
    if ((void *)(outer6 + 1) > end) return TC_ACT_OK;
    device = overlayEgressDevice6Lookup(outer6->saddr.s6_addr);
  }
  else if (eth->h_proto == BE_ETH_P_IP)
  {
    struct iphdr *outer4 = (void *)(eth + 1);
    if ((void *)(outer4 + 1) > end) return TC_ACT_OK;
    device = overlayEgressDevice4Lookup(outer4->saddr);
  }
  if (device == NULL || device->ifindex == 0 || device->ifindex == skb->ifindex) return TC_ACT_OK;
  __u32 zero = 0;
  struct mac *gateway = bpf_map_lookup_elem(&gw_mac_map, &zero);
  if (gateway != NULL && bpf_memcmp(eth->h_dest, gateway, ETH_ALEN) == 0)
    return bpf_redirect_neigh(device->ifindex, NULL, 0, 0);
  bpf_memcpy(eth->h_source, device->source_mac, ETH_ALEN);
  return bpf_redirect(device->ifindex, 0);
}
