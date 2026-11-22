#pragma once

#include <switchboard/common/local_container_subnet.h>
#include <switchboard/kernel/overlay.egress.device.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_overlay_ingress_peer4_key);
  __type(value, __u8);
  __uint(max_entries, 1024);
} ovl_peer4 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_overlay_ingress_peer6_key);
  __type(value, __u8);
  __uint(max_entries, 1024);
} ovl_peer6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_public_ipv6_tunnel_ingress_key);
  __type(value, struct switchboard_public_ipv6_tunnel_ingress_value);
  __uint(max_entries, 1024);
} ovl_pubtun6 SEC(".maps");

// ECMP can deliver a native public tunnel to a sibling rather than the
// endpoint's owner. This map permits that sibling to retain only the exact
// authenticated outer packet for the kernel's owner /128 FIB route.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_public_ipv6_tunnel_ingress_key);
  __type(value, struct switchboard_public_ipv6_tunnel_ingress_value);
  __uint(max_entries, 1024);
} ovl_pubtrans6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_public_ipv6_tunnel_site_key);
  __type(value, __u8);
  __uint(max_entries, 1024);
} ovl_pubsite6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_public_ipv6_tunnel_last_hop_key);
  __type(value, struct switchboard_public_ipv6_tunnel_last_hop_value);
  __uint(max_entries, 1024);
} ovl_publhop6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_public_ipv6_tunnel_last_hop_outer_key);
  __type(value, __u8);
  __uint(max_entries, 1024);
} ovl_plhopout6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_delegated_site_egress_key);
  __type(value, struct switchboard_delegated_site_egress_value);
  __uint(max_entries, 4096);
} ovl_lanout6 SEC(".maps");

__attribute__((__always_inline__)) static inline bool switchboardIPv6IsGUA(const __u8 address[16])
{
  return address != NULL && (address[0] & 0xe0u) == 0x20u;
}

__attribute__((__always_inline__)) static inline struct switchboard_public_ipv6_tunnel_ingress_value *
overlayPublicIPv6TunnelIngressLookup(const __u8 source[16], const __u8 destination[16])
{
  if (source == NULL || destination == NULL)
  {
    return NULL;
  }
  struct switchboard_public_ipv6_tunnel_ingress_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  bpf_memcpy(key.destination, destination, sizeof(key.destination));
  return bpf_map_lookup_elem(&ovl_pubtun6, &key);
}

__attribute__((__always_inline__)) static inline struct switchboard_public_ipv6_tunnel_ingress_value *
overlayPublicIPv6TunnelTransitLookup(const __u8 source[16], const __u8 destination[16])
{
  if (source == NULL || destination == NULL)
  {
    return NULL;
  }
  struct switchboard_public_ipv6_tunnel_ingress_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  bpf_memcpy(key.destination, destination, sizeof(key.destination));
  return bpf_map_lookup_elem(&ovl_pubtrans6, &key);
}

__attribute__((__always_inline__)) static inline struct switchboard_public_ipv6_tunnel_last_hop_value *
overlayPublicIPv6TunnelLastHopLookup(const __u8 source[16], const __u8 destination[16], const __u8 peerSitePrefix[12])
{
  if (source == NULL || destination == NULL || peerSitePrefix == NULL)
  {
    return NULL;
  }
  struct switchboard_public_ipv6_tunnel_last_hop_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  bpf_memcpy(key.destination, destination, sizeof(key.destination));
  bpf_memcpy(key.peer_site_prefix, peerSitePrefix, sizeof(key.peer_site_prefix));
  return bpf_map_lookup_elem(&ovl_publhop6, &key);
}

__attribute__((__always_inline__)) static inline bool overlayPublicIPv6TunnelLastHopOuterKnown(
    const __u8 source[16], const __u8 destination[16])
{
  if (source == NULL || destination == NULL)
  {
    return false;
  }
  struct switchboard_public_ipv6_tunnel_last_hop_outer_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  bpf_memcpy(key.destination, destination, sizeof(key.destination));
  return bpf_map_lookup_elem(&ovl_plhopout6, &key) != NULL;
}

__attribute__((__always_inline__)) static inline bool overlayPublicIPv6TunnelSiteAuthorized(
    const __u8 innerSource[16], const __u8 innerDestination[16], const struct local_container_subnet6 *localSubnet)
{
  if (innerSource == NULL || innerDestination == NULL || localSubnet == NULL ||
      switchboardContainerNetworkPrefixMatchesIPv6(innerSource) == false ||
      switchboardContainerNetworkPrefixMatchesIPv6(innerDestination) == false ||
      innerDestination[11] != localSubnet->dpfx)
  {
    return false;
  }
  struct switchboard_public_ipv6_tunnel_site_key key = {};
  bpf_memcpy(key.peer_site_prefix, innerSource, sizeof(key.peer_site_prefix));
  bpf_memcpy(key.local_site_prefix, innerDestination, sizeof(key.local_site_prefix));
  return bpf_map_lookup_elem(&ovl_pubsite6, &key) != NULL;
}

__attribute__((__always_inline__)) static inline bool overlayPublicIPv6TunnelIngressInnerAuthorized(
    const struct switchboard_public_ipv6_tunnel_ingress_value *grant,
    const __u8 innerSource[16], const __u8 innerDestination[16], const struct local_container_subnet6 *localSubnet)
{
  if (grant == NULL || innerSource == NULL || innerDestination == NULL || localSubnet == NULL ||
      bpf_memcmp(innerSource, grant->peer_site_prefix, sizeof(grant->peer_site_prefix)) != 0 ||
      bpf_memcmp(innerDestination, grant->local_site_prefix, sizeof(grant->local_site_prefix)) != 0 ||
      switchboardContainerNetworkPrefixMatchesIPv6(grant->local_site_prefix) == false ||
      grant->local_site_prefix[11] != localSubnet->dpfx)
  {
    return false;
  }
  if (grant->peer_machine)
  {
    __u32 machine = 0;
    if (!switchboardExtractOverlayMachineIdentityFromIPv6(innerSource, &machine) || machine != grant->peer_machine) return false;
  }
  return true;
}

__attribute__((__always_inline__)) static inline bool overlayPublicIPv6TunnelLastHopInnerAuthorized(
    const struct switchboard_public_ipv6_tunnel_last_hop_value *grant,
    const __u8 innerSource[16], const __u8 innerDestination[16], const struct local_container_subnet6 *localSubnet)
{
  if (grant == NULL || innerSource == NULL || innerDestination == NULL || localSubnet == NULL ||
      bpf_memcmp(innerSource, grant->peer_site_prefix, sizeof(grant->peer_site_prefix)) != 0 ||
      bpf_memcmp(innerDestination, grant->local_site_prefix, sizeof(grant->local_site_prefix)) != 0 ||
      switchboardContainerNetworkPrefixMatchesIPv6(grant->local_site_prefix) == false ||
      grant->local_site_prefix[11] != localSubnet->dpfx)
  {
    return false;
  }
  return true;
}

__attribute__((__always_inline__)) static inline bool overlayIngressPeerAuthorizedIPv4(__be32 source, __be32 destination)
{
  struct switchboard_overlay_ingress_peer4_key key = {
      .source = source,
      .destination = destination,
  };
  return bpf_map_lookup_elem(&ovl_peer4, &key) != NULL;
}

__attribute__((__always_inline__)) static inline bool overlayLocalIngressMetadataAuthorized(const struct __sk_buff *skb)
{
  if (skb == NULL)
  {
    return false;
  }
  void *data = (void *)(long)skb->data;
  __u32 *marker = (void *)(long)skb->data_meta;
  return (void *)(marker + 1) <= data && *marker == SWITCHBOARD_OVERLAY_LOCAL_XDP_META_MAGIC;
}

__attribute__((__always_inline__)) static inline bool overlayIngressPeerAuthorizedIPv6(const struct __sk_buff *skb,
                                                                                        const __u8 source[16],
                                                                                        const __u8 destination[16],
                                                                                        const struct local_container_subnet6 *localSubnet)
{
  if (source == NULL || destination == NULL)
  {
    return false;
  }

  if (localSubnet != NULL &&
      bpf_memcmp(source, container_network_subnet6.value, sizeof(container_network_subnet6.value)) == 0 &&
      bpf_memcmp(destination, container_network_subnet6.value, sizeof(container_network_subnet6.value)) == 0 &&
      bpf_memcmp(source + 11, localSubnet, sizeof(*localSubnet)) == 0 && source[15] == 0 &&
      bpf_memcmp(destination + 11, localSubnet, sizeof(*localSubnet)) == 0 &&
      overlayLocalIngressMetadataAuthorized(skb))
  {
    return true;
  }

  struct switchboard_overlay_ingress_peer6_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  bpf_memcpy(key.destination, destination, sizeof(key.destination));
  return bpf_map_lookup_elem(&ovl_peer6, &key) != NULL;
}
