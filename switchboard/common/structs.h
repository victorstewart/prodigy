#pragma once

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/types.h>

#include <switchboard/common/constants.h>

enum {
  SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4 = 4,
  SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 = 6,
};

// Keep the existing route value ABI: `use_gateway_mac` was a bool on the
// wire, and value 2 occupies its previously-invalid range.  The redirect
// target lives in byte zero of next_hop_mac, which is unused by gateway-MAC
// routes.  This lets site-route candidates gain a local netkit action without
// reinterpreting old pinned ovl_mach_full values.
enum {
  SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC = 0,
  SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC = 1,
  SWITCHBOARD_OVERLAY_ROUTE_ACTION_LOCAL_CONTAINER_REDIRECT = 2,
};

enum {
  SWITCHBOARD_MASQUE_GATEWAY_FRAGMENT_FIRST = 252,
  SWITCHBOARD_MASQUE_GATEWAY_FRAGMENT_SECOND = 253,
};

enum {
  SWITCHBOARD_IP_PROTOCOL_IPIP = 4,
  SWITCHBOARD_IP_PROTOCOL_TCP = 6,
  SWITCHBOARD_IP_PROTOCOL_UDP = 17,
  SWITCHBOARD_IP_PROTOCOL_GRE = 47,
  SWITCHBOARD_IP_PROTOCOL_IPV6 = 41,
};

struct portal_definition {
  union {
    __be32 addr4;
    __be32 addr6[4];
  };
  __u16 port;
  __u8 proto;
};

struct portal_meta {
  __u32 flags;
  __u32 slot;
};

struct container_id {
  __u8 value[5]; // 1 datacenter byte + 3 machine bytes + 1 container byte
  bool hasID;
};

struct switchboard_whitehole_binding {
  struct container_id container;
  __u64 nonce;
};

struct switchboard_whitehole_reply {
  struct switchboard_whitehole_binding binding;
  __u64 expiresAtNs;
};

struct switchboard_wormhole_target_key {
  __u32 slot;
  __u8 container[5];
};

struct switchboard_wormhole_egress_key {
  __u8 container[5];
  // Previously zero padding. Existing IPv6 keys retain their representation.
  __u8 ipv4;
  __u16 port;
  __u8 proto;
};

struct switchboard_wormhole_egress4_key {
  __be32 addr;
  __u16 port;
  __u8 proto;
  __u8 padding;
};

struct switchboard_wormhole_egress_binding {
  union {
    __be32 addr4;
    __be32 addr6[4];
    // IPv4 flow rows have twelve unused address bytes. Keep the selected
    // endpoint incarnation alongside the shared portal generation without
    // changing any map key, value size, IPv6 address or NAT address offset.
    struct {
      __be32 address;
      __u32 reserved;
      __u64 endpoint_generation;
    } flow4;
  };
  __u64 owner_generation;
  __u16 port;
  __u8 proto;
  __u8 is_ipv6;
  __u8 admission_profile;
  __u16 admission_reserved;
};

enum { SWITCHBOARD_WORMHOLE_ADMISSION_NONE = 0, SWITCHBOARD_WORMHOLE_ADMISSION_PAIR_GRANT = 1 };
enum { SWITCHBOARD_PAIR_ADMISSION_PENDING = 1, SWITCHBOARD_PAIR_ADMISSION_CONSUMED = 2 };

struct switchboard_pair_admission_grant {
  __u64 pair_uuid_hi, pair_uuid_lo, route_uuid_hi, route_uuid_lo;
  __u64 route_generation, root_generation, key_epoch, expires_at_ns;
  __u8 target_container[5]; __u8 reserved[3];
  __u32 target_machine_fragment;
  union {
    struct { __u32 state; __be32 initial_syn_sequence; };
    __u64 consumption;
  };
  __u64 consumed_expires_at_ns;
};
struct switchboard_pair_admission_route_key { __u64 pair_uuid_hi, pair_uuid_lo, route_uuid_hi, route_uuid_lo; };
struct switchboard_pair_admission_route_policy {
  __u64 route_generation, root_generation, key_epoch, expires_at_ns;
  __u8 state; __u8 reserved[7];
};
enum { SWITCHBOARD_PAIR_ADMISSION_ROUTE_ACTIVE = 1, SWITCHBOARD_PAIR_ADMISSION_ROUTE_DRAINING = 2, SWITCHBOARD_PAIR_ADMISSION_ROUTE_REVOKED = 3 };

struct switchboard_pair_admission_identity {
  struct switchboard_pair_admission_route_key route;
  __u64 route_generation, root_generation, key_epoch;
};

enum {
  SWITCHBOARD_WORMHOLE_FLOW_PRIVATE = 1,
  SWITCHBOARD_WORMHOLE_FLOW_PUBLIC = 2,
};

enum {
  SWITCHBOARD_WORMHOLE_FLOW_PENDING = 1,
  SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN = 2,
  SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED = 3,
  SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED_CLOSING = 4,
};

struct switchboard_wormhole_flow {
  struct switchboard_wormhole_egress_binding binding;
  __u8 container[5];
  __u8 disposition;
  __u8 admission_profile;
  __u8 reserved;
  struct switchboard_pair_admission_identity admission;
  union {
    struct {
      __u32 phase;
      __be32 expectedAck;
    };
    __u64 transition;
  };
  __u64 expiresAtNs;
};

static inline __u64 switchboardWormholeFlowTransition(__u32 phase, __be32 expectedAck)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return ((__u64)(__u32)expectedAck << 32) | (__u64)phase;
#else
  return ((__u64)phase << 32) | (__u64)(__u32)expectedAck;
#endif
}

static inline __u32 switchboardWormholeFlowTransitionPhase(__u64 transition)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return (__u32)transition;
#else
  return (__u32)(transition >> 32);
#endif
}

static inline __be32 switchboardWormholeFlowTransitionExpectedAck(__u64 transition)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return (__be32)(transition >> 32);
#else
  return (__be32)transition;
#endif
}

// Public ingress keeps its original tuple until target-host DNAT. This compact
// keyed-GRE header carries only the routing identity that ordinary IP-in-IP
// lacks; it is removed before the packet reaches the container socket.
struct switchboard_wormhole_overlay_header {
  __be16 flags;
  __be16 protocol;
  __u8 container[5];
  __u8 version;
  __be16 reserved;
} __attribute__((packed));

struct switchboard_owned_routable_prefix4_key {
  __u32 prefixlen;
  __be32 addr;
};

struct switchboard_owned_routable_prefix6_key {
  __u32 prefixlen;
  __u8 addr[16];
};

struct switchboard_overlay_prefix4_key {
  __u32 prefixlen;
  __be32 addr;
};

struct switchboard_overlay_prefix6_key {
  __u32 prefixlen;
  __u8 addr[16];
};

struct switchboard_overlay_hosted_ingress_route4 {
  __u32 machine_fragment;
};

struct switchboard_overlay_hosted_ingress_route6 {
  __u32 machine_fragment;
};

struct switchboard_overlay_machine_route_key {
  __u32 fragment;
};

struct switchboard_overlay_machine_route {
  __u8 family;
  __u8 use_gateway_mac;
  __u8 next_hop_mac[6];
  __be32 next_hop4;
  __u8 next_hop6[16];
  __be32 source4;
  __u8 source6[16];
};

// Kept separate from ovl_mach_full: a local source address selects the only
// interface permitted to emit an exact machine route.
struct switchboard_overlay_egress_device6_key { __u8 source[16]; };
struct switchboard_overlay_egress_device6_value { __u32 ifindex; __u8 source_mac[6]; };

// A separate, versioned map value for remote datacenter (/96) fallbacks.
// Do not change switchboard_overlay_machine_route: old ovl_mach_full pins
// retain that value ABI and continue to serve exact machine routes.
#define SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_VERSION 1u
#define SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_MAX_CANDIDATES 3u
struct switchboard_overlay_site_route_set {
  __u8 version;
  __u8 count;
  __u8 reserved[2];
  struct switchboard_overlay_machine_route candidates[SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_MAX_CANDIDATES];
};

struct switchboard_overlay_ingress_peer4_key {
  __be32 source;
  __be32 destination;
};

struct switchboard_overlay_ingress_peer6_key {
  __u8 source[16];
  __u8 destination[16];
};

// Exact public underlay endpoints select one authenticated pair of inner
// datacenter /96s.  Keep it separate from ovl_peer6 so private/intra-site
// peers cannot accidentally authorize a public tunnel tuple.
struct switchboard_public_ipv6_tunnel_ingress_key {
  __u8 source[16];
  __u8 destination[16];
};

struct switchboard_public_ipv6_tunnel_ingress_value {
  __u8 peer_site_prefix[12];
  __u8 local_site_prefix[12];
  __u32 owner_machine; /* zero on the endpoint owner, exact overlay identity at other ingress */
  __u32 peer_machine; /* optional exact inner source for a worker data grant */
};

struct switchboard_public_ipv6_tunnel_site_key {
  __u8 peer_site_prefix[12];
  __u8 local_site_prefix[12];
};

// A public tunnel may decapsulate on one authenticated gateway and take one
// ordinary overlay hop to the receiving machine.  The receiver binds that
// exact outer machine tuple to the original pair of site prefixes.
// One selected LAN gateway may originate a native tunnel for an enrolled
// worker. The outer LAN tuple and destination site identify the grant.
struct switchboard_delegated_site_egress_key {
  __u8 worker[16], gateway[16], destination_site[12];
};
struct switchboard_delegated_site_egress_value {
  __u32 worker_machine, input_ifindex;
  __u8 public_source[16], public_destination[16];
};

struct switchboard_public_ipv6_tunnel_last_hop_key {
  __u8 source[16];
  __u8 destination[16];
  __u8 peer_site_prefix[12];
};

struct switchboard_public_ipv6_tunnel_last_hop_outer_key {
  __u8 source[16];
  __u8 destination[16];
};

struct switchboard_public_ipv6_tunnel_last_hop_value {
  __u8 peer_site_prefix[12];
  __u8 local_site_prefix[12];
};

struct switchboard_overlay_config {
  __u8 container_network_enabled;
  __u8 reserved[3];
};

static inline __be16 switchboardHostToBE16(__u16 host)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return (__be16)__builtin_bswap16(host);
#else
  return (__be16)host;
#endif
}

static inline __u16 switchboardBE16ToHost(__be16 network)
{
  return (__u16)switchboardHostToBE16((__u16)network);
}

static inline void switchboardBuildWormholeOverlayHeader(struct switchboard_wormhole_overlay_header *header,
                                                         const struct container_id *containerID,
                                                         bool innerIPv6)
{
  if (header == 0)
  {
    return;
  }

  __builtin_memset(header, 0, sizeof(*header));
  if (containerID == 0 || containerID->hasID == false)
  {
    return;
  }

  header->flags = switchboardHostToBE16(SWITCHBOARD_WORMHOLE_GRE_FLAGS);
  header->protocol = switchboardHostToBE16(innerIPv6 ? ETH_P_IPV6 : ETH_P_IP);
  __builtin_memcpy(header->container, containerID->value, sizeof(header->container));
  header->version = SWITCHBOARD_WORMHOLE_OVERLAY_VERSION;
}

static inline bool switchboardWormholeOverlayHeaderValid(const struct switchboard_wormhole_overlay_header *header)
{
  if (header == 0 ||
      header->flags != switchboardHostToBE16(SWITCHBOARD_WORMHOLE_GRE_FLAGS) ||
      header->version != SWITCHBOARD_WORMHOLE_OVERLAY_VERSION ||
      header->reserved != 0 ||
      (header->protocol != switchboardHostToBE16(ETH_P_IPV6) && header->protocol != switchboardHostToBE16(ETH_P_IP)))
  {
    return false;
  }

  return header->container[0] != 0 && header->container[4] != 0;
}

static inline bool switchboardWormholeOverlayContainerID(const struct switchboard_wormhole_overlay_header *header,
                                                         struct container_id *containerID)
{
  if (containerID == 0 || switchboardWormholeOverlayHeaderValid(header) == false)
  {
    return false;
  }

  __builtin_memset(containerID, 0, sizeof(*containerID));
  __builtin_memcpy(containerID->value, header->container, sizeof(containerID->value));
  containerID->hasID = true;
  return true;
}

static inline __u32 switchboardPacketBudgetEthernetHeaderBytes(void)
{
  return (__u32)sizeof(struct ethhdr);
}

static inline __u32 switchboardPacketBudgetIPv4HeaderBytes(void)
{
  return 20u;
}

static inline __u32 switchboardPacketBudgetIPv6HeaderBytes(void)
{
  return 40u;
}

static inline __u32 switchboardPacketBudgetWormholeOverlayHeaderBytes(void)
{
  return (__u32)sizeof(struct switchboard_wormhole_overlay_header);
}

static inline __u64 switchboardWormholeFlowLifetimeNs(__u8 protocol, bool closing)
{
  if (protocol == SWITCHBOARD_IP_PROTOCOL_TCP)
  {
    return closing ? WORMHOLE_FLOW_CLOSE_NS : WORMHOLE_FLOW_TCP_ESTABLISHED_NS;
  }

  return WORMHOLE_FLOW_UDP_IDLE_NS;
}

static inline __u64 switchboardWormholeInitialFlowLifetimeNs(__u8 protocol)
{
  return protocol == SWITCHBOARD_IP_PROTOCOL_UDP
             ? WORMHOLE_FLOW_UDP_IDLE_NS
             : WORMHOLE_FLOW_EMBRYONIC_NS;
}

// These helpers describe the L3 bytes Prodigy adds on top of the original
// packet for the maintained paths. Same-machine delivery and public egress
// rewrite tuples in place, while cross-machine delivery adds its outer IP and
// wormhole-provenance headers on the datacenter underlay.
static inline __u32 switchboardPacketBudgetExternalIngressLocalDeliveryAddedBytes(void)
{
  return 0u;
}

static inline __u32 switchboardPacketBudgetExternalIngressRemoteDeliveryAddedBytes(void)
{
  return switchboardPacketBudgetIPv6HeaderBytes() + switchboardPacketBudgetWormholeOverlayHeaderBytes();
}

static inline __u32 switchboardPacketBudgetExternalIngressRequiredUnderlayMTU(void)
{
  return WORMHOLE_PUBLIC_INGRESS_L3_MTU + switchboardPacketBudgetExternalIngressRemoteDeliveryAddedBytes();
}

static inline bool switchboardPacketBudgetExternalIngressUnderlayMTUValid(__u32 underlayMTU)
{
  return underlayMTU >= switchboardPacketBudgetExternalIngressRequiredUnderlayMTU();
}

static inline __u32 switchboardPacketBudgetPrivateOverlayIPv4AddedBytes(void)
{
  return switchboardPacketBudgetIPv4HeaderBytes();
}

static inline __u32 switchboardPacketBudgetPrivateOverlayIPv6AddedBytes(void)
{
  return switchboardPacketBudgetIPv6HeaderBytes();
}

static inline __u32 switchboardPacketBudgetContainerInternetEgressAddedBytes(void)
{
  return 0u;
}

static inline __u32 switchboardPacketBudgetRemoteInnerMTU(__u32 underlayMTU, bool wormhole)
{
  __u32 overhead = wormhole
                       ? switchboardPacketBudgetExternalIngressRemoteDeliveryAddedBytes()
                       : switchboardPacketBudgetPrivateOverlayIPv6AddedBytes();
  return underlayMTU > overhead ? underlayMTU - overhead : 0u;
}

static inline __u32 switchboardPacketBudgetWormholeInnerMTU(__u32 underlayMTU)
{
  const __u32 underlaySafeMTU = switchboardPacketBudgetRemoteInnerMTU(underlayMTU, true);
  return underlaySafeMTU < WORMHOLE_PUBLIC_INGRESS_L3_MTU
             ? underlaySafeMTU
             : WORMHOLE_PUBLIC_INGRESS_L3_MTU;
}

// GRO and TSO hand Switchboard one super-packet whose length spans many wire
// packets. Each segment the kernel later cuts from it carries the L3 and L4
// headers plus at most gsoSize payload bytes, so every MTU budget applies to
// that segment, never to the aggregate length.
static inline __u32 switchboardPacketBudgetLargestL3Packet(__u32 l3Bytes, __u32 l3HeaderBytes, __u32 l4HeaderBytes, __u32 gsoSize)
{
  if (gsoSize == 0u)
  {
    return l3Bytes;
  }

  __u32 segment = l3HeaderBytes + l4HeaderBytes + gsoSize;
  return segment < l3Bytes ? segment : l3Bytes;
}

static inline __u32 switchboardPacketBudgetTransportHeaderBytes(__u8 protocol)
{
  if (protocol == SWITCHBOARD_IP_PROTOCOL_TCP)
  {
    return 20u;
  }

  if (protocol == SWITCHBOARD_IP_PROTOCOL_UDP)
  {
    return 8u;
  }

  return 0u;
}

static inline __u32 switchboardNetkitIngressL3Offset(bool has_host_ethernet)
{
  return has_host_ethernet ? switchboardPacketBudgetEthernetHeaderBytes() : 0u;
}

static inline __u32 switchboardHostIngressOverlayMinimumLinearBytes(__be16 wire_protocol, __u8 inner_protocol, __u8 transport_protocol)
{
  __u32 outer_header_bytes = 0u;
  if (wire_protocol == switchboardHostToBE16(ETH_P_IPV6))
  {
    outer_header_bytes = switchboardPacketBudgetPrivateOverlayIPv6AddedBytes();
  }
  else if (wire_protocol == switchboardHostToBE16(ETH_P_IP))
  {
    outer_header_bytes = switchboardPacketBudgetPrivateOverlayIPv4AddedBytes();
  }

  __u32 inner_header_bytes = 0u;
  if (inner_protocol == SWITCHBOARD_IP_PROTOCOL_IPV6)
  {
    inner_header_bytes = switchboardPacketBudgetIPv6HeaderBytes();
  }
  else if (inner_protocol == SWITCHBOARD_IP_PROTOCOL_IPIP)
  {
    inner_header_bytes = switchboardPacketBudgetIPv4HeaderBytes();
  }

  if (outer_header_bytes == 0u || inner_header_bytes == 0u)
  {
    return 0u;
  }

  return switchboardPacketBudgetEthernetHeaderBytes() + outer_header_bytes + inner_header_bytes + switchboardPacketBudgetTransportHeaderBytes(transport_protocol);
}

static inline __u32 switchboardHostIngressWormholeOverlayMinimumLinearBytes(__be16 wire_protocol,
                                                                            __be16 inner_protocol,
                                                                            __u8 transport_protocol)
{
  __u32 outer = wire_protocol == switchboardHostToBE16(ETH_P_IPV6)
                    ? switchboardPacketBudgetIPv6HeaderBytes()
                    : (wire_protocol == switchboardHostToBE16(ETH_P_IP) ? switchboardPacketBudgetIPv4HeaderBytes() : 0u);
  __u32 inner = inner_protocol == switchboardHostToBE16(ETH_P_IPV6)
                    ? switchboardPacketBudgetIPv6HeaderBytes()
                    : (inner_protocol == switchboardHostToBE16(ETH_P_IP) ? switchboardPacketBudgetIPv4HeaderBytes() : 0u);
  __u32 transport = switchboardPacketBudgetTransportHeaderBytes(transport_protocol);
  return outer == 0u || inner == 0u || transport == 0u
             ? 0u
             : switchboardPacketBudgetEthernetHeaderBytes() + outer +
                   switchboardPacketBudgetWormholeOverlayHeaderBytes() + inner + transport;
}

static inline __be16 switchboardHostIngressEffectiveProtocol(__be16 wire_protocol, __be16 skb_protocol, bool decapped)
{
  if (decapped && (skb_protocol == switchboardHostToBE16(ETH_P_IP) || skb_protocol == switchboardHostToBE16(ETH_P_IPV6)))
  {
    return skb_protocol;
  }

  return wire_protocol;
}
