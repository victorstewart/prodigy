#pragma once

#include <linux/tcp.h>

#include <switchboard/common/public.destination.h>
#include <switchboard/kernel/container.tcp.flow.h>
#include <switchboard/kernel/l4.ports.h>
#include <switchboard/kernel/whitehole.routing.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct container_service_peer);
  __type(value, __u8);
  __uint(max_entries, CONTAINER_SERVICE_PAIRINGS_MAP_ENTRIES);
} ct_sub_targets SEC(".maps");

__attribute__((__always_inline__)) static inline bool containerWhiteholePublicEgressIPv4(struct iphdr *iph, void *data_end)
{
  struct switchboard_l4_ports l4 = {};
  if (switchboardPublicDestinationIPv4(iph->daddr) == false ||
      (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) ||
      switchboard_parse_l4_ports((void *)(iph + 1), data_end, iph->protocol, 0, &l4) == false)
  {
    return false;
  }
  struct switchboard_whitehole_binding binding = {};
  return whitehole_binding_lookup(iph->protocol, false, &iph->saddr, l4.source, &binding);
}

__attribute__((__always_inline__)) static inline bool containerWhiteholePublicEgressIPv6(struct ipv6hdr *ip6h, void *data_end)
{
  struct switchboard_l4_ports l4 = {};
  if (switchboardPublicDestinationIPv6(ip6h->daddr.s6_addr) == false ||
      (ip6h->nexthdr != IPPROTO_TCP && ip6h->nexthdr != IPPROTO_UDP) ||
      switchboard_parse_l4_ports((void *)(ip6h + 1), data_end, ip6h->nexthdr, 0, &l4) == false)
  {
    return false;
  }
  struct switchboard_whitehole_binding binding = {};
  return whitehole_binding_lookup(ip6h->nexthdr, true, ip6h->saddr.s6_addr, l4.source, &binding);
}

// A container may source IPv6 only from its own container address or from an
// exact whitehole tuple bound to it. Callers exempt authenticated wormhole
// replies, whose source the reply rewrite already set. A whitehole address can
// be the machine's own public address (hostPublicAddress), and the host stack
// owns every port of it that no whitehole binds. A packet from such an address
// and an unbound port has no eligible mapping: its reply would reach the host
// stack, never this container, so it must not leave.
__attribute__((__always_inline__)) static inline bool containerIPv6SourceAuthorized(struct ipv6hdr *ip6h, void *data_end)
{
  if ((void *)(ip6h + 1) > data_end)
  {
    return false;
  }
  if (containerNetworkAddressMatches(ip6h->saddr.s6_addr))
  {
    return true;
  }
  struct switchboard_l4_ports l4 = {};
  if ((ip6h->nexthdr != IPPROTO_TCP && ip6h->nexthdr != IPPROTO_UDP) ||
      switchboard_parse_l4_ports((void *)(ip6h + 1), data_end, ip6h->nexthdr, 0, &l4) == false)
  {
    return false;
  }
  struct switchboard_whitehole_binding binding = {};
  return whitehole_binding_lookup(ip6h->nexthdr, true, ip6h->saddr.s6_addr, l4.source, &binding);
}

// A container owns no IPv4 address of its own, so it may source IPv4 only from
// an exact whitehole tuple bound to it. Callers exempt authenticated wormhole
// replies, whose source the reply rewrite already set. Any other IPv4 source
// (a whitehole address with an unbound port, a wormhole delivery address
// outside an authenticated reply, or 0.0.0.0) has no eligible mapping: its
// reply cannot return to this container, and a hostPublicAddress whitehole
// would spoof the host's own address.
__attribute__((__always_inline__)) static inline bool containerIPv4SourceAuthorized(struct iphdr *iph, void *data_end)
{
  if ((void *)(iph + 1) > data_end || switchboard_unfragmented_ipv4(iph, data_end) == false ||
      (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP))
  {
    return false;
  }
  struct switchboard_l4_ports l4 = {};
  if (switchboard_parse_l4_ports((void *)(iph + 1), data_end, iph->protocol, 0, &l4) == false)
  {
    return false;
  }
  struct switchboard_whitehole_binding binding = {};
  return whitehole_binding_lookup(iph->protocol, false, &iph->saddr, l4.source, &binding);
}

__attribute__((__always_inline__)) static inline bool containerDeclaredInternalEgressIPv6(struct ipv6hdr *ip6h, void *data_end)
{
  if (containerNetworkAddressMatches(ip6h->saddr.s6_addr) == false ||
      switchboardContainerDestinationIPv6(ip6h->daddr.s6_addr) == false ||
      ip6h->nexthdr != IPPROTO_TCP)
  {
    return false;
  }
  struct tcphdr *tcp = (struct tcphdr *)(ip6h + 1);
  if ((void *)(tcp + 1) > data_end)
  {
    return false;
  }
  struct flow_key flow = {};
  bpf_memcpy(flow.srcv6, ip6h->saddr.s6_addr32, sizeof(flow.srcv6));
  bpf_memcpy(flow.dstv6, ip6h->daddr.s6_addr32, sizeof(flow.dstv6));
  flow.port16[0] = tcp->source;
  flow.port16[1] = tcp->dest;
  flow.proto = IPPROTO_TCP;
  // Exact authenticated session grants share the normal flow owner; they
  // never broaden subscription authority to every source port at a peer.
  if (switchboardCrossSiteContainerFlow(ip6h->saddr.s6_addr, ip6h->daddr.s6_addr))
  {
    return containerTCPFlowHasBoundAuthorization(&flow) &&
        (containerTCPFlowCurrent(&flow, tcp->fin, tcp->rst) ||
         (tcp->rst == 0 && containerAuthorizeTCPFlow(&flow)));
  }
  if (tcp->syn && tcp->ack == 0)
  {
    struct container_service_peer target = {};
    bpf_memcpy(target.address, ip6h->daddr.s6_addr, sizeof(target.address));
    target.port = tcp->dest;
    return bpf_map_lookup_elem(&ct_sub_targets, &target) != NULL &&
           containerAuthorizeTCPFlow(&flow);
  }
  if (containerTCPFlowCurrent(&flow, tcp->fin, tcp->rst))
  {
    return true;
  }

  // The kernel TCP socket can remain established longer than the bounded BPF
  // flow entry. Re-authorize a non-SYN packet only while the exact declared
  // subscription still exists; otherwise a healthy idle service connection
  // becomes a permanent black hole after CONTAINER_TCP_FLOW_IDLE_NS.
  struct container_service_peer target = {};
  bpf_memcpy(target.address, ip6h->daddr.s6_addr, sizeof(target.address));
  target.port = tcp->dest;
  return tcp->rst == 0 && bpf_map_lookup_elem(&ct_sub_targets, &target) != NULL &&
         containerAuthorizeTCPFlow(&flow);
}
