#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/containersubnet.h>

#include <switchboard/kernel/egress.routing.h>

enum {
  SWITCHBOARD_NDP_NEIGHBOR_SOLICITATION = 135,
  SWITCHBOARD_NDP_NEIGHBOR_ADVERTISEMENT = 136,
};

__attribute__((__always_inline__)) static inline bool host_egress_is_ipv6_neighbor_discovery(struct ethhdr *eth, void *data_end)
{
  if (eth->h_proto != BE_ETH_P_IPV6) return false;
  const struct ipv6hdr *ipv6 = (const void *)(eth + 1);
  if ((const void *)(ipv6 + 1) > data_end || ipv6->nexthdr != IPPROTO_ICMPV6 || ipv6->hop_limit != 255)
    return false;

  const struct icmp6hdr *icmp = (const void *)(ipv6 + 1);
  const struct in6_addr *target = (const void *)(icmp + 1);
  if ((const void *)(target + 1) > data_end || icmp->icmp6_code != 0 ||
      bpf_ntohs(ipv6->payload_len) < sizeof(*icmp) + sizeof(*target))
    return false;

  return icmp->icmp6_type == SWITCHBOARD_NDP_NEIGHBOR_SOLICITATION ||
         icmp->icmp6_type == SWITCHBOARD_NDP_NEIGHBOR_ADVERTISEMENT;
}

// A registered hosted prefix can coincide with the peer's physical address.
// Traffic already using the exact selected underlay endpoints must stay on the
// host route, not be sent back through the hosted-ingress overlay again.
__attribute__((__always_inline__)) static inline bool host_egress_is_exact_overlay_underlay(struct ethhdr *eth, void *data_end)
{
  __u32 fragment = 0;
  if (eth->h_proto == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end || !lookupHostedIngressMachineFragmentIPv6(ip6h->daddr.s6_addr32, &fragment)) return false;
    struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(fragment);
    return route && route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 &&
        route->use_gateway_mac != SWITCHBOARD_OVERLAY_ROUTE_ACTION_LOCAL_CONTAINER_REDIRECT &&
        bpf_memcmp(ip6h->saddr.s6_addr, route->source6, 16) == 0 &&
        bpf_memcmp(ip6h->daddr.s6_addr, route->next_hop6, 16) == 0;
  }
  if (eth->h_proto == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    if ((void *)(iph + 1) > data_end || !lookupHostedIngressMachineFragmentIPv4(iph->daddr, &fragment)) return false;
    struct switchboard_overlay_machine_route *route = lookupOverlayMachineRouteByFragment(fragment);
    return route && route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4 &&
        route->use_gateway_mac != SWITCHBOARD_OVERLAY_ROUTE_ACTION_LOCAL_CONTAINER_REDIRECT &&
        iph->saddr == route->source4 && iph->daddr == route->next_hop4;
  }
  return false;
}

SEC("tcx/egress")
int host_egress(struct __sk_buff *skb)
{
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (struct ethhdr *)(long)skb->data;

  if ((void *)(eth + 1) > data_end)
  {
    return TC_ACT_SHOT;
  }
  // Neighbor discovery establishes addresses on this link even when the
  // packet names an address that is also registered for hosted ingress.
  if (host_egress_is_ipv6_neighbor_discovery(eth, data_end) || host_egress_is_exact_overlay_underlay(eth, data_end))
  {
    if (skb->mark == SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK) skb->mark = 0;
    return TC_ACT_OK;
  }
  int result = switchboardRouteOutboundEthFrame(skb, eth, data_end);
  if (skb->mark == SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK)
  {
    skb->mark = 0;
  }
  return result;
}
