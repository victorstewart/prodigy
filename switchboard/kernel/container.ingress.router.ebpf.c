#define SWITCHBOARD_CONTAINER_ROUTER 1
#include <ebpf/kernel/includes.h>
#if PRODIGY_DEBUG
#include <ebpf/kernel/debug.h>
#endif
#include <switchboard/common/checksum.h>
#include <switchboard/common/public.destination.h>
#include <switchboard/common/local_container_subnet.h>
#include <switchboard/kernel/l4.ports.h>
#include <switchboard/kernel/container.ingress.policy.h>
#include <switchboard/kernel/tunnel.policy.h>
#include <switchboard/kernel/wormhole.flow.h>
#include <switchboard/kernel/packet.too.big.ingress.h>

// ICMP must not open, refresh or close a connection. Check the sender's
// outbound tuple, including any cross-site grant, rather than the router.
__attribute__((noinline)) static bool containerAcceptPTB(struct __sk_buff *skb, __u32 offset)
{
  __u8 prefix[2 * sizeof(struct ipv6hdr) + sizeof(struct switchboard_ptb_header) + 8];
  struct flow_key sent = {};
  if (bpf_skb_load_bytes(skb, offset, prefix, sizeof(prefix)) != 0 ||
      !switchboardPTBFlowIPv6((void *)prefix, prefix + sizeof(prefix), &sent) ||
      !containerNetworkAddressMatches((__u8 *)sent.srcv6))
    return false;
  if (switchboardContainerDestinationIPv6((__u8 *)sent.dstv6))
  {
    if (sent.proto != IPPROTO_TCP) return false;
    if (switchboardCrossSiteContainerFlow((__u8 *)sent.srcv6, (__u8 *)sent.dstv6))
      return containerCrossClusterTCPAllowed(&sent, false, false);
    struct container_tcp_flow *flow = bpf_map_lookup_elem(&ct_tcp_flows, &sent);
    return flow && flow->expiresAtNs > bpf_ktime_get_ns();
  }
  struct switchboard_wormhole_egress_key key = {};
  if (!switchboardWormholeExposureKeyIPv6((__u8 *)sent.srcv6, sent.port16[0], sent.proto, &key))
    return false;
  struct switchboard_wormhole_egress_binding *binding = bpf_map_lookup_elem(&wh_egress, &key);
  if (!binding || !binding->is_ipv6 || binding->reserved_admission_profile != 0) return false;
  return switchboardPTBWormholeLive(&sent, binding, key.container);
}

// This program is attached as BPF_NETKIT_PRIMARY on the host-side primary
// endpoint. Upstream netkit runs the program attached to the transmitting
// endpoint, so this is the host -> container hook after host routing redirects
// traffic toward the pair. netkit_xmit() has already classified skb->pkt_type
// for the destination peer before this program runs, so this hook must not try
// to repair peer packet-type classification. It preserves the Ethernet header.
//
// Host ingress decapsulates every authorized Switchboard envelope before it
// redirects into this pair, so a packet that still carries a tunnel here was
// routed by the host stack from a sibling container or host process. Its inner
// source was never checked against its sender, so it is dropped, never
// decapsulated.

SEC("netkit/primary")
int ct_ingress(struct __sk_buff *skb)
{
#if PRODIGY_DEBUG
  logSKB(skb);
#endif

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  __be16 protocol = skb->protocol;
  void *l3_data = data;
  struct ethhdr *eth = (struct ethhdr *)data;
  bool has_host_ethernet = false;

  if ((void *)(eth + 1) <= data_end && eth->h_proto == protocol)
  {
    l3_data = (void *)(eth + 1);
    has_host_ethernet = true;
  }

  if (protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ipv6h = (struct ipv6hdr *)l3_data;

    if ((void *)(ipv6h + 1) > data_end ||
        switchboardClassifyIPv6PayloadSKB(skb, has_host_ethernet ? sizeof(struct ethhdr) : 0u) != SWITCHBOARD_IPV6_PAYLOAD_PLAIN)
    {
      return NETKIT_DROP;
    }
  }
  else if (protocol == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)l3_data;

    if ((void *)(iph + 1) > data_end || iph->ihl < 5 ||
        switchboardClassifyIPv4PayloadSKB(skb, (has_host_ethernet ? sizeof(struct ethhdr) : 0u) + ((__u32)iph->ihl * 4u),
                                          iph->protocol) != SWITCHBOARD_IPV6_PAYLOAD_PLAIN)
    {
      return NETKIT_DROP;
    }
  }

  bool publicWormholeIngress = skb->mark == SWITCHBOARD_WORMHOLE_SKB_MARK;
  skb->mark = 0;
  skb->priority = 0;
  if (protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)l3_data;
    if ((void *)(ip6h + 1) > data_end)
    {
      return NETKIT_DROP;
    }
    if (switchboardClassifyWormholeIngressIPv6(ip6h, data_end, publicWormholeIngress) == false)
    {
      return NETKIT_DROP;
    }
  }
  else if (protocol == BE_ETH_P_IP)
  {
    struct iphdr *iph = (struct iphdr *)l3_data;
    if ((void *)(iph + 1) > data_end ||
        switchboardClassifyWormholeIngressIPv4(iph, data_end, publicWormholeIngress) == false)
    {
      return NETKIT_DROP;
    }
  }
  else if (publicWormholeIngress)
  {
    return NETKIT_DROP;
  }
  __u8 networkMode = containerNetworkMode();
  if (networkMode == CONTAINER_NETWORK_DENY || networkMode == CONTAINER_NETWORK_RESERVED_2 ||
      networkMode > CONTAINER_NETWORK_DECLARED_ONLY)
  {
    return NETKIT_DROP;
  }
  if (protocol == BE_ETH_P_IPV6)
  {
    struct ipv6hdr *ip6h = (struct ipv6hdr *)l3_data;
    if ((void *)(ip6h + 1) > data_end)
    {
      return NETKIT_DROP;
    }
    if ((networkMode == CONTAINER_NETWORK_DECLARED_ONLY ||
         switchboardCrossSiteContainerFlow(ip6h->saddr.s6_addr, ip6h->daddr.s6_addr)) &&
        switchboardContainerDestinationIPv6(ip6h->daddr.s6_addr))
    {
      if (ip6h->nexthdr == IPPROTO_ICMPV6)
        return containerAcceptPTB(skb, has_host_ethernet ? sizeof(struct ethhdr) : 0u) ? NETKIT_PASS : NETKIT_DROP;
      struct tcphdr *tcp = (struct tcphdr *)(ip6h + 1);
      if (ip6h->nexthdr != IPPROTO_TCP || (void *)(tcp + 1) > data_end ||
          containerLearnOrAuthorizeInboundTCP(ip6h, tcp) == false)
      {
        return NETKIT_DROP;
      }
    }
  }

  if (protocol == BE_ETH_P_IP && containerRequiresPublic4() == false)
  {
    return NETKIT_DROP;
  }

  return NETKIT_PASS;
}
