#pragma once

#include <switchboard/kernel/l4.ports.h>
#include <switchboard/kernel/wormhole.flow.h>

// Only the first eight transport bytes are guaranteed in an ICMP quote.
// Keep the tuple in the original sender's direction. The router reporting
// the error need not be the remote endpoint.
struct switchboard_ptb_header {
  __u8 type;
  __u8 code;
  __be16 checksum;
  __be32 mtu;
};

__attribute__((__always_inline__)) static inline bool switchboardPTBPorts(
    __be16 *ports, void *end, struct flow_key *flow)
{
  if ((void *)(ports + 4) > end || (flow->proto != IPPROTO_TCP && flow->proto != IPPROTO_UDP))
    return false;
  flow->port16[0] = ports[0];
  flow->port16[1] = ports[1];
  return true;
}

__attribute__((__always_inline__)) static inline bool switchboardPTBFlowIPv6(
    struct ipv6hdr *outer, void *end, struct flow_key *flow)
{
  struct switchboard_ptb_header *icmp = (void *)(outer + 1);
  struct ipv6hdr *quote = (void *)(icmp + 1);
  if ((void *)(quote + 1) > end || outer->version != 6 || outer->nexthdr != IPPROTO_ICMPV6 ||
      bpf_ntohs(outer->payload_len) < sizeof(*icmp) + sizeof(*quote) + 8 ||
      icmp->type != ICMPV6_PKT_TOOBIG || icmp->code != 0 || quote->version != 6 ||
      bpf_ntohs(quote->payload_len) < 8 ||
      bpf_memcmp(outer->daddr.s6_addr, quote->saddr.s6_addr, 16) != 0)
    return false;
  bpf_memcpy(flow->srcv6, quote->saddr.s6_addr, 16);
  bpf_memcpy(flow->dstv6, quote->daddr.s6_addr, 16);
  flow->proto = quote->nexthdr;
  return switchboardPTBPorts((void *)(quote + 1), end, flow);
}

__attribute__((__always_inline__)) static inline bool switchboardPTBFlowIPv4(
    struct iphdr *outer, void *end, struct flow_key *flow)
{
  struct switchboard_ptb_header *icmp = (void *)(outer + 1);
  struct iphdr *quote = (void *)(icmp + 1);
  if (!switchboard_unfragmented_ipv4(outer, end) || !switchboard_unfragmented_ipv4(quote, end) ||
      outer->version != 4 || outer->protocol != IPPROTO_ICMP ||
      bpf_ntohs(outer->tot_len) < sizeof(*outer) + sizeof(*icmp) + sizeof(*quote) + 8 ||
      icmp->type != 3 || icmp->code != 4 || quote->version != 4 ||
      bpf_ntohs(quote->tot_len) < sizeof(*quote) + 8 || outer->daddr != quote->saddr)
    return false;
  flow->src = quote->saddr;
  flow->dst = quote->daddr;
  flow->proto = quote->protocol;
  return switchboardPTBPorts((void *)(quote + 1), end, flow);
}

// The tuple of the datagram quoted by the Packet Too Big at `l3`.
__attribute__((noinline)) static bool switchboardPTBFlow(void *l3, void *end, bool ipv6, struct flow_key *flow)
{
  return ipv6 ? switchboardPTBFlowIPv6(l3, end, flow) : switchboardPTBFlowIPv4(l3, end, flow);
}

// A control message is never proof of reverse traffic.
__attribute__((__always_inline__)) static inline bool switchboardPTBWormholeLive(
    const struct flow_key *sent, const struct switchboard_wormhole_egress_binding *binding, const __u8 container[5])
{
  struct switchboard_wormhole_flow_key owner = switchboardWormholeFlowMapKey(sent, binding->owner_generation);
  struct switchboard_wormhole_flow *state = NULL;
  if (sent->proto == IPPROTO_UDP)
  {
    struct switchboard_quic_flow *phone = switchboardLiveQuicFlow(&owner, bpf_ktime_get_ns());
    if (phone && switchboardQuicFlowMatches(phone, binding, container)) return true;
  }
  else
    state = bpf_map_lookup_elem(&wh_flows, &owner);
  if (!state)
  {
    state = bpf_map_lookup_elem(&wh_pending, &owner);
    if (!state || switchboardWormholeFlowTransitionPhase(switchboardWormholeFlowAtomicTransition(state)) !=
                  SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN)
      return false;
  }
  return switchboardWormholeFlowReservedAdmissionClear(state) &&
      switchboardWormholeFlowAtomicExpiry(state) > bpf_ktime_get_ns() &&
      switchboardWormholeFlowMatches(state, binding, container, SWITCHBOARD_WORMHOLE_FLOW_PUBLIC);
}
