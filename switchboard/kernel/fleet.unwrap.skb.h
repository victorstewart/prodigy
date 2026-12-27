#pragma once

#include <switchboard/kernel/fleet.gateway.h>
#include <switchboard/kernel/overlay.encap.h>

// Beyond the TC actions: skb is not a packet for the gateway.
#define SWITCHBOARD_FLEET_NONE 0x200

// Handles every packet sent to the gateway address at host ingress. A
// container of this machine receives the inner packet. One of another machine
// receives it in the envelope that machine already accepts from its siblings:
// the wrapper shrinks into it, so the packet is never encapsulated twice, which
// Linux below 7.3 refuses for a packet that has just been decapsulated.
// TC_ACT_OK asks the caller to transmit that envelope.
__attribute__((noinline)) int switchboardFleetIngressSKB(struct __sk_buff *skb)
{
  const struct switchboard_fleet_config *config = switchboardFleetConfig();
  if (skb == NULL || config == NULL || skb->protocol != BE_ETH_P_IPV6)
  {
    return SWITCHBOARD_FLEET_NONE;
  }
  struct switchboard_fleet_frame frame;
  if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &frame.outer, sizeof(frame.outer)) != 0 ||
      bpf_memcmp(frame.outer.daddr.s6_addr, config->gateway6, sizeof(config->gateway6)) != 0)
  {
    return SWITCHBOARD_FLEET_NONE;
  }
  if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &frame, sizeof(frame)) != 0)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_MALFORMED);
    return TC_ACT_SHOT;
  }
  const __u8 kind = switchboardFleetAdmit(&frame.outer, &frame.udp, &frame.wrap, skb->len - sizeof(struct ethhdr));
  if (kind == 0)
  {
    return TC_ACT_SHOT;
  }
  if (kind != SWITCHBOARD_FLEET_WRAP_CONTAINER)
  {
    // The balancer unwraps clients' packets before they reach this program.
    switchboardFleetCount(SWITCHBOARD_FLEET_NOT_OURS);
    return TC_ACT_SHOT;
  }
  if (switchboardFleetContainerPacketValid(&frame.outer, &frame.wrap, &frame.inner, config->tag) == false)
  {
    return TC_ACT_SHOT;
  }

  if (localSubnetContainsDaddr(frame.inner.daddr.s6_addr))
  {
    // A device that verified the wrapper's checksum has verified the segment
    // inside only if the sender derived one from the other. Otherwise forget
    // the verdict, and the container's stack checks the segment itself.
    const __sum16 derived = switchboardFleetChecksum(&frame.outer, &frame.udp, &frame.wrap, switchboardFleetInnerSumIPv6(&frame.inner));
    const __u64 verified = frame.udp.check != 0 && frame.udp.check == derived ? BPF_F_ADJ_ROOM_NO_CSUM_RESET : 0;
    if (bpf_skb_adjust_room(skb, -(__s32)SWITCHBOARD_FLEET_WRAP_OVERHEAD, BPF_ADJ_ROOM_MAC,
                            BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_DECAP_L3_IPV6 | verified) != 0 ||
        bpf_skb_pull_data(skb, sizeof(struct ethhdr) + sizeof(struct ipv6hdr)) != 0)
    {
      switchboardFleetCount(SWITCHBOARD_FLEET_MALFORMED);
      return TC_ACT_SHOT;
    }
    struct ethhdr *eth = (void *)(long)skb->data;
    if ((void *)(eth + 1) > (void *)(long)skb->data_end)
    {
      return TC_ACT_SHOT;
    }
    null_mac_addresses(eth);
    skb->mark = 0;
    switchboardFleetCount(SWITCHBOARD_FLEET_DELIVERED);
    return redirectContainerFragment(frame.inner.daddr.s6_addr[15], true) ? TC_ACT_REDIRECT : TC_ACT_SHOT;
  }

  struct switchboard_overlay_machine_route_key key = {};
  struct switchboard_overlay_machine_route *route =
      overlayRouteKeyFromIPv6(frame.inner.daddr.s6_addr32, &key) ? lookupOverlayMachineRouteFull(&key) : NULL;
  if (route == NULL || route->use_gateway_mac > SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC || skb->gso_size != 0 ||
      (route->family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 && route->family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4))
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_MACHINE);
    return TC_ACT_SHOT;
  }
  const bool ipv4 = route->family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4;
  const __u32 envelope = ipv4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr);
  const __u16 innerBytes = (__u16)(bpf_ntohs(frame.inner.payload_len) + sizeof(frame.inner));
  const __u32 mtu = overlayOtherEgressMTU(route, skb->ifindex);
  if ((mtu != 0 && innerBytes + envelope > mtu) ||
      bpf_skb_adjust_room(skb, (__s32)envelope - (__s32)SWITCHBOARD_FLEET_WRAP_OVERHEAD, BPF_ADJ_ROOM_MAC,
                          switchboardAdjustRoomPreserveOffloadFlags() | (ipv4 ? BPF_F_ADJ_ROOM_DECAP_L3_IPV4 : 0)) != 0 ||
      bpf_skb_pull_data(skb, sizeof(struct ethhdr) + envelope) != 0)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_MACHINE);
    return TC_ACT_SHOT;
  }

  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = (void *)(long)skb->data;
  if (ipv4)
  {
    struct iphdr *outer = (void *)(eth + 1);
    if ((void *)(outer + 1) > data_end) return TC_ACT_SHOT;
    bpf_memset(outer, 0, sizeof(*outer));
    outer->version = 4;
    outer->ihl = 5;
    outer->tot_len = bpf_htons((__u16)(innerBytes + sizeof(*outer)));
    outer->ttl = 64;
    outer->protocol = IPPROTO_IPV6;
    outer->saddr = route->source4;
    outer->daddr = route->next_hop4;
    __u64 sum = 0;
    ipv4_csum_inline(outer, &sum);
    outer->check = (__u16)sum;
    eth->h_proto = BE_ETH_P_IP;
  }
  else
  {
    struct ipv6hdr *outer = (void *)(eth + 1);
    if ((void *)(outer + 1) > data_end) return TC_ACT_SHOT;
    *(__be32 *)outer = bpf_htonl(0x60000000u);
    outer->payload_len = bpf_htons(innerBytes);
    outer->nexthdr = IPPROTO_IPV6;
    outer->hop_limit = 64;
    __builtin_memcpy(&outer->saddr, route->source6, sizeof(route->source6));
    __builtin_memcpy(&outer->daddr, route->next_hop6, sizeof(route->next_hop6));
    eth->h_proto = BE_ETH_P_IPV6;
  }
  if ((route->use_gateway_mac == SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC
           ? from_us_to_gateway(eth)
           : from_us_to_overlay_next_hop(eth, route->next_hop_mac)) == false)
  {
    return TC_ACT_SHOT;
  }
  switchboardFleetCount(SWITCHBOARD_FLEET_RELAYED);
  return TC_ACT_OK;
}
