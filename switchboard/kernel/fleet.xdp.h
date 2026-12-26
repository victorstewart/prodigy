#pragma once

#include <switchboard/kernel/encap.h>
#include <switchboard/kernel/fleet.gateway.h>
#include <switchboard/kernel/overlay.egress.device.h>

enum {
  // Beyond the XDP actions.
  SWITCHBOARD_FLEET_XDP_NONE = 100,   // not a packet for the gateway
  SWITCHBOARD_FLEET_XDP_CLIENT = 101, // a client's packet, now without its wrapper
};

// Handles every packet sent to the gateway address before it becomes an skb.
// The packet of a container on another machine leaves again on this link, in
// that machine's envelope. One for this machine, or for a machine reached over
// another device, goes on to host ingress as it is.
__attribute__((noinline)) int switchboardFleetIngressXDP(struct xdp_md *xdp)
{
  const struct switchboard_fleet_config *config = switchboardFleetConfig();
  if (xdp == NULL || config == NULL)
  {
    return SWITCHBOARD_FLEET_XDP_NONE;
  }
  void *data = (void *)(long)xdp->data;
  void *data_end = (void *)(long)xdp->data_end;
  struct ethhdr *eth = data;
  struct ipv6hdr *outer = (void *)(eth + 1);
  if ((void *)(outer + 1) > data_end || eth->h_proto != BE_ETH_P_IPV6 ||
      bpf_memcmp(outer->daddr.s6_addr, config->gateway6, sizeof(config->gateway6)) != 0)
  {
    return SWITCHBOARD_FLEET_XDP_NONE;
  }
  struct udphdr *udp = (void *)(outer + 1);
  struct switchboard_fleet_wrap *wrap = (void *)(udp + 1);
  __u8 *version = (void *)(wrap + 1);
  if ((void *)(version + 1) > data_end)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_MALFORMED);
    return XDP_DROP;
  }
  const __u8 kind = switchboardFleetAdmit(outer, udp, wrap, (__u32)((long)data_end - (long)outer));
  if (kind == 0)
  {
    return XDP_DROP;
  }

  struct ethhdr ethernet;
  __builtin_memcpy(&ethernet, eth, sizeof(ethernet));
  if (kind == SWITCHBOARD_FLEET_WRAP_CLIENT)
  {
    const __u8 family = *version >> 4;
    if (family != 4 && family != 6)
    {
      switchboardFleetCount(SWITCHBOARD_FLEET_WRONG_ADDRESS);
      return XDP_DROP;
    }
    ethernet.h_proto = family == 6 ? BE_ETH_P_IPV6 : BE_ETH_P_IP;
    if (bpf_xdp_adjust_head(xdp, SWITCHBOARD_FLEET_WRAP_OVERHEAD) != 0) return XDP_DROP;
    eth = (void *)(long)xdp->data;
    if ((void *)(eth + 1) > (void *)(long)xdp->data_end) return XDP_DROP;
    __builtin_memcpy(eth, &ethernet, sizeof(ethernet));
    switchboardFleetCount(SWITCHBOARD_FLEET_CLIENT_UNWRAPPED);
    return SWITCHBOARD_FLEET_XDP_CLIENT;
  }

  struct ipv6hdr *inner = (void *)(wrap + 1);
  if ((void *)(inner + 1) > data_end)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_MALFORMED);
    return XDP_DROP;
  }
  if (switchboardFleetContainerPacketValid(outer, wrap, inner, config->tag) == false)
  {
    return XDP_DROP;
  }
  if (localSubnetContainsDaddr(inner->daddr.s6_addr))
  {
    return XDP_PASS;
  }
  struct switchboard_overlay_machine_route_key key = {};
  struct switchboard_overlay_machine_route *route = NULL;
  if (switchboardExtractOverlayMachineIdentityFromIPv6(inner->daddr.s6_addr, &key.fragment))
  {
    route = bpf_map_lookup_elem(&ovl_mach_full, &key);
  }
  if (route == NULL)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_MACHINE);
    return XDP_DROP;
  }
  if (route->family != SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6 || overlayOtherEgressDevice(route, xdp->ingress_ifindex) != NULL)
  {
    return XDP_PASS;
  }
  const __u16 innerBytes = (__u16)(bpf_ntohs(inner->payload_len) + sizeof(*inner));
  if (bpf_xdp_adjust_head(xdp, SWITCHBOARD_FLEET_WRAP_OVERHEAD) != 0 ||
      encap_v6_route(xdp, route, innerBytes, true) == false)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_MACHINE);
    return XDP_DROP;
  }
  switchboardFleetCount(SWITCHBOARD_FLEET_RELAYED);
  return XDP_TX;
}
