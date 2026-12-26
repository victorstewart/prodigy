#pragma once

#include <switchboard/kernel/csum.h>
#include <switchboard/kernel/fleet.maps.h>
#include <switchboard/kernel/l4.ports.h>
#include <switchboard/kernel/overlay.encap.h>
#include <switchboard/kernel/packet.too.big.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, struct switchboard_fleet_send);
  __uint(max_entries, SWITCHBOARD_FLEET_CLUSTERS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} flt_send SEC(".maps");

#define SWITCHBOARD_TCP_OPTION_BYTES 40u
#define SWITCHBOARD_TCP_OPTION_END 0
#define SWITCHBOARD_TCP_OPTION_NOP 1
#define SWITCHBOARD_TCP_OPTION_MSS 2

// Lowers the segment size a container offers in a SYN or SYN-ACK to what fits
// one wrapper, whatever its own stack believes of the path. Each side then
// sends segments that cross, and a connection between clusters neither stalls
// nor waits for a Packet Too Big. Frame: Ethernet, IPv6, TCP.
__attribute__((noinline)) int switchboardFleetClampMSS(struct __sk_buff *skb, __u32 mtu)
{
  const __u32 tcpOffset = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
  __u8 protocol = 0;
  struct tcphdr tcp = {};
  __u8 options[SWITCHBOARD_TCP_OPTION_BYTES] = {};
  if (skb == NULL || mtu < sizeof(struct ipv6hdr) + sizeof(tcp) || mtu > 0xffffu ||
      bpf_skb_load_bytes(skb, sizeof(struct ethhdr) + __builtin_offsetof(struct ipv6hdr, nexthdr), &protocol, sizeof(protocol)) != 0 ||
      protocol != IPPROTO_TCP || bpf_skb_load_bytes(skb, tcpOffset, &tcp, sizeof(tcp)) != 0 || tcp.syn == 0)
  {
    return 0;
  }
  __u32 bytes = (__u32)tcp.doff * 4u;
  if (bytes <= sizeof(tcp))
  {
    return 0;
  }
  bytes -= sizeof(tcp);
  barrier_var(bytes);
  if (bytes == 0 || bytes > sizeof(options) || bpf_skb_load_bytes(skb, tcpOffset + sizeof(tcp), options, bytes) != 0)
  {
    return 0;
  }

  const __u16 limit = (__u16)(mtu - sizeof(struct ipv6hdr) - sizeof(tcp));
  __u32 at = 0;
  for (__u32 turn = 0; turn < SWITCHBOARD_TCP_OPTION_BYTES; ++turn)
  {
    if (at + 4u > bytes || at > SWITCHBOARD_TCP_OPTION_BYTES - 4u)
    {
      return 0;
    }
    const __u8 kind = options[at];
    if (kind == SWITCHBOARD_TCP_OPTION_END)
    {
      return 0;
    }
    if (kind == SWITCHBOARD_TCP_OPTION_NOP)
    {
      at += 1;
      continue;
    }
    const __u8 length = options[at + 1];
    if (length < 2)
    {
      return 0;
    }
    if (kind != SWITCHBOARD_TCP_OPTION_MSS)
    {
      at += length;
      continue;
    }
    const __u16 offered = (__u16)(((__u16)options[at + 2] << 8) | options[at + 3]);
    if (length != 4 || offered <= limit)
    {
      return 0;
    }
    // An option may start at an odd byte, and the checksum counts words from
    // the start of the segment.
    const bool odd = (at & 1u) != 0;
    const __be16 before = odd ? offered : bpf_htons(offered);
    const __be16 after = odd ? limit : bpf_htons(limit);
    const __be16 stored = bpf_htons(limit);
    if (bpf_l4_csum_replace(skb, tcpOffset + __builtin_offsetof(struct tcphdr, check), before, after, sizeof(after)) != 0 ||
        bpf_skb_store_bytes(skb, tcpOffset + sizeof(tcp) + at + 2u, &stored, sizeof(stored), 0) != 0)
    {
      return -1;
    }
    return 0;
  }
  return 0;
}

// TC_ACT_OK when every packet this skb becomes on the wire has at most `mtu`
// bytes. Otherwise the skb is now a Packet Too Big, delivered as
// `tooBigDelivery` says, or must be dropped.
__attribute__((noinline)) int switchboardFleetFitSKB(struct __sk_buff *skb, __u32 mtu, bool ipv6, int tooBigDelivery)
{
  __u32 largest = 0;
  if (skb == NULL || switchboardSKBLargestL3Packet(skb, sizeof(struct ethhdr), &largest) == false)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
    return TC_ACT_SHOT;
  }
  return largest <= mtu ? TC_ACT_OK : switchboardRefuseOversizedSKB(skb, ipv6, mtu, tooBigDelivery);
}

// Wraps the packet once, from this machine straight to the gateway of cluster
// `tag`. Frame: Ethernet, then the IPv4 or IPv6 packet, whose addresses and
// size the caller has checked. TC_ACT_OK once skb holds the wrapped packet; any
// other verdict ends it.
__attribute__((noinline)) int switchboardFleetWrapSKB(struct __sk_buff *skb, __u32 tag, __u32 kind)
{
  if (skb == NULL)
  {
    return TC_ACT_SHOT;
  }
  const struct switchboard_fleet_send *route = bpf_map_lookup_elem(&flt_send, &tag);
  __u32 zero = 0;
  const struct local_container_subnet6 *local = bpf_map_lookup_elem(&lc_subnet, &zero);
  if (route == NULL || local == NULL || local->dpfx == 0 || local->dpfx == tag)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_ROUTE);
    return TC_ACT_SHOT;
  }
  const __u8 *key = switchboardFleetKeyAt(route->keys, route->first_epoch, switchboardFleetEpochNow());
  if (key == NULL)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_KEY);
    return TC_ACT_SHOT;
  }

  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end || skb->len <= sizeof(*eth) ||
      skb->len > 0xffffu - SWITCHBOARD_FLEET_WRAP_OVERHEAD)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
    return TC_ACT_SHOT;
  }
  const bool ipv6 = eth->h_proto == BE_ETH_P_IPV6;

  // Growing the packet leaves the first bytes of its network header in front of
  // the room it adds, so keep the header and write it back behind the wrapper.
  union {
    struct ipv6hdr six;
    struct iphdr four;
  } inner = {};
  const __u16 innerBytes = (__u16)(skb->len - sizeof(*eth));
  __u32 innerSum = 0;
  bool checksummed = skb->gso_size == 0;
  if (ipv6)
  {
    struct ipv6hdr *six = (void *)(eth + 1);
    if ((void *)(six + 1) > data_end || six->version != 6 || bpf_ntohs(six->payload_len) + sizeof(*six) != innerBytes)
    {
      switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
      return TC_ACT_SHOT;
    }
    __builtin_memcpy(&inner.six, six, sizeof(*six));
    innerSum = switchboardFleetInnerSumIPv6(&inner.six);
    // Another protocol after the IPv6 header is not one checksummed segment.
    checksummed = checksummed && (six->nexthdr == IPPROTO_TCP || six->nexthdr == IPPROTO_UDP);
  }
  else
  {
    struct iphdr *four = (void *)(eth + 1);
    if (eth->h_proto != BE_ETH_P_IP || switchboard_unfragmented_ipv4(four, data_end) == false ||
        bpf_ntohs(four->tot_len) != innerBytes)
    {
      switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
      return TC_ACT_SHOT;
    }
    __builtin_memcpy(&inner.four, four, sizeof(*four));
    innerSum = switchboardFleetInnerSumIPv4(&inner.four);
    // A UDP datagram over IPv4 may carry no checksum.
    __be16 udpChecksum = 0;
    checksummed = checksummed &&
                  (four->protocol == IPPROTO_TCP ||
                   (four->protocol == IPPROTO_UDP &&
                    bpf_skb_load_bytes(skb, sizeof(*eth) + sizeof(*four) + __builtin_offsetof(struct udphdr, check),
                                       &udpChecksum, sizeof(udpChecksum)) == 0 && udpChecksum != 0));
  }

  const __u32 hash = bpf_get_hash_recalc(skb);
  // Every segment fits, so its size stays as the sender chose it.
  if (bpf_skb_adjust_room(skb, SWITCHBOARD_FLEET_WRAP_OVERHEAD, BPF_ADJ_ROOM_NET,
                          BPF_F_ADJ_ROOM_ENCAP_L3_IPV6 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP | BPF_F_ADJ_ROOM_FIXED_GSO |
                              BPF_F_ADJ_ROOM_NO_CSUM_RESET) != 0)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
    return TC_ACT_SHOT;
  }

  data = (void *)(long)skb->data;
  data_end = (void *)(long)skb->data_end;
  eth = data;
  struct ipv6hdr *outer = (void *)(eth + 1);
  struct udphdr *udp = (void *)(outer + 1);
  struct switchboard_fleet_wrap *wrap = (void *)(udp + 1);
  // Both packets are longer than an IPv6 header: the smallest over IPv4 that
  // is wrapped names a QUIC connection.
  struct ipv6hdr *restored = (void *)(wrap + 1);
  if ((void *)(restored + 1) > data_end)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
    return TC_ACT_SHOT;
  }
  if (ipv6)
  {
    __builtin_memcpy(restored, &inner.six, sizeof(inner.six));
  }
  else
  {
    __builtin_memcpy(restored, &inner.four, sizeof(inner.four));
  }
  wrap->version_kind = switchboardFleetWrapVersionKind((__u8)kind);
  wrap->source_tag = local->dpfx;
  __builtin_memcpy(wrap->key, key, sizeof(wrap->key));
  udp->source = bpf_htons(switchboardFleetWrapSourcePort(hash));
  udp->dest = bpf_htons(SWITCHBOARD_FLEET_WRAP_PORT);
  udp->len = bpf_htons((__u16)(innerBytes + sizeof(*udp) + sizeof(*wrap)));
  udp->check = 0;
  *(__be32 *)outer = bpf_htonl(0x60000000u | (hash & 0xfffffu));
  outer->payload_len = udp->len;
  outer->nexthdr = IPPROTO_UDP;
  outer->hop_limit = 64;
  __builtin_memcpy(&outer->saddr, route->source6, sizeof(route->source6));
  __builtin_memcpy(&outer->daddr, route->gateway6, sizeof(route->gateway6));
  if (checksummed)
  {
    udp->check = switchboardFleetChecksum(outer, udp, wrap, innerSum);
  }
  eth->h_proto = BE_ETH_P_IPV6;
  switchboardFleetCount(SWITCHBOARD_FLEET_WRAPPED);
  return TC_ACT_OK;
}

// A container's packet to a container of another cluster. Its source is
// already proven to be the container's own address. `mtuLimit` is what the
// container itself can receive.
__attribute__((__always_inline__)) static inline int switchboardFleetWrapContainerSKB(struct __sk_buff *skb, __u32 tag, __u32 mtuLimit)
{
  const struct switchboard_fleet_send *route = bpf_map_lookup_elem(&flt_send, &tag);
  if (route == NULL)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_NO_ROUTE);
    return TC_ACT_SHOT;
  }
  const __u32 mtu = route->inner_mtu;
  int action = switchboardFleetFitSKB(skb, mtu, true, SWITCHBOARD_TOO_BIG_TO_LOCAL_STACK);
  if (action == TC_ACT_REDIRECT)
  {
    // The answer enters this machine's stack on the container's own device,
    // which has no address. With any other the stack takes the packet for
    // another host's and drops it.
    struct ethhdr *eth = (void *)(long)skb->data;
    if ((void *)(eth + 1) > (void *)(long)skb->data_end)
    {
      return TC_ACT_SHOT;
    }
    null_mac_addresses(eth);
    return action;
  }
  if (action == TC_ACT_OK && switchboardFleetClampMSS(skb, mtuLimit != 0 && mtuLimit < mtu ? mtuLimit : mtu) != 0)
  {
    switchboardFleetCount(SWITCHBOARD_FLEET_SEND_FAILED);
    action = TC_ACT_SHOT;
  }
  if (action == TC_ACT_OK)
  {
    action = switchboardFleetWrapSKB(skb, tag, SWITCHBOARD_FLEET_WRAP_CONTAINER);
  }
  if (action == TC_ACT_OK)
  {
    skb->mark = SWITCHBOARD_FLEET_WRAPPED_SKB_MARK;
  }
  return action;
}
