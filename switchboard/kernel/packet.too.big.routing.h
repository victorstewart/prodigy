#pragma once

#include <switchboard/kernel/packet.too.big.ingress.h>
#include <switchboard/kernel/whitehole.routing.h>
#include <switchboard/kernel/wormhole.local.h>

__attribute__((__always_inline__)) static inline __u32 switchboardPTBPrefixBytes(__be16 family)
{
  return 2 * (family == BE_ETH_P_IPV6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr)) +
      sizeof(struct switchboard_ptb_header) + sizeof(struct tcphdr);
}

enum { PTB_DROP = -1, PTB_NATIVE, PTB_WHITEHOLE, PTB_WORMHOLE };

// Resolve an error without creating affinity, refreshing idle timers or
// promoting a pending flow. A bound tuple with no live owner fails closed.
__attribute__((noinline)) static int switchboardPTBOwner(struct flow_key *sent, bool ipv6, struct container_id *target, __u32 *slotOut)
{
  struct packet_description inbound = {};
  reverse_flow_key(sent, &inbound.flow);
  struct portal_definition portal = {};
  if (!switchboardPacketPortalDefinition(&inbound, ipv6, &portal)) return PTB_NATIVE;
  struct switchboard_whitehole_binding *client = bpf_map_lookup_elem(&whiteholes, &portal);
  if (client)
  {
    struct switchboard_whitehole_reply *reply = bpf_map_lookup_elem(&white_replies, &inbound.flow);
    if (!reply || reply->expiresAtNs <= bpf_ktime_get_ns() || !client->container.hasID ||
        !whitehole_binding_matches(client, &reply->binding))
      return PTB_DROP;
    *target = client->container;
    return PTB_WHITEHOLE;
  }

  struct portal_meta *meta = bpf_map_lookup_elem(&ext_portals, &portal);
  if (!meta) return PTB_NATIVE;

  *slotOut = meta->slot;
  // An authenticated GRE header carries the original selection. The
  // recipient still verifies the exposure and live reverse-flow owner.
  if (target->hasID) return PTB_WORMHOLE;
  switchboardConnectionTableLookup(target, &inbound);
  if (!target->hasID)
  {
    struct container_id *candidate = switchboardRingCandidate(&inbound, meta->slot, ipv6);
    if (!candidate) return PTB_DROP;
    *target = *candidate;
  }
  return target->hasID ? PTB_WORMHOLE : PTB_DROP;
}

__attribute__((noinline)) static bool switchboardPTBTranslate(
    struct flow_key *sent, bool ipv6, struct container_id *target, __u32 slot)
{
  __u32 zero = 0;
  __be16 externalPort = sent->port16[0];
  if (!switchboardLookupWormholeTargetPort(slot, target, &sent->port16[0])) return false;
  // The flow's packets stay with a live local owner after the ring moves, so
  // its errors follow them (switchboardLearnAndRewriteLocalWormholeIPv4).
  // The row check below refuses an owner that listens on another port.
  if (!ipv6 && switchboardPublicWormholeRowLiveOwnerIPv4(sent, target, slot, target) &&
      (!switchboardContainerIDTargetsLocalMachine(target, bpf_map_lookup_elem(&lc_subnet, &zero)) ||
       !switchboardLookupWormholeTargetPort(slot, target, &sent->port16[0]))) return false;
  struct switchboard_wormhole_egress_key key = {.port = sent->port16[0], .proto = sent->proto, .ipv4 = !ipv6};
  bpf_memcpy(key.container, target->value, sizeof(key.container));
  struct switchboard_wormhole_egress_binding *binding = bpf_map_lookup_elem(&wh_egress, &key);
  if (!binding || binding->port != externalPort || binding->proto != sent->proto ||
      binding->reserved_admission_profile != 0)
    return false;
  if (ipv6)
  {
    if (!binding->is_ipv6 || bpf_memcmp(binding->addr6, sent->srcv6, 16) != 0 ||
        !switchboardBuildContainerNetworkIPv6((__u8 *)sent->srcv6, target))
      return false;
  }
  else
  {
    struct switchboard_wormhole_egress_binding *scratch = bpf_map_lookup_elem(&wh_bind4_tmp, &zero);
    if (!scratch || !switchboardIPv4WormholeFlowBinding(binding, sent->src,
        switchboardIPv4PublishedBinding(sent->src, key.port, key.proto), key.proto, scratch))
      return false;
    binding = scratch;
  }

  return switchboardPTBWormholeLive(sent, binding, target->value);
}

// Account for each changed quote word and for the outer IPv6 pseudo-header.
// A minimum TCP quote ends before the checksum. An IPv4 UDP zero checksum
// remains disabled. The receiving stack still verifies the ICMP checksum.
__attribute__((noinline)) static bool switchboardRestorePTB(
    struct ethhdr *eth, void *end, const struct flow_key *sent, bool ipv6)
{
  struct ipv6hdr *outer = (void *)(eth + 1);
  struct switchboard_ptb_header *icmp = (void *)outer + (ipv6 ? sizeof(*outer) : sizeof(struct iphdr));
  struct ipv6hdr *quote = (void *)(icmp + 1);
  __be16 *ports = (void *)quote + (ipv6 ? sizeof(*quote) : sizeof(struct iphdr));
  if ((void *)(ports + 4) > end || (ipv6 && (void *)(quote + 1) > end)) return false;
  __u32 delta = 0;
  if (ipv6)
  {
    __s64 diff = bpf_csum_diff(quote->saddr.s6_addr32, 16, (__be32 *)sent->srcv6, 16, 0);
    if (diff < 0) return false;
    delta = diff;
  }
  __be16 oldPort = ports[0];
  __be16 newPort = sent->port16[0];
  __be16 checksum = replace_l4_checksum_word16(icmp->checksum, oldPort, newPort);
  __be16 *transport = sent->proto == IPPROTO_UDP ? ports + 3 : ports + 8;
  if ((void *)(transport + 1) <= end && (*transport || ipv6 || sent->proto == IPPROTO_TCP))
  {
    __be16 updated = replace_l4_checksum_word16(*transport, oldPort, newPort);
    if (ipv6)
      updated = normalize_l4_checksum_word16(csum_fold_helper((__u64)(__u16)~updated + delta));
    checksum = replace_l4_checksum_word16(checksum, *transport, updated);
    *transport = updated;
  }
  if (ipv6)
  {
    checksum = normalize_l4_checksum_word16(csum_fold_helper((__u64)(__u16)~checksum + 2ull * delta));
    bpf_memcpy(outer->daddr.s6_addr, sent->srcv6, 16);
    bpf_memcpy(quote->saddr.s6_addr, sent->srcv6, 16);
  }
  ports[0] = newPort;
  icmp->checksum = checksum;
  return true;
}
