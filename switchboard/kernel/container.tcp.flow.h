#pragma once

#include <switchboard/kernel/flow.h>

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct flow_key);
  __type(value, struct container_tcp_flow);
  __uint(max_entries, CONTAINER_TCP_FLOWS_MAP_ENTRIES);
} ct_tcp_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct flow_key);
  __type(value, struct container_tcp_authorization);
  // Containers of every network mode need one to reach another cluster.
  __uint(max_entries, CONTAINER_SERVICE_PAIRINGS_MAX_ENTRIES);
} ct_tcp_grants SEC(".maps");

__attribute__((__always_inline__)) static inline bool containerTCPFlowCurrent(const struct flow_key *flow, bool closing, bool reset)
{
  struct container_tcp_flow *state = bpf_map_lookup_elem(&ct_tcp_flows, flow);
  __u64 now = bpf_ktime_get_ns();
  if (state == NULL)
  {
    return false;
  }
  if (state->expiresAtNs <= now)
  {
    bpf_map_delete_elem(&ct_tcp_flows, flow);
    return false;
  }
  if (reset)
  {
    bpf_map_delete_elem(&ct_tcp_flows, flow);
  }
  else
  {
    state->expiresAtNs = now + (closing ? CONTAINER_TCP_FLOW_CLOSE_NS : CONTAINER_TCP_FLOW_IDLE_NS);
  }
  return true;
}

__attribute__((__always_inline__)) static inline bool containerCrossClusterGrantLive(const struct flow_key *grant, bool opening)
{
  const struct container_tcp_authorization *state = bpf_map_lookup_elem(&ct_tcp_grants, grant);
  return state != NULL && (state->authorizationHi != 0 || state->authorizationLo != 0) &&
      (state->authorizationExpiresAtNs == CONTAINER_TCP_GRANT_STANDING ||
       (opening == false && state->authorizationExpiresAtNs > bpf_ktime_get_ns()));
}

// Whether a pairing with another cluster covers a segment. `sent` is the
// connection as this container sends it. Every pairing has one grant in the
// container's ct_tcp_grants, which names both containers and the service's
// port and leaves the dialing side's port zero:
//   subscriber  {container, peer, 0, service port}: the container dials
//   advertiser  {container, peer, service port, 0}: the peer dials
// Only the dialing side may open a connection. A standing grant has the expiry
// CONTAINER_TCP_GRANT_STANDING. A revoked one has a real time instead: it opens
// nothing more, and until then lets both sides close what is open.
__attribute__((__always_inline__)) static inline bool containerCrossClusterTCPAllowed(const struct flow_key *sent, bool opening, bool inbound)
{
  struct flow_key grant = {};
  bpf_memcpy(grant.srcv6, sent->srcv6, sizeof(grant.srcv6));
  bpf_memcpy(grant.dstv6, sent->dstv6, sizeof(grant.dstv6));
  grant.proto = IPPROTO_TCP;
  if (opening == false || inbound == false)
  {
    grant.port16[1] = sent->port16[1];
    if (containerCrossClusterGrantLive(&grant, opening)) return true;
  }
  if (opening == false || inbound)
  {
    grant.port16[0] = sent->port16[0];
    grant.port16[1] = 0;
    if (containerCrossClusterGrantLive(&grant, opening)) return true;
  }
  return false;
}

__attribute__((__always_inline__)) static inline bool containerAuthorizeTCPFlow(const struct flow_key *flow)
{
  struct container_tcp_flow state = {
      .expiresAtNs = bpf_ktime_get_ns() + CONTAINER_TCP_FLOW_IDLE_NS,
  };
  return bpf_map_update_elem(&ct_tcp_flows, flow, &state, BPF_ANY) == 0;
}
