// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include <ebpf/kernel/includes.h>
#include <ebpf/kernel/maps.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/structs.h>
#include <switchboard/kernel/structs.h>

// The three host hooks of three releases: before the shared affinity table each
// object held a private cache, then they name one machine-wide table, and the
// last release's TCX programs also share the table of connected QUIC phones.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct flow_key);
  __type(value, struct switchboard_tcp_affinity);
#ifdef SHARED_AFFINITY
  __uint(max_entries, 8192);
} host_affinity SEC(".maps");
#define AFFINITY host_affinity
#else
  __uint(max_entries, SWITCHBOARD_CONTAINER_TCP_AFFINITY);
} lru_mapping SEC(".maps");
#define AFFINITY lru_mapping
#endif

#ifdef SHARED_PHONES
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_wormhole_flow_key);
  __type(value, struct switchboard_quic_flow);
  __uint(max_entries, WORMHOLE_QUIC_FLOW_DECLARED_ENTRIES);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} wh_quic SEC(".maps");
static __always_inline void touchPhones(void)
{
  struct switchboard_wormhole_flow_key key = {};
  (void)bpf_map_lookup_elem(&wh_quic, &key);
}
#else
static __always_inline void touchPhones(void) {}
#endif

static __always_inline void touch(void)
{
  struct flow_key key = {};
  (void)bpf_map_lookup_elem(&AFFINITY, &key);
}

SEC("xdp") int bal_ingress(struct xdp_md *packet)
{
  // Every release's balancer names the subnet it routes for.
  __u32 zero = 0;
  (void)bpf_map_lookup_elem(&lc_subnet, &zero);
  touch();
  return XDP_PASS;
}
SEC("tcx/ingress") int host_ingress(struct __sk_buff *packet)
{
  touch();
  touchPhones();
  return TCX_NEXT;
}
SEC("tcx/egress") int host_egress(struct __sk_buff *packet)
{
  touch();
  touchPhones();
  return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
