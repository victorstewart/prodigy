// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#include <ebpf/kernel/includes.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/structs.h>
#include <switchboard/kernel/structs.h>

// The three host hooks of two releases: before the shared affinity table each
// object held a private cache, after it they name one machine-wide table.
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

static __always_inline void touch(void)
{
  struct flow_key key = {};
  (void)bpf_map_lookup_elem(&AFFINITY, &key);
}

SEC("xdp") int bal_ingress(struct xdp_md *packet)
{
  touch();
  return XDP_PASS;
}
SEC("tcx/ingress") int host_ingress(struct __sk_buff *packet)
{
  touch();
  return TCX_NEXT;
}
SEC("tcx/egress") int host_egress(struct __sk_buff *packet)
{
  touch();
  return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
