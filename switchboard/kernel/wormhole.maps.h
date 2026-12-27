#pragma once

#include <switchboard/common/constants.h>
#include <switchboard/common/structs.h>
#include <switchboard/kernel/structs.h>

// Dynamic reverse-flow state is pinned once per machine and reused by host
// ingress and every container netkit program. Unconfirmed owners live only in
// the bounded LRU; a valid reverse packet promotes them into the non-evicting
// established map, so an ingress flood cannot evict durable ownership.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct switchboard_wormhole_flow_key);
  __type(value, struct switchboard_wormhole_flow);
  __uint(max_entries, WORMHOLE_PENDING_FLOW_MAX_ENTRIES);
} wh_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_wormhole_flow_key);
  __type(value, struct switchboard_wormhole_flow);
  __uint(max_entries, WORMHOLE_FLOW_MAX_ENTRIES);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} wh_flows SEC(".maps");

// Connected QUIC phones. A phone keeps its row while it stays quiet, however
// many others connect: this table never evicts, and only a client that used a
// connection ID its server chose gets a row. Container egress adds the row.
// When the table is full a phone stays in wh_pending, where newer phones can
// push it out until it writes again.
//
// The three programs on a phone's path need not share one instance while a
// machine changes release, and then every one of them must still work. Each
// treats a missing row as "ask wh_pending", and host ingress stops keeping
// the pending row only once both of the container's programs have marked the
// row in the instance host ingress itself reads.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_wormhole_flow_key);
  __type(value, struct switchboard_quic_flow);
  __uint(max_entries, WORMHOLE_QUIC_FLOW_DECLARED_ENTRIES);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} wh_quic SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct switchboard_wormhole_flow);
} wh_flow_scratch SEC(".maps");

// Temporary binding for one IPv4 BPF invocation. Nested claim/promotion uses
// wh_flow_scratch independently, so it cannot overwrite this selected owner.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct switchboard_wormhole_egress_binding);
} wh_bind4_tmp SEC(".maps");
