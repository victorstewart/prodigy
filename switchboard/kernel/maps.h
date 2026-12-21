#pragma once

#include <switchboard/common/constants.h>
#include <switchboard/common/structs.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct portal_definition);
  __type(value, struct portal_meta);
  __uint(max_entries, MAX_PORTALS);
} ext_portals SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct switchboard_owned_routable_prefix4_key);
  __type(value, __u8);
  __uint(max_entries, MAX_OWNED_ROUTABLE_PREFIXES);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} owned_pfx4 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct switchboard_owned_routable_prefix6_key);
  __type(value, __u8);
  __uint(max_entries, MAX_OWNED_ROUTABLE_PREFIXES);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} owned_pfx6 SEC(".maps");

struct portal_ring {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, RING_SIZE);
  __type(key, __u32);
  __type(value, struct container_id);
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
  __uint(key_size, sizeof(__u32));
  __uint(value_size, sizeof(__u32));
  __uint(max_entries, MAX_PORTALS);
  __array(values, struct portal_ring);
} cid_rings SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_wormhole_target_key);
  __type(value, __u16);
  __uint(max_entries, MAX_PORTALS * 256);
} wh_targets SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_wormhole_egress_key);
  __type(value, struct switchboard_wormhole_egress_binding);
  __uint(max_entries, MAX_PORTALS * 256);
} wh_egress SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_wormhole_egress4_key);
  __type(value, struct switchboard_wormhole_egress_binding);
  __uint(max_entries, MAX_PORTALS * 256);
} wh_egress4 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct flow_key);
  __type(value, struct switchboard_tcp_affinity);
#ifdef SWITCHBOARD_CONTAINER_ROUTER
  __uint(max_entries, SWITCHBOARD_CONTAINER_TCP_AFFINITY);
} lru_mapping SEC(".maps");
#define SWITCHBOARD_TCP_AFFINITY lru_mapping
#else
  __uint(max_entries, SWITCHBOARD_HOST_TCP_AFFINITY);
} host_affinity SEC(".maps");
// One instance per machine, pinned beside white_replies. The name differs from
// the private lru_mapping of older host objects, so a live upgrade starts this
// table empty instead of resizing an LRU map, which nothing can convert.
#define SWITCHBOARD_TCP_AFFINITY host_affinity
#endif
