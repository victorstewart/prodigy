#pragma once

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct switchboard_overlay_egress_device6_key);
  __type(value, struct switchboard_overlay_egress_device6_value);
  __uint(max_entries, 64);
} ovl_egdev6 SEC(".maps");

__attribute__((__always_inline__)) static inline struct switchboard_overlay_egress_device6_value *
overlayEgressDevice6Lookup(const __u8 source[16])
{
  if (source == NULL) return NULL;
  struct switchboard_overlay_egress_device6_key key = {};
  bpf_memcpy(key.source, source, sizeof(key.source));
  return bpf_map_lookup_elem(&ovl_egdev6, &key);
}
