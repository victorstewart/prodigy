#pragma once

#include <switchboard/common/tunnel.protocol.h>

#define SWITCHBOARD_SKB_LOAD_BYTES(skb, offset, destination, length) bpf_skb_load_bytes(skb, offset, destination, length)
SWITCHBOARD_DEFINE_IPV6_PAYLOAD_CLASSIFIER(switchboardClassifyIPv6PayloadSKB, const struct __sk_buff *, SWITCHBOARD_SKB_LOAD_BYTES)
SWITCHBOARD_DEFINE_IPV4_PAYLOAD_CLASSIFIER(switchboardClassifyIPv4PayloadSKB, const struct __sk_buff *, SWITCHBOARD_SKB_LOAD_BYTES)
