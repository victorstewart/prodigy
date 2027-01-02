#include <macros/quic.h>

#pragma once

// consistent hashing ring size
// clang-format off
#define RING_SIZE 65537 // when we made this 65536 there was an infinite loop in while (ring[cur] > 0) after 32768
// clang-format on
#define MAX_PORTALS 1024
#define MAX_CONTAINERS_PER_PORTAL (1 << 14) // aka 16,384 application servers, this should be plenty fine for a long time

// Container hairpins have their own small cache. The three host hooks share
// one machine-wide table. It holds a quarter of the 2^20 established flows:
// an entry matters only while a changed portal ring would pick another target,
// and the least recently used connection is the one that loses it. The kernel
// preallocates an LRU table, about 31 MiB per machine at this size.
#define SWITCHBOARD_CONTAINER_TCP_AFFINITY 5000
#define SWITCHBOARD_HOST_TCP_AFFINITY (1U << 18)

// portal_meta flags
// use quic's connection id for the hash calculation
#define F_QUIC_PORTAL (1 << 0)
// (1 << 1) is retired: it marked cross-cluster pair-grant portals. Never
// reuse that bit; pinned portal_meta rows from older releases may carry it.
#define F_RETIRED_PORTAL_FLAGS (1 << 1)

#define MAX_OWNED_ROUTABLE_PREFIXES 256
// Keep the original presence byte host-compatible across upgrades.
#define SWITCHBOARD_OWNED_SHARED 1
#define SWITCHBOARD_OWNED_WORMHOLE_ONLY 2
#define MAX_WHITEHOLE_BINDINGS 8192
// clang-format off
#define WHITEHOLE_REPLY_LRU_SIZE 16384
#define WHITEHOLE_REPLY_IDLE_NS (300ULL * 1000ULL * 1000ULL * 1000ULL)
#ifndef WORMHOLE_FLOW_MAX_ENTRIES
#define WORMHOLE_FLOW_MAX_ENTRIES (1U << 20)
#endif
#ifndef WORMHOLE_PENDING_FLOW_MAX_ENTRIES
#define WORMHOLE_PENDING_FLOW_MAX_ENTRIES (1U << 16)
#endif
// The connected QUIC phones' table, wh_quic. An object declares this small
// size and the runtime gives the machine's one pinned table its real size
// (switchboardProvideQuicFlowMap): a release that does not know the map gives
// every program its own copy when it updates a machine to this one.
#define WORMHOLE_QUIC_FLOW_DECLARED_ENTRIES 1024U
// A new row's life until its phone writes again. An idle phone writes every 30
// seconds, so this covers one lost keepalive.
#define WORMHOLE_QUIC_FLOW_FIRST_LIFE_NS (90ULL * 1000ULL * 1000ULL * 1000ULL)
// Traffic extends such a row at most this often.
#define WORMHOLE_QUIC_FLOW_REFRESH_NS (10ULL * 1000ULL * 1000ULL * 1000ULL)
// A pass over wh_quic starts at most this often: a pass reads every bucket,
// and a phone that left costs one row until then.
#define WORMHOLE_QUIC_FLOW_GC_PASS_NS (60ULL * 1000ULL * 1000ULL * 1000ULL)
#define WORMHOLE_FLOW_GC_BATCH_SIZE 16384U
#define WORMHOLE_FLOW_GC_INTERVAL_MS 100U
#define WORMHOLE_FLOW_RECLAIM_GRACE_NS (1000ULL * 1000ULL * 1000ULL)
#define WORMHOLE_FLOW_EMBRYONIC_NS (30ULL * 1000ULL * 1000ULL * 1000ULL)
#define WORMHOLE_FLOW_TCP_ESTABLISHED_NS (5ULL * 24ULL * 60ULL * 60ULL * 1000ULL * 1000ULL * 1000ULL)
#define WORMHOLE_FLOW_UDP_IDLE_NS (300ULL * 1000ULL * 1000ULL * 1000ULL)
// A TCP row that saw one FIN, or an RST the endpoints may have ignored, is
// collected after this long without traffic. Traffic extends it.
#define WORMHOLE_FLOW_TCP_HALF_CLOSED_NS (300ULL * 1000ULL * 1000ULL * 1000ULL)
#define WORMHOLE_FLOW_CLOSE_NS (15ULL * 1000ULL * 1000ULL * 1000ULL)
// Leave room for the authenticated 52-byte remote-delivery overlay on a
// standard 1500-byte provider underlay.
#define WORMHOLE_PUBLIC_INGRESS_L3_MTU 1448U
// clang-format on

#define SWITCHBOARD_WORMHOLE_SKB_MARK 0x57584d01U
#define SWITCHBOARD_WORMHOLE_REPLY_VALIDATED_SKB_MARK 0x57584d02U
// Container egress checked the source of this packet. A container that just
// started can still miss the routes to wrap it with; the host's programs then
// do that, and take no other forwarded packet for a container's.
#define SWITCHBOARD_CONTAINER_SOURCE_VALIDATED_SKB_MARK 0x57584d03U
#define SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK 0x4f564c44U
// A packet container egress wrapped for another cluster. Host egress sends it as it is.
#define SWITCHBOARD_FLEET_WRAPPED_SKB_MARK 0x464c5431U
#define SWITCHBOARD_OVERLAY_LOCAL_XDP_META_MAGIC 0x4f564c31U
#define SWITCHBOARD_WORMHOLE_GRE_FLAGS 0x3000U
#define SWITCHBOARD_WORMHOLE_OVERLAY_VERSION 1U

// packet_description flags:
// tcp packet had syn flag set (tcp initial packet)
#define F_SYN_SET (1 << 0)
#define F_ACK_SET (1 << 1)
// A QUIC packet that carries the connection ID the server chose, which named
// the container it goes to.
#define F_QUIC_SERVER_ID (1 << 2)

#define INIT_JHASH_SEED 0x4a5b6c7d
#define INIT_JHASH_SEED_V6 0xe8f9a0b1
