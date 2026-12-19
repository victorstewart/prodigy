#pragma once

#include <linux/types.h>

// Container traffic is plain IPv6 (or IPv4 through a bound whitehole). A packet
// whose payload is itself a network-layer packet lets its sender choose an
// inner source address that no Switchboard source check ever sees: a sibling
// or host that decapsulates it would deliver a forged source. Switchboard
// encapsulates on the host side only, so a container never originates one and
// a container never receives one.

enum {
  SWITCHBOARD_IPV6_NEXTHDR_HOPOPTS = 0,
  SWITCHBOARD_IPV6_NEXTHDR_ROUTING = 43,
  SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT = 44,
  SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS = 60,
};

// The deepest IPv6 extension-header chain a container packet may carry before
// its upper-layer protocol. A longer chain is refused rather than trusted.
#define SWITCHBOARD_IPV6_EXTENSION_HEADER_LIMIT 4

__attribute__((__always_inline__)) static inline bool switchboardIPProtocolCarriesTunnel(__u8 protocol)
{
  return protocol == 4 ||   // IPv4 in IP
         protocol == 41 ||  // IPv6 in IP
         protocol == 47 ||  // GRE
         protocol == 97 ||  // EtherIP
         protocol == 98 ||  // ENCAP
         protocol == 137;   // MPLS in IP
}

__attribute__((__always_inline__)) static inline bool switchboardIPv6ExtensionHeader(__u8 nextHeader)
{
  return nextHeader == SWITCHBOARD_IPV6_NEXTHDR_HOPOPTS || nextHeader == SWITCHBOARD_IPV6_NEXTHDR_ROUTING ||
         nextHeader == SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT || nextHeader == SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS;
}

enum {
  SWITCHBOARD_IPV6_PAYLOAD_PLAIN = 0,
  SWITCHBOARD_IPV6_PAYLOAD_TUNNEL = 1,
  // Truncated, or longer than SWITCHBOARD_IPV6_EXTENSION_HEADER_LIMIT.
  SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE = 2,
};

// Defines NAME(CONTEXT ctx, __u32 l3Offset) classifying the IPv6 packet at
// l3Offset. LOAD(ctx, offset, destination, length) must return 0 on success,
// as bpf_skb_load_bytes() does; tests instantiate it over a byte buffer. A
// non-first fragment exposes no upper-layer header and classifies as plain:
// the first fragment carries the protocol and is refused on its own.
#define SWITCHBOARD_DEFINE_IPV6_PAYLOAD_CLASSIFIER(NAME, CONTEXT, LOAD)                                   \
  __attribute__((__always_inline__)) static inline int NAME(CONTEXT ctx, __u32 l3Offset)                  \
  {                                                                                                       \
    __u8 nextHeader = 0;                                                                                  \
    if (LOAD(ctx, l3Offset + 6, &nextHeader, 1) != 0) return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE;         \
    __u32 offset = l3Offset + 40;                                                                         \
    _Pragma("unroll") for (int depth = 0; depth < SWITCHBOARD_IPV6_EXTENSION_HEADER_LIMIT; ++depth)       \
    {                                                                                                     \
      if (switchboardIPv6ExtensionHeader(nextHeader) == false)                                            \
      {                                                                                                   \
        return switchboardIPProtocolCarriesTunnel(nextHeader) ? SWITCHBOARD_IPV6_PAYLOAD_TUNNEL           \
                                                              : SWITCHBOARD_IPV6_PAYLOAD_PLAIN;           \
      }                                                                                                   \
      __u8 header[4] = {};                                                                                \
      if (LOAD(ctx, offset, header, sizeof(header)) != 0) return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE;     \
      if (nextHeader == SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT)                                                \
      {                                                                                                   \
        if ((((__u16)header[2] << 8) | header[3]) & 0xfff8u) return SWITCHBOARD_IPV6_PAYLOAD_PLAIN;       \
        offset += 8;                                                                                      \
      }                                                                                                   \
      else                                                                                                \
      {                                                                                                   \
        offset += ((__u32)header[1] + 1u) * 8u;                                                           \
      }                                                                                                   \
      nextHeader = header[0];                                                                             \
    }                                                                                                     \
    if (switchboardIPv6ExtensionHeader(nextHeader)) return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE;          \
    return switchboardIPProtocolCarriesTunnel(nextHeader) ? SWITCHBOARD_IPV6_PAYLOAD_TUNNEL               \
                                                          : SWITCHBOARD_IPV6_PAYLOAD_PLAIN;               \
  }
