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
  SWITCHBOARD_IPV6_NEXTHDR_AUTH = 51,
  SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS = 60,
};

// IPv4 carries the same Authentication Header (RFC 4302) between its header
// and the upper-layer protocol.
#define SWITCHBOARD_IPPROTO_AH 51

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

// Extension headers the classifier walks. AH (RFC 4302) counts its length in
// 4-octet units minus 2; the others in 8-octet units minus 1, except the
// fixed 8-byte fragment header.
__attribute__((__always_inline__)) static inline bool switchboardIPv6ExtensionHeader(__u8 nextHeader)
{
  return nextHeader == SWITCHBOARD_IPV6_NEXTHDR_HOPOPTS || nextHeader == SWITCHBOARD_IPV6_NEXTHDR_ROUTING ||
         nextHeader == SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT || nextHeader == SWITCHBOARD_IPV6_NEXTHDR_AUTH ||
         nextHeader == SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS;
}

// Other IPv6 extension headers (RFC 7045's registry): Mobility (135), HIP
// (139), Shim6 (140) and the experimental 253 and 254. Container workloads
// have no use for them, and any of them may precede a tunnel payload, so a
// packet that carries one is refused rather than walked.
__attribute__((__always_inline__)) static inline bool switchboardIPv6RefusedExtensionHeader(__u8 nextHeader)
{
  return nextHeader == 135 || nextHeader == 139 || nextHeader == 140 || nextHeader == 253 || nextHeader == 254;
}

enum {
  SWITCHBOARD_IPV6_PAYLOAD_PLAIN = 0,
  SWITCHBOARD_IPV6_PAYLOAD_TUNNEL = 1,
  // Truncated, longer than SWITCHBOARD_IPV6_EXTENSION_HEADER_LIMIT, or
  // carrying an extension header the classifier refuses.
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
      if (switchboardIPv6RefusedExtensionHeader(nextHeader)) return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE; \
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
      else if (nextHeader == SWITCHBOARD_IPV6_NEXTHDR_AUTH)                                               \
      {                                                                                                   \
        offset += ((__u32)header[1] + 2u) * 4u;                                                           \
      }                                                                                                   \
      else                                                                                                \
      {                                                                                                   \
        offset += ((__u32)header[1] + 1u) * 8u;                                                           \
      }                                                                                                   \
      nextHeader = header[0];                                                                             \
    }                                                                                                     \
    if (switchboardIPv6ExtensionHeader(nextHeader) || switchboardIPv6RefusedExtensionHeader(nextHeader))  \
      return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE;                                                        \
    return switchboardIPProtocolCarriesTunnel(nextHeader) ? SWITCHBOARD_IPV6_PAYLOAD_TUNNEL               \
                                                          : SWITCHBOARD_IPV6_PAYLOAD_PLAIN;               \
  }

// Defines NAME(CONTEXT ctx, __u32 l4Offset, __u8 protocol) classifying the
// payload of an IPv4 packet whose header ends at l4Offset. One Authentication
// Header is looked through; a second, or a truncated one, is refused. The
// result uses the IPv6 classifier's values.
#define SWITCHBOARD_DEFINE_IPV4_PAYLOAD_CLASSIFIER(NAME, CONTEXT, LOAD)                                   \
  __attribute__((__always_inline__)) static inline int NAME(CONTEXT ctx, __u32 l4Offset, __u8 protocol)   \
  {                                                                                                       \
    if (protocol == SWITCHBOARD_IPPROTO_AH)                                                               \
    {                                                                                                     \
      if (LOAD(ctx, l4Offset, &protocol, 1) != 0) return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE;            \
      if (protocol == SWITCHBOARD_IPPROTO_AH) return SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE;                \
    }                                                                                                     \
    return switchboardIPProtocolCarriesTunnel(protocol) ? SWITCHBOARD_IPV6_PAYLOAD_TUNNEL                 \
                                                        : SWITCHBOARD_IPV6_PAYLOAD_PLAIN;                 \
  }
