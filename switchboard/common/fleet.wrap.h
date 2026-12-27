#pragma once

#include <linux/types.h>
#include <macros/datacenter.h>

// The wrapper of a packet that crosses from one cluster of a fleet to another.
// Shared by the eBPF programs and by userspace.
//
//   outer IPv6 (40) | UDP (8) | struct switchboard_fleet_wrap (8) | inner packet
//
// The outer destination is the destination cluster's gateway address
// (prodigyFleetGatewayAddress in prodigy/fleet.h) and the UDP destination port
// is SWITCHBOARD_FLEET_WRAP_PORT. The UDP source port is a hash of the inner
// flow in the range below, so that receive queues and equal-cost paths spread
// one cluster pair's flows while each flow stays in order. The inner packet is
// IPv4 or IPv6 by its version nibble and carries no Ethernet header.
//
// Any Switchboard router of the destination cluster accepts the wrapper when
// it is not a fragment, the key is the sender's key of an epoch it accepts and
// the inner packet agrees with `kind`:
//   container  an inner IPv6 packet from a container of cluster source_tag to
//              a container of this cluster. Afterwards it follows the
//              same-cluster path to its machine.
//   client     a client's packet, IPv4 or IPv6, that anycast delivered to
//              cluster source_tag for a connection this cluster owns. It is
//              never wrapped for a third cluster.
// Everything else is dropped. The key keeps outsiders from injecting packets;
// it does not hide the inner packet, whose services encrypt their own traffic.
//
// One wrapper adds 56 bytes: 1,444-byte inner packets cross a 1,500-byte path.

#define SWITCHBOARD_FLEET_WRAP_PORT 317u
#define SWITCHBOARD_FLEET_WRAP_VERSION 1u
#define SWITCHBOARD_FLEET_WRAP_KEY_BYTES 6u
#define SWITCHBOARD_FLEET_WRAP_OVERHEAD 56u
#define SWITCHBOARD_FLEET_WRAP_SOURCE_PORT_FIRST 49152u
#define SWITCHBOARD_FLEET_WRAP_SOURCE_PORT_MASK 0x3fffu

enum {
  SWITCHBOARD_FLEET_WRAP_CONTAINER = 1,
  SWITCHBOARD_FLEET_WRAP_CLIENT = 2,
};

struct switchboard_fleet_wrap {
  __u8 version_kind; // SWITCHBOARD_FLEET_WRAP_VERSION in the high nibble, the kind in the low
  __u8 source_tag;   // the sending cluster's datacenter tag
  __u8 key[SWITCHBOARD_FLEET_WRAP_KEY_BYTES];
};

static inline __u8 switchboardFleetWrapVersionKind(__u8 kind)
{
  return (__u8)((SWITCHBOARD_FLEET_WRAP_VERSION << 4) | kind);
}

static inline bool switchboardFleetWrapKindValid(__u8 kind)
{
  return kind == SWITCHBOARD_FLEET_WRAP_CONTAINER || kind == SWITCHBOARD_FLEET_WRAP_CLIENT;
}

static inline __u16 switchboardFleetWrapSourcePort(__u32 flow_hash)
{
  return (__u16)(SWITCHBOARD_FLEET_WRAP_SOURCE_PORT_FIRST +
                 ((flow_hash ^ (flow_hash >> 16)) & SWITCHBOARD_FLEET_WRAP_SOURCE_PORT_MASK));
}

// True for an inner IPv6 packet that a `container` wrapper from source_tag may
// carry into cluster local_tag.
static inline bool switchboardFleetWrapContainerAddressesValid(__u8 source_tag, __u8 local_tag, const __u8 source[16], const __u8 destination[16])
{
  static const __u8 prefix[11] = CONTAINER_NETWORK_SUBNET6;
  if (source_tag == 0 || local_tag == 0 || source_tag == local_tag)
  {
    return false;
  }
  for (__u8 index = 0; index < sizeof(prefix); ++index)
  {
    if (source[index] != prefix[index] || destination[index] != prefix[index])
    {
      return false;
    }
  }
  return source[11] == source_tag && destination[11] == local_tag;
}
