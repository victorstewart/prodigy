#pragma once

#include <linux/types.h>
#include <switchboard/common/fleet.wrap.h>

// What the Neuron gives the eBPF programs so that they can exchange packets
// with the other clusters of a fleet.
//
// Each row holds the wrapper keys of many hours, and a program picks the hour
// from the clock itself. Packets therefore keep flowing while no Brain can be
// reached, and while the Neuron restarts or updates; the Neuron replaces the
// rows long before their last hour. A replaced row is seen whole or not at all.

#define SWITCHBOARD_FLEET_KEY_EPOCHS 72u
#define SWITCHBOARD_FLEET_EPOCH_NS 3600000000000ull
#define SWITCHBOARD_FLEET_CLUSTERS 255u

// flt_send, by the destination cluster's datacenter tag.
struct switchboard_fleet_send {
  __u8 gateway6[16];
  __u8 source6[16];        // the address of this machine that the site routes to the gateway
  __u32 egress_ifindex;    // the device that route leaves by
  __u32 inner_mtu;         // the largest packet that may be wrapped
  __u32 first_epoch;       // the hour of Unix time of keys[0]
  __u8 keys[SWITCHBOARD_FLEET_KEY_EPOCHS][SWITCHBOARD_FLEET_WRAP_KEY_BYTES];
};

// flt_recv, by the source cluster's datacenter tag.
struct switchboard_fleet_receive {
  __u32 first_epoch;
  __u8 keys[SWITCHBOARD_FLEET_KEY_EPOCHS][SWITCHBOARD_FLEET_WRAP_KEY_BYTES];
};

// flt_config. A zero tag: this cluster is in no fleet.
struct switchboard_fleet_config {
  __u8 gateway6[16];
  __u8 tag;
  __u8 padding[3];
};

// flt_count: why a wrapped packet, or one that needed a wrapper, was dropped,
// and how many crossed. Per program and per CPU.
enum {
  SWITCHBOARD_FLEET_WRAPPED = 0,
  SWITCHBOARD_FLEET_DELIVERED = 1,       // unwrapped for a container of this machine
  SWITCHBOARD_FLEET_RELAYED = 2,         // sent on to the container's machine
  SWITCHBOARD_FLEET_CLIENT_UNWRAPPED = 3,
  SWITCHBOARD_FLEET_NO_ROUTE = 4,        // no such cluster, or none this container may reach
  SWITCHBOARD_FLEET_NO_KEY = 5,          // the row holds no key for this hour
  SWITCHBOARD_FLEET_SEND_FAILED = 6,
  SWITCHBOARD_FLEET_MALFORMED = 7,       // to the gateway, but not a whole wrapper
  SWITCHBOARD_FLEET_UNKNOWN_SENDER = 8,
  SWITCHBOARD_FLEET_WRONG_KEY = 9,
  SWITCHBOARD_FLEET_WRONG_ADDRESS = 10,  // the inner packet does not agree with its wrapper
  SWITCHBOARD_FLEET_NO_MACHINE = 11,     // the destination machine is unknown or cannot carry it
  SWITCHBOARD_FLEET_NOT_OURS = 12,       // a forwarded client packet this cluster cannot serve
  SWITCHBOARD_FLEET_COUNTERS = 13,
};

static inline __u32 switchboardFleetEpochAt(__u64 unixNs)
{
  return (__u32)(unixNs / SWITCHBOARD_FLEET_EPOCH_NS);
}
