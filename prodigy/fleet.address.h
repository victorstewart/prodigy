#pragma once

// Which cluster a container address belongs to: its datacenter tag is byte 11
// of the address inside the container network.

#include <cstdint>
#include <cstring>

#include <ebpf/common/structs.h>

// 0 when the address is not a container's.
static inline uint8_t prodigyFleetAddressTag(uint128_t address)
{
  uint8_t bytes[16];
  std::memcpy(bytes, &address, sizeof(bytes));
  return std::memcmp(bytes, container_network_subnet6.value, sizeof(container_network_subnet6.value)) == 0 ? bytes[11] : 0;
}

// Whether it is a container in another cluster than `localTag`. The pairing
// with one belongs to prodigy/brain/fleet.pairing.h and never to the mesh.
static inline bool prodigyFleetRemoteAddress(uint128_t address, uint8_t localTag)
{
  const uint8_t tag = prodigyFleetAddressTag(address);
  return localTag != 0 && tag != 0 && tag != localTag;
}
