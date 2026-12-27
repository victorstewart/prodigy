#pragma once

// The fixed UUIDs under which every cluster of a fleet names the shared client
// prefixes (prodigy/fleet.client.h), and what such a UUID in a plan says.

#include <cstdint>

// "PRODIGYFLEETSHR6" and "PRODIGYFLEETSHR4".
static constexpr uint128_t prodigyFleetSharedIPv6UUID = (uint128_t(0x50524f4449475946ull) << 64) | uint128_t(0x4c45455453485236ull);
static constexpr uint128_t prodigyFleetSharedIPv4UUID = (uint128_t(0x50524f4449475946ull) << 64) | uint128_t(0x4c45455453485234ull);

// Which of its shared addresses an application asks for. The index is the low
// half of the UUID's first byte, so 0 is the UUID above, and a Brain that knows
// no index refuses the plan as naming an unknown prefix. Only a plan holds an
// index: the entry of a prefix, a resolved wormhole and a lease carry the
// prefix's own UUID.
static constexpr uint32_t prodigyFleetSharedAddressCount = 16;
static constexpr uint32_t prodigyFleetSharedIndexShift = 120;

static constexpr uint128_t prodigyFleetSharedAddressUUID(bool is6, uint32_t index)
{
  return (is6 ? prodigyFleetSharedIPv6UUID : prodigyFleetSharedIPv4UUID) | (uint128_t(index % prodigyFleetSharedAddressCount) << prodigyFleetSharedIndexShift);
}

static constexpr uint32_t prodigyFleetSharedAddressIndex(uint128_t uuid)
{
  return uint32_t(uuid >> prodigyFleetSharedIndexShift) % prodigyFleetSharedAddressCount;
}

static constexpr bool prodigyFleetSharedPrefixUUIDIs6(uint128_t uuid)
{
  return uuid == prodigyFleetSharedAddressUUID(true, prodigyFleetSharedAddressIndex(uuid));
}

static constexpr bool prodigyFleetSharedPrefixUUID(uint128_t uuid)
{
  return prodigyFleetSharedPrefixUUIDIs6(uuid) || uuid == prodigyFleetSharedAddressUUID(false, prodigyFleetSharedAddressIndex(uuid));
}

static_assert(prodigyFleetSharedAddressUUID(true, 0) == prodigyFleetSharedIPv6UUID && prodigyFleetSharedAddressUUID(false, 0) == prodigyFleetSharedIPv4UUID &&
              prodigyFleetSharedAddressIndex(prodigyFleetSharedAddressUUID(true, 15)) == 15);
