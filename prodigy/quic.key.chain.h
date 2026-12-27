#pragma once

// Which key chain the QUIC connection ID keys of a wormhole belong to, when
// several clusters of a fleet serve its address (prodigy/fleet.quic.keys.h).
// Kept beside the keys in the plan. Absent everywhere else.

#include <cstdint>

struct ProdigyQuicKeyChain {
  uint128_t id = 0;
  int64_t startedAtMs = 0; // wall clock, of the keys it started from
  uint64_t counter = 0;    // rotations; its low bit is the active key index

  bool absent(void) const
  {
    return id == 0;
  }

  bool same(const ProdigyQuicKeyChain& other) const
  {
    return id == other.id && startedAtMs == other.startedAtMs && counter == other.counter;
  }

  // The order in which every cluster chooses, so that all end at one chain
  // whatever they hear first: the one that started first, then its newest keys.
  bool precedes(const ProdigyQuicKeyChain& other) const
  {
    if (absent() || other.absent()) return !absent() && other.absent();
    if (startedAtMs != other.startedAtMs) return startedAtMs < other.startedAtMs;
    if (id != other.id) return id < other.id;
    return counter > other.counter;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyQuicKeyChain& chain)
{
  serializer.value16b(chain.id);
  serializer.value8b(chain.startedAtMs);
  serializer.value8b(chain.counter);
}
