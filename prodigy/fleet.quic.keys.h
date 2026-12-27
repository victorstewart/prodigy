#pragma once

// One set of QUIC connection ID keys for a shared client address in every
// cluster that serves it.
//
// A phone that changes networks may reach another cluster at the same address.
// That cluster opens the connection ID to learn where the connection lives and
// forwards the packet, for which it needs the keys that issued the ID.
//
// The keys form a chain. Each cluster derives the next key from the current
// one, on the schedule that the chain carries, so clusters that rotate while
// they cannot reach each other still get the same key. No cluster owns a
// chain: each cluster tells the others its own over the fleet link
// (ProdigyFleetClientReport), and ProdigyQuicKeyChain::precedes says which one
// all of them keep. Two chains meet only when an application started in
// clusters that could not reach each other; the phones of the later chain then
// reconnect once.

#include <prodigy/fleet.h>
#include <prodigy/quic.key.chain.h>
#include <prodigy/types.h>

// The keys of one shared address and port, as one cluster tells another.
struct ProdigyFleetQuicKeys {
  uint16_t applicationID = 0;
  uint16_t externalPort = 0;
  IPAddress externalAddress;
  ProdigyQuicKeyChain chain;
  int64_t rotatedAtMs = 0;
  uint128_t keyMaterialByIndex[2] = {};

  bool serves(uint16_t application, const IPAddress& address, uint16_t port) const
  {
    return applicationID == application && externalPort == port && externalAddress.equals(address);
  }

  bool valid(void) const
  {
    if (applicationID == 0 || externalPort == 0 || externalAddress.isNull() || chain.absent() || chain.startedAtMs <= 0 || rotatedAtMs <= 0) return false;
    for (uint8_t index = 0; index < 2; ++index)
      if (keyMaterialByIndex[index] == 0 || wormholeQuicCidKeyMaterialPhase(keyMaterialByIndex[index]) != index) return false;
    return true;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyFleetQuicKeys& keys)
{
  serializer.value2b(keys.applicationID);
  serializer.value2b(keys.externalPort);
  serializer.object(keys.externalAddress);
  serializer.object(keys.chain);
  serializer.value8b(keys.rotatedAtMs);
  serializer.value16b(keys.keyMaterialByIndex[0]);
  serializer.value16b(keys.keyMaterialByIndex[1]);
}

// Makes the keys that a wormhole has the start of a chain, which keeps the
// connections of its phones. A chain is as old as those keys, so a cluster that
// joins with new ones does not replace it.
static inline void prodigyStartQuicKeyChain(Wormhole::QuicCidKeyState& state, uint128_t id)
{
  state.chain.id = id;
  state.chain.startedAtMs = state.rotatedAtMs;
  state.chain.counter = state.activeKeyIndex;
}

static inline bool prodigyDeriveNextQuicKey(const Wormhole::QuicCidKeyState& state, uint128_t& next)
{
  static constexpr char label[] = "prodigy/fleet/quic-connection-id-key/v1";
  const uint64_t counter = state.chain.counter + 1;
  std::array<uint8_t, 32> secret = {};
  uint8_t context[sizeof(state.chain.id) + sizeof(counter)], key[16] = {};
  memcpy(secret.data(), &state.keyMaterialByIndex[state.activeKeyIndex & 1], sizeof(uint128_t));
  memcpy(context, &state.chain.id, sizeof(state.chain.id));
  memcpy(context + sizeof(state.chain.id), &counter, sizeof(counter));
  const bool derived = prodigyFleetDerive(secret, label, sizeof(label) - 1, context, sizeof(context), key, sizeof(key));
  if (derived)
  {
    prodigyForceBiphasalKeyPhase(key, uint8_t(counter & 1));
    wormholeQuicCidStoreKeyBytes(next, key);
  }
  OPENSSL_cleanse(secret.data(), secret.size());
  OPENSSL_cleanse(key, sizeof(key));
  return derived;
}

// Takes every rotation that is due. The times follow from the chain, not from
// when a cluster gets to it, so that all rotate alike.
static inline bool prodigyAdvanceQuicKeyChain(Wormhole::QuicCidKeyState& state, int64_t nowMs, uint64_t intervalMs)
{
  // Half a year of the shortest interval. A cluster that was away for longer
  // takes the chain of the others.
  static constexpr uint64_t stepLimit = 4096;
  if (state.chain.absent() || intervalMs == 0 || nowMs <= state.rotatedAtMs) return false;
  uint64_t steps = uint64_t(nowMs - state.rotatedAtMs) / intervalMs;
  if (steps > stepLimit)
  {
    steps = stepLimit;
    state.rotatedAtMs = nowMs - int64_t(steps * intervalMs);
  }
  bool advanced = false;
  for (; steps > 0; --steps, advanced = true)
  {
    uint128_t next = 0;
    if (!prodigyDeriveNextQuicKey(state, next)) break;
    ++state.chain.counter;
    state.activeKeyIndex = uint8_t(state.chain.counter & 1);
    state.keyMaterialByIndex[state.activeKeyIndex] = next;
    state.rotatedAtMs += int64_t(intervalMs);
  }
  return advanced;
}

static inline void prodigyTakeFleetQuicKeys(Wormhole::QuicCidKeyState& state, const ProdigyFleetQuicKeys& keys, int64_t nowMs)
{
  state.chain = keys.chain;
  state.activeKeyIndex = uint8_t(keys.chain.counter & 1);
  // The schedule is the chain's, but a clock that is far ahead must not hold
  // rotation up here.
  static constexpr int64_t clockSkewMs = 3'600'000;
  state.rotatedAtMs = keys.rotatedAtMs - nowMs > clockSkewMs ? nowMs : keys.rotatedAtMs;
  state.keyMaterialByIndex[0] = keys.keyMaterialByIndex[0];
  state.keyMaterialByIndex[1] = keys.keyMaterialByIndex[1];
}

static inline bool prodigyQuicKeysEqual(const Wormhole::QuicCidKeyState& a, const Wormhole::QuicCidKeyState& b)
{
  return a.chain.same(b.chain) && a.activeKeyIndex == b.activeKeyIndex && a.rotatedAtMs == b.rotatedAtMs &&
         a.keyMaterialByIndex[0] == b.keyMaterialByIndex[0] && a.keyMaterialByIndex[1] == b.keyMaterialByIndex[1];
}
