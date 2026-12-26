#pragma once

// The pairing handover notice: Prodigy asks a subscriber to move from one
// subscription pairing to another it already holds, so that a client changes
// its advertiser without a gap.  Brain sends it to the subscriber's Neuron on
// NeuronTopic::pairingHandover (containerUUID(16) then this body); the Neuron
// relays the body unchanged on ContainerTopic::pairingHandover, only to a
// container that declared it takes part.
//
// Body, exactly 36 bytes, little-endian, packed:
//   retiring    u128  the secret of the pairing to leave
//   replacement u128  the secret of the pairing to use instead
//   deadlineMs  u32   Prodigy revokes the retiring pairing after this long
//
// The container answers with the retiring secret alone (16 bytes) once it no
// longer uses that pairing.

#include <cstdint>

struct ProdigyPairingHandover {
  constexpr static uint32_t noticeBytes = 16 + 16 + 4;
  constexpr static uint32_t confirmationBytes = 16;
  constexpr static uint32_t maximumDeadlineMs = 10 * 60 * 1000;

  __uint128_t retiring = 0;
  __uint128_t replacement = 0;
  uint32_t deadlineMs = 0;

  bool valid(void) const
  {
    return retiring != 0 && replacement != 0 && retiring != replacement && deadlineMs != 0 && deadlineMs <= maximumDeadlineMs;
  }
};

template <typename T>
static inline T prodigyReadPairingHandoverField(const uint8_t *body)
{
  T value = 0;
  for (uint32_t index = 0; index < sizeof(T); ++index) value |= T(body[index]) << (8 * index);
  return value;
}

template <typename StringType>
static inline bool prodigyEncodePairingHandover(const ProdigyPairingHandover& notice, StringType& output)
{
  output.clear();
  if (notice.valid() == false) return false;
  uint8_t body[ProdigyPairingHandover::noticeBytes] = {};
  for (uint32_t index = 0; index < 16; ++index)
  {
    body[index] = uint8_t(notice.retiring >> (8 * index));
    body[16 + index] = uint8_t(notice.replacement >> (8 * index));
  }
  for (uint32_t index = 0; index < 4; ++index) body[32 + index] = uint8_t(notice.deadlineMs >> (8 * index));
  output.append(body, sizeof(body));
  return true;
}

static inline bool prodigyDecodePairingHandover(const uint8_t *body, uint64_t size, ProdigyPairingHandover& notice)
{
  notice = {};
  if (body == nullptr || size != ProdigyPairingHandover::noticeBytes) return false;
  notice.retiring = prodigyReadPairingHandoverField<__uint128_t>(body);
  notice.replacement = prodigyReadPairingHandoverField<__uint128_t>(body + 16);
  notice.deadlineMs = prodigyReadPairingHandoverField<uint32_t>(body + 32);
  return notice.valid();
}
