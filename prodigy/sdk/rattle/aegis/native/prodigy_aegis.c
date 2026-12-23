/* Copyright 2026 Victor Stewart */
/* SPDX-License-Identifier: Apache-2.0 */

/* What prodigy_aegis calls: libaegis's AEGIS-128L, and gxhash64 of a 16-byte secret. Every length is fixed or passed
 * beside its pointer, and nothing is kept after a call. */

#include <aegis.h>
#include <aegis128l.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>
#include <wmmintrin.h>

/* Encrypts in place. */
bool prodigy_aegis_seal(uint8_t *data, size_t bytes, uint8_t tag[16], const uint8_t associated[4],
                        const uint8_t nonce[16], const uint8_t key[16])
{
  return aegis128l_encrypt_detached(data, tag, 16, data, bytes, associated, 4, nonce, key) == 0;
}

/* Decrypts in place. On failure libaegis clears the data. */
bool prodigy_aegis_open(uint8_t *data, size_t bytes, const uint8_t tag[16], const uint8_t associated[4],
                        const uint8_t nonce[16], const uint8_t key[16])
{
  return aegis128l_decrypt_detached(data, data, bytes, tag, 16, associated, 4, nonce, key) == 0;
}

bool prodigy_aegis_random_nonce(uint8_t nonce[16])
{
  /* Up to 256 bytes come whole. A signal can only interrupt the wait for the pool. */
  ssize_t got;
  do
  {
    got = getrandom(nonce, 16, 0);
  } while (got < 0 && errno == EINTR);
  return got == 16;
}

/* gxhash64(secret, 0x4d595df4d0f33173), version 3.5, for exactly 16 bytes: AEGIS.md's pairing hash. */
__attribute__((target("aes,sse2"))) uint64_t prodigy_aegis_pairing_hash(const uint8_t secret[16])
{
  const __m128i seed = _mm_set1_epi64x(0x4d595df4d0f33173LL);
  const __m128i key0 = _mm_set_epi32((int)0xFC3BC28E, (int)0x89C222E5, (int)0xB09D3E21, (int)0xF2784542);
  const __m128i key1 = _mm_set_epi32((int)0x39132BD9, (int)0xB361DC58, (int)0xCB6B2E9B, (int)0x03FCE279);
  const __m128i key2 = _mm_set_epi32((int)0xC78B122B, (int)0x5544B1B7, (int)0x689D2B7D, (int)0xD0012E32);

  __m128i state = _mm_loadu_si128((const __m128i *)secret);
  state = _mm_add_epi8(state, _mm_set1_epi8(16));
  state = _mm_aesenc_si128(state, seed);
  state = _mm_aesenc_si128(state, key0);
  state = _mm_aesenc_si128(state, key1);
  state = _mm_aesenclast_si128(state, key2);
  return (uint64_t)_mm_cvtsi128_si64(state);
}
