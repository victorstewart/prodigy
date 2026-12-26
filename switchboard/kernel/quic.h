#include <ebpf/kernel/aes.h>

#include <switchboard/common/constants.h>
#include <switchboard/common/balancer.policy.h>
#include <switchboard/common/quic.cid.h>

#pragma once

struct quic_route_result {
  struct container_id containerID;
  bool is_initial;
  bool fallback_allowed;
  bool had_valid_prodigy_cid;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, struct aes_decrypt_state);
  __uint(max_entries, MAX_PORTALS * 2);
} quic_cid_dec SEC(".maps");

// A routing connection ID as it arrived and the address it was sent to.
struct switchboard_quic_cid {
  __u8 bytes[16]; // replaced by the plaintext when it opens
  __be32 address[4]; // IPv4 in the first word
};

// Decrypts a connection ID and checks that one of the portal's servers issued
// it for this address and port. Not static: the verifier then proves it once,
// apart from its callers, instead of once for every path that reaches it.
__attribute__((noinline)) int switchboardOpenQuicCID(struct switchboard_quic_cid *cid, __u32 portal_slot, __be16 port, bool is_ipv6)
{
  if (cid == NULL)
  {
    return 0;
  }
  __u32 decrypt_index = quicCidPortalDecryptMapIndex(portal_slot, quicCidEncryptedKeyIndex(cid->bytes));
  struct aes_decrypt_state *aes_state = bpf_map_lookup_elem(&quic_cid_dec, &decrypt_index);
  if (aes_state == NULL)
  {
    return 0;
  }

  __u8 plain[16];
  aesDecrypt(aes_state, cid->bytes, plain);
  if (plain[0] != QUIC_CID_VERSION)
  {
    return 0;
  }

  __u32 nonce = 0;
  __u8 expected_tag[QUIC_CID_TAG_LEN];
  __builtin_memcpy(&nonce, plain + QUIC_CID_NONCE_OFFSET, sizeof(nonce));
  if (is_ipv6)
  {
    quicCidDeriveTagForIPv6(expected_tag, plain[0], plain + QUIC_CID_CONTAINER_ID_OFFSET, nonce, cid->address, port, IPPROTO_UDP);
  }
  else
  {
    quicCidDeriveTagForIPv4(expected_tag, plain[0], plain + QUIC_CID_CONTAINER_ID_OFFSET, nonce, cid->address[0], port, IPPROTO_UDP);
  }
  if (quicCidTagMatches(expected_tag, plain + QUIC_CID_TAG_OFFSET) == false)
  {
    return 0;
  }
  bpf_memcpy(cid->bytes, plain, sizeof(plain));
  return 1;
}

__attribute__((__always_inline__)) static inline void parse_quic_route_common(struct quic_route_result *result, __u32 portal_slot, void *data, void *data_end, bool is_ipv6, const struct flow_key *flow)
{
  if (result == NULL)
  {
    return;
  }

  __u64 off = calc_offset(is_ipv6);

  // offset points to the beginning of transport header (udp) of quic's packet
  /*                                      |QUIC PKT TYPE|           */
  if ((data + off + sizeof(struct udphdr) + sizeof(__u8)) > data_end)
  {
    return;
  }

  __u8 *quic_data = data + off + sizeof(struct udphdr);
  __u8 *pkt_type = quic_data;
  __u8 *encrypted_cid = NULL;

  if ((*pkt_type & QUIC_V1_LONG_HEADER) == QUIC_V1_LONG_HEADER)
  {
    // Packet with a long header. Parse the packet type and declared DCID
    // length before requiring Prodigy's fixed-size routing CID.
    if ((void *)(quic_data + 6) > data_end)
    {
      return;
    }

    __u8 packet_type = (*pkt_type & QUIC_V1_PACKET_TYPE_MASK);
    result->is_initial = packet_type == QUIC_V1_CLIENT_INITIAL;

    if (packet_type == QUIC_V1_RETRY)
    {
      result->fallback_allowed = false;
      return; // client should never send Retry packets to the server
    }

    __u8 declared_dcid_len = *(quic_data + 5);
    if (switchboardQuicV1DestinationCidLengthValid(declared_dcid_len) == false)
    {
      result->fallback_allowed = false;
      return;
    }
    result->fallback_allowed = switchboardQuicV1LongHeaderAllowsHashFallback(packet_type, declared_dcid_len);

    __u8 *dst_cid = quic_data + 6;
    if ((void *)(dst_cid + declared_dcid_len) > data_end)
    {
      result->fallback_allowed = false;
      return;
    }

    if (switchboardQuicV1DestinationCidUsesProdigySchema(declared_dcid_len) == false)
    {
      return;
    }

    encrypted_cid = dst_cid;
  }
  else
  {
    if ((void *)(quic_data + sizeof(struct quic_short_header)) > data_end)
    {
      return;
    }

    struct quic_short_header *sheader = (struct quic_short_header *)quic_data;

    encrypted_cid = sheader->cid;
  }

  // we need to use a sequential nonce... to garauntee that we don't repeat cids... so we need enough bytes to last us the lifetime of the key...
  // if we have to build infrastructure to rotate keys, then we might as well just set that time frame to stick with a 3 byte nonce
  //
  // say we have 50,000 clients, that's 335 connection IDs per user. but also depends not only on simultaneous connections per connection establishments over key lifetime.
  //
  // it really depends on how many unique users connection per interval, how many cids each consumes per interval, how many application servers we have, how many bits in the sequenitally increasing nonce...

  // let's take a situation in which this will really matter: with scale. say 1M+ users.
  // say we support 50% of users online at once. so 500,000. then we need at least 25 application servers
  // handling 20,000 each (maybe we'll limit to 10,000 but 20,000 provides fewer cids for this thought experiment).
  //
  // if we have 25 applications servers and a 24 bit nonce, that gives us 419,430,400 cids per key rotation interval.
  //
  // assume 500K daily active users, using 8 each? we'd have 838 cids per user, exhausting only 1% of our cid space.
  // and if we choose a random starting nonce value then loop on overflow... we're probably gold.
  //
  // but every time their ip address changes their cid must change.... and especially if they're bluetooth waking up to push changes to us..
  // we could be consuming 100s per day per USER, not active user. then factor in wifi cellular crossovers. so maybe 100 a day is more accurate.
  // but that's stll only 11.9% of our cid space consumed... and it will vary normally by user so... even if we cycle once per day this is probably fine.

  /*
     +-------------------------+
     |        CID Schema       |
     |   +-----------------+   |
     |   |   CID Version   |   |
     |   |    (1 byte)     |   |
     |   +-----------------+   |
     |   |   container_id  |   |
     |   |    (5 bytes)    |   |
     |   +-----------------+   |
     |   |      nonce      |   |
     |   |    (4 bytes)    |   |
     |   +-----------------+   |
     |   |  verify tag     |   |
     |   |    (6 bytes)    |   |
     |   +-----------------+   |
     |        16 bytes         |
     +-------------------------+
  */

  if (encrypted_cid && (void *)(encrypted_cid + 16) <= data_end)
  {
    struct switchboard_quic_cid cid = {};
    __builtin_memcpy(cid.bytes, encrypted_cid, sizeof(cid.bytes));
    if (is_ipv6)
    {
      bpf_memcpy(cid.address, flow->dstv6, sizeof(cid.address));
    }
    else
    {
      cid.address[0] = flow->dst;
    }
    if (switchboardOpenQuicCID(&cid, portal_slot, flow->port16[1], is_ipv6))
    {
      // network byte order on purpose
      bpf_memcpy(result->containerID.value, cid.bytes + QUIC_CID_CONTAINER_ID_OFFSET, sizeof(result->containerID.value));
      result->containerID.hasID = true;
      result->had_valid_prodigy_cid = true;
    }
  }

  return;
}

__attribute__((noinline)) static void parse_quic_route4(struct quic_route_result *result, __u32 portal_slot, void *data, void *data_end, const struct flow_key *flow)
{
  parse_quic_route_common(result, portal_slot, data, data_end, false, flow);
}

__attribute__((noinline)) static void parse_quic_route6(struct quic_route_result *result, __u32 portal_slot, void *data, void *data_end, const struct flow_key *flow)
{
  parse_quic_route_common(result, portal_slot, data, data_end, true, flow);
}

__attribute__((__always_inline__)) static inline void parse_quic_route(struct quic_route_result *result, const struct portal_meta *portal_meta, void *data, void *data_end, bool is_ipv6, const struct flow_key *flow)
{
  if (portal_meta == NULL)
  {
    return;
  }
  if (is_ipv6)
  {
    parse_quic_route6(result, portal_meta->slot, data, data_end, flow);
  }
  else
  {
    parse_quic_route4(result, portal_meta->slot, data, data_end, flow);
  }
}

__attribute__((__always_inline__)) static inline bool parse_quic(struct container_id *containerID, const struct portal_meta *portal_meta, void *data, void *data_end, bool is_ipv6, const struct flow_key *flow)
{
  struct quic_route_result result = {};
  parse_quic_route(&result, portal_meta, data, data_end, is_ipv6, flow);
  if (containerID)
  {
    bpf_memcpy(containerID, &result.containerID, sizeof(struct container_id));
  }

  return result.fallback_allowed;
}
