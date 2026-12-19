#include <networking/includes.h>
#include <services/debug.h>

#include <netinet/in.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include <switchboard/common/tunnel.protocol.h>

// The container ingress and egress programs instantiate this classifier with
// bpf_skb_load_bytes(); this instantiation reads a byte buffer the same way.
struct PacketBytes {
  const std::vector<uint8_t> *bytes;
};

static int loadPacketBytes(const PacketBytes& packet, __u32 offset, void *destination, __u32 length)
{
  if (uint64_t(offset) + length > packet.bytes->size()) return -14;
  std::memcpy(destination, packet.bytes->data() + offset, length);
  return 0;
}

#define TEST_LOAD_BYTES(packet, offset, destination, length) loadPacketBytes(packet, offset, destination, length)
SWITCHBOARD_DEFINE_IPV6_PAYLOAD_CLASSIFIER(classifyIPv6Payload, const PacketBytes&, TEST_LOAD_BYTES)
SWITCHBOARD_DEFINE_IPV4_PAYLOAD_CLASSIFIER(classifyIPv4Payload, const PacketBytes&, TEST_LOAD_BYTES)

static int failed = 0;

static void expect(bool condition, const char *name)
{
  if (condition) basics_log("PASS: %s\n", name);
  else
  {
    std::fprintf(stderr, "FAIL: %s\n", name);
    failed += 1;
  }
}

// Ethernet placeholder, IPv6 header, then each (next header, extension bytes)
// in order, then 8 bytes of upper-layer payload.
static std::vector<uint8_t> ipv6Packet(uint8_t firstNextHeader, const std::vector<std::vector<uint8_t>>& extensions)
{
  std::vector<uint8_t> packet(14, 0);
  packet[12] = 0x86;
  packet[13] = 0xdd;
  std::vector<uint8_t> ipv6(40, 0);
  ipv6[0] = 0x60;
  ipv6[6] = firstNextHeader;
  ipv6[7] = 64;
  packet.insert(packet.end(), ipv6.begin(), ipv6.end());
  for (const std::vector<uint8_t>& extension : extensions) packet.insert(packet.end(), extension.begin(), extension.end());
  packet.insert(packet.end(), 8, 0);
  return packet;
}

static std::vector<uint8_t> optionsHeader(uint8_t nextHeader)
{
  std::vector<uint8_t> header(8, 0);
  header[0] = nextHeader;
  header[1] = 0; // (0 + 1) * 8 bytes
  return header;
}

static std::vector<uint8_t> fragmentHeader(uint8_t nextHeader, uint16_t offsetUnits)
{
  std::vector<uint8_t> header(8, 0);
  header[0] = nextHeader;
  const uint16_t field = uint16_t(offsetUnits << 3);
  header[2] = uint8_t(field >> 8);
  header[3] = uint8_t(field);
  return header;
}

// RFC 4302: Payload Len is the header length in 4-octet units minus 2. A
// 12-byte ICV makes the common 24-byte header (Payload Len 4).
static std::vector<uint8_t> authenticationHeader(uint8_t nextHeader)
{
  std::vector<uint8_t> header(24, 0);
  header[0] = nextHeader;
  header[1] = 4;
  return header;
}

// Ethernet placeholder, a 20-byte IPv4 header with the given protocol, then
// the given payload bytes.
static std::vector<uint8_t> ipv4Packet(uint8_t protocol, const std::vector<uint8_t>& payload)
{
  std::vector<uint8_t> packet(14, 0);
  packet[12] = 0x08;
  std::vector<uint8_t> ipv4(20, 0);
  ipv4[0] = 0x45;
  ipv4[8] = 64;
  ipv4[9] = protocol;
  packet.insert(packet.end(), ipv4.begin(), ipv4.end());
  packet.insert(packet.end(), payload.begin(), payload.end());
  return packet;
}

static int classifyIPv4(const std::vector<uint8_t>& packet)
{
  PacketBytes bytes = {&packet};
  return classifyIPv4Payload(bytes, 14 + 20, packet[14 + 9]);
}

static int classify(const std::vector<uint8_t>& packet)
{
  PacketBytes bytes = {&packet};
  return classifyIPv6Payload(bytes, 14);
}

int main(void)
{
  expect(classify(ipv6Packet(IPPROTO_TCP, {})) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN, "switchboard_tunnel_policy_ipv6_tcp_is_plain");
  expect(classify(ipv6Packet(IPPROTO_ICMPV6, {})) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN, "switchboard_tunnel_policy_ipv6_icmp_is_plain");
  expect(classify(ipv6Packet(IPPROTO_IPV6, {})) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL, "switchboard_tunnel_policy_ipv6_in_ipv6_is_tunnel");
  expect(classify(ipv6Packet(IPPROTO_IPIP, {})) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL, "switchboard_tunnel_policy_ipv4_in_ipv6_is_tunnel");
  expect(classify(ipv6Packet(IPPROTO_GRE, {})) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL, "switchboard_tunnel_policy_gre_is_tunnel");

  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS, {optionsHeader(IPPROTO_IPV6)})) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL,
         "switchboard_tunnel_policy_tunnel_behind_destination_options_is_tunnel");
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_HOPOPTS,
                             {optionsHeader(SWITCHBOARD_IPV6_NEXTHDR_ROUTING), optionsHeader(IPPROTO_UDP)})) ==
             SWITCHBOARD_IPV6_PAYLOAD_PLAIN,
         "switchboard_tunnel_policy_udp_behind_extension_headers_is_plain");
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT, {fragmentHeader(IPPROTO_UDP, 0)})) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN,
         "switchboard_tunnel_policy_first_udp_fragment_is_plain");
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT, {fragmentHeader(IPPROTO_IPV6, 0)})) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL,
         "switchboard_tunnel_policy_first_tunnel_fragment_is_tunnel");
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_FRAGMENT, {fragmentHeader(IPPROTO_IPV6, 185)})) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN,
         "switchboard_tunnel_policy_non_first_fragment_carries_no_upper_header");

  std::vector<std::vector<uint8_t>> deep;
  for (int index = 0; index < SWITCHBOARD_IPV6_EXTENSION_HEADER_LIMIT; ++index) deep.push_back(optionsHeader(SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS));
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS, deep)) == SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE,
         "switchboard_tunnel_policy_extension_chain_past_limit_is_refused");

  std::vector<uint8_t> truncated = ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS, {});
  truncated.resize(14 + 40 + 2);
  expect(classify(truncated) == SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE, "switchboard_tunnel_policy_truncated_extension_is_refused");

  expect(switchboardIPProtocolCarriesTunnel(IPPROTO_IPIP) && switchboardIPProtocolCarriesTunnel(IPPROTO_IPV6) &&
             switchboardIPProtocolCarriesTunnel(IPPROTO_GRE) && !switchboardIPProtocolCarriesTunnel(IPPROTO_UDP) &&
             !switchboardIPProtocolCarriesTunnel(IPPROTO_ICMP),
         "switchboard_tunnel_policy_ipv4_protocol_classification");

  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_AUTH, {authenticationHeader(IPPROTO_IPV6)})) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL,
         "switchboard_tunnel_policy_tunnel_behind_authentication_header_is_tunnel");
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_DSTOPTS,
                             {optionsHeader(SWITCHBOARD_IPV6_NEXTHDR_AUTH), authenticationHeader(IPPROTO_GRE)})) ==
             SWITCHBOARD_IPV6_PAYLOAD_TUNNEL,
         "switchboard_tunnel_policy_gre_behind_options_and_authentication_header_is_tunnel");
  expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_AUTH, {authenticationHeader(IPPROTO_TCP)})) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN,
         "switchboard_tunnel_policy_tcp_behind_authentication_header_is_plain");
  for (uint8_t refused : {uint8_t(135), uint8_t(139), uint8_t(140), uint8_t(253), uint8_t(254)})
  {
    expect(classify(ipv6Packet(refused, {optionsHeader(IPPROTO_IPV6)})) == SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE,
           "switchboard_tunnel_policy_unwalked_extension_header_is_refused");
    expect(classify(ipv6Packet(SWITCHBOARD_IPV6_NEXTHDR_HOPOPTS, {optionsHeader(refused), optionsHeader(IPPROTO_IPV6)})) ==
               SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE,
           "switchboard_tunnel_policy_unwalked_extension_header_after_options_is_refused");
  }

  expect(classifyIPv4(ipv4Packet(IPPROTO_UDP, std::vector<uint8_t>(8, 0))) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN,
         "switchboard_tunnel_policy_ipv4_udp_is_plain");
  expect(classifyIPv4(ipv4Packet(IPPROTO_IPIP, std::vector<uint8_t>(20, 0))) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL,
         "switchboard_tunnel_policy_ipv4_in_ipv4_is_tunnel");
  expect(classifyIPv4(ipv4Packet(IPPROTO_AH, authenticationHeader(IPPROTO_IPIP))) == SWITCHBOARD_IPV6_PAYLOAD_TUNNEL,
         "switchboard_tunnel_policy_ipv4_tunnel_behind_authentication_header_is_tunnel");
  expect(classifyIPv4(ipv4Packet(IPPROTO_AH, authenticationHeader(IPPROTO_TCP))) == SWITCHBOARD_IPV6_PAYLOAD_PLAIN,
         "switchboard_tunnel_policy_ipv4_tcp_behind_authentication_header_is_plain");
  expect(classifyIPv4(ipv4Packet(IPPROTO_AH, authenticationHeader(IPPROTO_AH))) == SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE,
         "switchboard_tunnel_policy_ipv4_nested_authentication_header_is_refused");
  expect(classifyIPv4(ipv4Packet(IPPROTO_AH, {})) == SWITCHBOARD_IPV6_PAYLOAD_UNPARSEABLE,
         "switchboard_tunnel_policy_ipv4_truncated_authentication_header_is_refused");

  return failed == 0 ? 0 : 1;
}
