#pragma once

#include <cstring>

enum class BGPState : uint8_t {

  idle = 0,
  opensent,
  openconfirm,
  established,
  failed
};

// RFC 4271 section 8: what a peer's session timers require at a given instant.
enum class BGPSessionTimerAction : uint8_t {

  none = 0,
  sendKeepalive,
  holdTimerExpired
};

constexpr static uint16_t BGP_AFI_IPV6 = 2;
constexpr static uint8_t BGP_SAFI_UNICAST = 1;

// https://datatracker.ietf.org/doc/html/rfc4271
#ifdef __linux__
#include <netinet/tcp.h> // TCP_MD5SIG
#include <services/debug.h>
#endif
#include <netinet/in.h>

template <typename T> requires (std::is_integral_v<std::remove_reference_t<T>>)
constexpr static inline T reverseByteOrder(T value)
{
  T reversed = 0;

  for (size_t i = 0; i < sizeof(T); i += 1)
  {
    reversed <<= 8;
    reversed |= (value & 0xFF);
    value >>= 8;
  }

  return reversed;
}

// Bounded big-endian cursor over one region of a received BGP frame.  Every
// accessor fails (and latches ok = false) instead of reading past the region.
class BGPMessageReader {
public:

  const uint8_t *cursor = nullptr;
  const uint8_t *tail = nullptr;
  bool ok = true;

  BGPMessageReader() = default;
  BGPMessageReader(const uint8_t *bytes, size_t length) : cursor(bytes), tail(bytes == nullptr ? nullptr : bytes + length) {}

  size_t remaining(void) const { return ok ? size_t(tail - cursor) : 0; }
  bool empty(void) const { return remaining() == 0; }

  bool skip(size_t count)
  {
    if (remaining() < count) { ok = false; return false; }
    cursor += count;
    return true;
  }

  bool read(void *out, size_t count)
  {
    if (remaining() < count) { ok = false; return false; }
    if (count > 0) memcpy(out, cursor, count);
    cursor += count;
    return true;
  }

  bool u8(uint8_t& value) { return read(&value, 1); }

  bool u16(uint16_t& value)
  {
    uint8_t bytes[2] = {};
    if (!read(bytes, sizeof(bytes))) return false;
    value = uint16_t(uint16_t(bytes[0]) << 8 | bytes[1]);
    return true;
  }

  // Splits off the next count bytes as their own bounded region.
  bool sub(size_t count, BGPMessageReader& region)
  {
    if (remaining() < count) { ok = false; return false; }
    region = BGPMessageReader(cursor, count);
    cursor += count;
    return true;
  }
};

// Reads one path attribute header (honoring the Extended Length flag) and
// splits off its value, which must fit inside the enclosing attribute block.
static inline bool bgpReadPathAttribute(BGPMessageReader& attributes, uint8_t& flags, uint8_t& typeCode, BGPMessageReader& value)
{
  uint16_t valueLength = 0;
  if (!attributes.u8(flags) || !attributes.u8(typeCode)) return false;
  if (flags & 0x10)
  {
    if (!attributes.u16(valueLength)) return false;
  }
  else
  {
    uint8_t shortLength = 0;
    if (!attributes.u8(shortLength)) return false;
    valueLength = shortLength;
  }
  return attributes.sub(valueLength, value);
}

static inline const char *bgpCapabilityName(uint8_t code)
{
  switch (code)
  {
    case 1: return "MP-BGP";
    case 2: return "Route Refresh";
    case 3: return "Outbound Route Filtering";
    case 5: return "Extended Next Hop Encoding";
    case 6: return "BGP Extended Message";
    case 7: return "BGPsec";
    case 8: return "Multiple Labels";
    case 9: return "BGP Role";
    case 64: return "Graceful Restart";
    case 65: return "4-octet AS number";
    case 67: return "Dynamic Capability";
    case 68: return "Multisession BGP";
    case 69: return "ADD-PATH";
    case 70: return "Enhanced Route Refresh";
    case 71: return "Long-Lived Graceful Restart";
    case 72: return "Routing Policy Distribution";
    case 73: return "FQDN";
    case 74: return "BFD";
    case 75: return "Software Version";
    case 76: return "PATHS-LIMIT";
    default: return "other capability";
  }
}

static inline const char *bgpPathAttributeName(uint8_t typeCode)
{
  switch (typeCode)
  {
    case 1: return "ORIGIN";
    case 2: return "AS_PATH";
    case 3: return "NEXT_HOP";
    case 4: return "MULTI_EXIT_DISC";
    case 5: return "LOCAL_PREF";
    case 6: return "ATOMIC_AGGREGATE";
    case 7: return "AGGREGATOR";
    case 8: return "COMMUNITY";
    case 14: return "MP_REACH_NLRI";
    case 15: return "MP_UNREACH_NLRI";
    default: return "other path attribute";
  }
}

class BGPPeer : public StreamBase, public TCPSocket {
private:

  uint8_t nBytesForCIDR(uint8_t cidr)
  {
    uint8_t nBytes = cidr / 8;
    if ((cidr % 8) > 0)
    {
      nBytes += 1;
    }

    return nBytes;
  }

public:

  // Diagnostic decoder for one BGP frame.  It treats the frame as hostile:
  // every read is bounded by the frame and by each enclosing length field, and
  // it returns false as soon as a declared length runs past its region.  Live
  // traffic is only decoded in BASICS_DEBUG builds.
  static bool printMessage(const uint8_t *bytes, size_t length)
  {
    BGPMessageReader frame(bytes, length);
    uint16_t message_len = 0;
    uint8_t message_type = 0;

    if (bytes == nullptr || !frame.skip(16) || !frame.u16(message_len) || !frame.u8(message_type) || message_len != length)
    {
      return false;
    }

    auto printAFISAFI = [](BGPMessageReader& reader, bool reserved, const char *shift, uint16_t& AFI) -> bool {
      uint8_t SAFI = 0;
      if (!reader.u16(AFI) || (reserved && !reader.skip(1)) || !reader.u8(SAFI)) return false;
      basics_log("%sAFI: %s (%hu)\n", shift, AFI == 1 ? "IPv4" : (AFI == 2 ? "IPv6" : "other"), AFI);
      basics_log("%sSAFI: %s (%hhu)\n", shift, SAFI == 1 ? "unicast" : (SAFI == 2 ? "multicast" : "other"), SAFI);
      return true;
    };

    auto printPrefix = [](BGPMessageReader& reader, bool is6, const char *shift) -> bool {
      uint8_t cidr = 0;
      uint8_t address[16] = {};
      if (!reader.u8(cidr) || cidr > (is6 ? 128 : 32) || !reader.read(address, (size_t(cidr) + 7) / 8))
      {
        reader.ok = false;
        return false;
      }
      char str[INET6_ADDRSTRLEN] = {};
      inet_ntop(is6 ? AF_INET6 : AF_INET, address, str, sizeof(str));
      basics_log("%s%s/%hhu\n", shift, str, cidr);
      return true;
    };

    switch (message_type)
    {
      case 1: // Open
        {
          uint8_t version = 0, optionsLen = 0;
          uint16_t asn = 0, holdTime = 0;
          uint8_t bgpid[4] = {};
          BGPMessageReader options;
          if (!frame.u8(version) || !frame.u16(asn) || !frame.u16(holdTime) || !frame.read(bgpid, sizeof(bgpid)) ||
              !frame.u8(optionsLen) || !frame.sub(optionsLen, options))
          {
            return false;
          }

          char id[INET_ADDRSTRLEN] = {};
          inet_ntop(AF_INET, bgpid, id, sizeof(id));
          basics_log("Open Message\n\tVersion: %hhu\n\tASN: %hu\n\tHold Time: %hu\n\tBGP ID: %s\n", version, asn, holdTime, id);

          while (!options.empty())
          {
            uint8_t optionCode = 0, optionLen = 0;
            BGPMessageReader option;
            if (!options.u8(optionCode) || !options.u8(optionLen) || !options.sub(optionLen, option)) return false;
            if (optionCode != 2) continue; // only capabilities are decoded

            while (!option.empty())
            {
              uint8_t capabilityCode = 0, capabilityLen = 0;
              BGPMessageReader capability;
              if (!option.u8(capabilityCode) || !option.u8(capabilityLen) || !option.sub(capabilityLen, capability)) return false;
              basics_log("\t%s (%hhu)\n", bgpCapabilityName(capabilityCode), capabilityCode);

              uint16_t AFI = 0;
              if (capabilityCode == 1 && !printAFISAFI(capability, true, "\t\t", AFI)) return false;
            }
          }

          return frame.empty();
        }
      case 2: // Update
        {
          basics_log("Update Message:\n");

          uint16_t withdrawnLen = 0, attributesLen = 0;
          BGPMessageReader withdrawn, attributes;
          if (!frame.u16(withdrawnLen) || !frame.sub(withdrawnLen, withdrawn)) return false;

          if (!withdrawn.empty()) basics_log("\tWithdrawn IPv4 Routes:\n");
          while (!withdrawn.empty())
          {
            if (!printPrefix(withdrawn, false, "\t\t")) return false;
          }

          if (!frame.u16(attributesLen) || !frame.sub(attributesLen, attributes)) return false;

          if (!attributes.empty()) basics_log("\tPath Attributes:\n");
          while (!attributes.empty())
          {
            uint8_t flags = 0, typeCode = 0;
            BGPMessageReader attribute;
            if (!bgpReadPathAttribute(attributes, flags, typeCode, attribute)) return false;

            basics_log("\t\t%s (%hhu) flags=0x%02hhx\n", bgpPathAttributeName(typeCode), typeCode, flags);

            switch (typeCode)
            {
              case 1: // ORIGIN
                {
                  uint8_t origin = 0;
                  if (!attribute.u8(origin)) return false;
                  basics_log("\t\t\t%s\n", origin == 0 ? "IGP" : (origin == 1 ? "EGP" : (origin == 2 ? "Incomplete" : "other")));
                  break;
                }
              case 2: // AS_PATH
                {
                  while (!attribute.empty())
                  {
                    uint8_t segmentType = 0, nASNs = 0;
                    if (!attribute.u8(segmentType) || !attribute.u8(nASNs)) return false;
                    basics_log("\t\t\t%s\n", segmentType == 1 ? "AS_SET" : (segmentType == 2 ? "AS_SEQUENCE" : "other"));

                    for (uint8_t index = 0; index < nASNs; ++index)
                    {
                      uint16_t asn = 0;
                      if (!attribute.u16(asn)) return false;
                      basics_log("\t\t\t%hu\n", asn);
                    }
                  }
                  break;
                }
              case 3: // NEXT_HOP (IPv4 only)
                {
                  uint8_t nextHop[4] = {};
                  if (!attribute.read(nextHop, sizeof(nextHop))) return false;
                  char str[INET_ADDRSTRLEN] = {};
                  inet_ntop(AF_INET, nextHop, str, sizeof(str));
                  basics_log("\t\t\t%s\n", str);
                  break;
                }
              case 14: // MP_REACH_NLRI
                {
                  uint16_t AFI = 0;
                  uint8_t nextHopLen = 0;
                  BGPMessageReader nextHop;
                  if (!printAFISAFI(attribute, false, "\t\t\t", AFI) || !attribute.u8(nextHopLen) ||
                      !attribute.sub(nextHopLen, nextHop) || !attribute.skip(1))
                  {
                    return false;
                  }

                  uint8_t address[16] = {};
                  if (AFI == 2 && nextHop.read(address, sizeof(address)))
                  {
                    char str[INET6_ADDRSTRLEN] = {};
                    inet_ntop(AF_INET6, address, str, sizeof(str));
                    basics_log("\t\t\tNext Hop: %s\n", str);
                  }

                  while (!attribute.empty())
                  {
                    if (!printPrefix(attribute, AFI != 1, "\t\t\tNLRI: ")) return false;
                  }
                  break;
                }
              case 15: // MP_UNREACH_NLRI
                {
                  uint16_t AFI = 0;
                  if (!printAFISAFI(attribute, false, "\t\t\t", AFI)) return false;

                  while (!attribute.empty())
                  {
                    if (!printPrefix(attribute, AFI != 1, "\t\t\tNLRI: ")) return false;
                  }
                  break;
                }
              default:
                break;
            }
          }

          if (!frame.empty()) basics_log("\nNLRI:\n");
          while (!frame.empty())
          {
            if (!printPrefix(frame, false, "\t\t")) return false;
          }

          return true;
        }
      case 3: // Notification
        {
          uint8_t errorCode = 0, errorSubcode = 0;
          if (!frame.u8(errorCode) || !frame.u8(errorSubcode)) return false;
          basics_log("Notification Message\n\terror=%hhu subcode=%hhu\n", errorCode, errorSubcode);
          return true;
        }
      case 4: // Keepalive
        {
          basics_log("Keepalive Message\n");
          return frame.empty();
        }
      case 5: // Route Refresh
        {
          uint16_t AFI = 0;
          basics_log("Route Refresh Message\n");
          return printAFISAFI(frame, true, "\t", AFI);
        }
      default:
        return false;
    }
  }

  // RFC 4271 section 6.3: an UPDATE whose withdrawn-routes, path-attribute or
  // NLRI fields do not exactly tile the message cannot be resynchronized.
  // Returns 0 when the framing is sound, otherwise the UPDATE Message Error
  // subcode to report.
  static uint8_t updateFramingError(const uint8_t *message, uint16_t message_len)
  {
    BGPMessageReader frame(message, message_len);
    uint16_t withdrawnLen = 0, attributesLen = 0;
    BGPMessageReader withdrawn, attributes;

    if (!frame.skip(19) || !frame.u16(withdrawnLen) || !frame.sub(withdrawnLen, withdrawn) ||
        !frame.u16(attributesLen) || !frame.sub(attributesLen, attributes))
    {
      return 1; // Malformed Attribute List
    }

    while (!attributes.empty())
    {
      uint8_t flags = 0, typeCode = 0;
      BGPMessageReader attribute;
      if (!bgpReadPathAttribute(attributes, flags, typeCode, attribute)) return 1; // Malformed Attribute List
    }

    auto prefixesValid = [](BGPMessageReader& reader) -> bool {
      while (!reader.empty())
      {
        uint8_t cidr = 0;
        if (!reader.u8(cidr) || cidr > 32 || !reader.skip((size_t(cidr) + 7) / 8)) return false;
      }
      return true;
    };

    if (!prefixesValid(withdrawn) || !prefixesValid(frame)) return 10; // Invalid Network Field
    return 0;
  }

private:

  constexpr static uint8_t marker[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

public:
  uint16_t fillOpenMesage(Buffer& wBuffer, uint32_t bgpid, bool is6, uint16_t localASN)
  {
    // if (is6)
    // {
    // 	// for ipv6 we need to lie to it and mimic it's open message for it to accept us... whatever
    // 	static constexpr uint8_t data[] = {
    //     	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    //     	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    //     	0x00, 0x39, 0x01, 0x04, 0x8c, 0x1e, 0x00, 0xb4,
    //     	0x0a, 0x0c, 0xe8, 0x81, 0x1c, 0x02, 0x1a, 0x02,
    //     	0x00, 0x46, 0x00, 0x41, 0x04, 0x00, 0x00, 0x8c,
    //     	0x1e, 0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0x40,
    //     	0x02, 0x41, 0x2c, 0x45, 0x04, 0x00, 0x02, 0x01,
    //     	0x01
    // 	};
    //  ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:00:39:01:04:8c:1e:00:b4:0a:0c:e8:81:1c:02:1a:02:00:46:00:41:04:00:00:8c:1e:01:04:00:02:00:01:40:02:41:2c:45:04:00:02:01:01"
    //  ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:00:25:01:04:8c:1e:00:b4:0a:0c:e8:81:06:02:06:01:04:00:02:00:01
    //
    // 	wBuffer.append(data, sizeof(data));
    // 	return sizeof(data);
    // }

    // If one of the Optional Parameters in the OPEN message is recognized, but is malformed, then the Error Subcode MUST be set to 0

    uint32_t header_offset = wBuffer.size();

    wBuffer.append(marker, sizeof(marker));

    wBuffer.advance(2); // message_len

    // 01:04:00:02:00:01

    wBuffer.append(uint8_t(0x01)); // Open
    wBuffer.append(uint8_t(0x04)); // BGP version 4
    wBuffer.append(reverseByteOrder(localASN)); // our ASN
    wBuffer.append(reverseByteOrder(localHoldTimeSeconds)); // hold time
    wBuffer.append(bgpid);

    uint32_t optional_params_len_idx = wBuffer.size();
    wBuffer.advance(1);

    wBuffer.append(uint8_t(0x02)); // Capabilities Optional Parameter

    uint32_t capability_list_len_idx = wBuffer.size();
    wBuffer.advance(1);

    // // route refresh
    // wBuffer.append(uint8_t(0x02));
    // wBuffer.append(uint8_t(0x00));

    // // enhanced route refresh
    // wBuffer.append(uint8_t(0x46));
    // wBuffer.append(uint8_t(0x00));

    // // 4 octet asns
    // wBuffer.append(uint8_t(0x41));
    // wBuffer.append(uint8_t(0x04));
    // wBuffer.append(uint8_t(0x00));
    // wBuffer.append(uint8_t(0x00));
    // wBuffer.append(uint8_t(0x8c));
    // wBuffer.append(uint8_t(0x1e));

    // MP-BGP
    wBuffer.append(uint8_t(0x01)); // MP-BGP
    wBuffer.append(uint8_t(0x04)); // option length

    if (is6)
    {
      wBuffer.append(reverseByteOrder(uint16_t(0x02))); // AFI = ipv6
    }
    else
    {
      wBuffer.append(reverseByteOrder(uint16_t(0x01))); // AFI = ipv4
    }

    wBuffer.append(uint8_t(0x00)); // reserved
    wBuffer.append(uint8_t(0x01)); // SAFI = unicast

    // Graceful Restart
    wBuffer.append(uint8_t(0x40)); // Graceful Restart
    wBuffer.append(uint8_t(0x02)); // option length

    // setting the top bit to 1 signifies we restarted so don't wait for end of rib message
    // before sending us routes
    wBuffer.append(reverseByteOrder(uint16_t(0b0000'0001'0010'1100))); // bottom 12 bits are timeout but they're ignored

    // leftmost bit most significant

    // additional paths
    // wBuffer.append(uint8_t(0x45));
    // wBuffer.append(uint8_t(0x04));
    // wBuffer.append(uint8_t(0x00));
    // wBuffer.append(uint8_t(0x01));
    // wBuffer.append(uint8_t(0x01));
    // wBuffer.append(uint8_t(0x01));

    wBuffer[capability_list_len_idx] = uint8_t(wBuffer.size() - capability_list_len_idx - 1); // -1 because don't include itself in the length
    wBuffer[optional_params_len_idx] = uint8_t(wBuffer.size() - optional_params_len_idx - 1); // -1 because don't include itself in the length

    uint16_t hlen = wBuffer.size() - header_offset;
    uint16_t nlen = reverseByteOrder(hlen);
    memcpy(wBuffer.data() + header_offset + sizeof(marker), &nlen, 2);

    return hlen;
  }

  void fillAnnouncePrefixMessage(String& message, const IPPrefix& prefix, const IPAddress& gateway, bool globally, uint32_t community = 0)
  {
    String cidr_string;
    cidr_string.assignItoa(prefix.cidr);

    char prefix_string[INET6_ADDRSTRLEN];
    char gateway_string[INET6_ADDRSTRLEN];

    int af = prefix.network.is6 ? AF_INET6 : AF_INET;

    inet_ntop(af, prefix.network.v6, prefix_string, INET6_ADDRSTRLEN);
    inet_ntop(af, gateway.v6, gateway_string, INET6_ADDRSTRLEN);

    // basics_log("fillAnnouncePrefixMessage: prefix %s/%s via gateway %s\n", prefix_string, cidr_string.c_str(), gateway_string);

    message.append(marker, sizeof(marker));
    message.advance(2); // message length

    message.append(uint8_t(0x02)); // Update

    message.append(uint16_t(0x00)); // withdrawn length 0

    uint32_t total_attributes_len_idx = message.size();
    message.append(uint16_t(0x00));

    // ORIGIN
    message.append(uint8_t(0b0100'0000)); // transitive
    message.append(uint8_t(0x01)); // origin
    message.append(uint8_t(0x01));
    message.append(uint8_t(0x0)); // IGP, all routes we announce were learned internally

    // AS_PATH
    message.append(uint8_t(0b0100'0000)); // transitive
    message.append(uint8_t(0x02)); // as_path
    message.append(uint8_t(0x04));
    message.append(uint8_t(0x02)); // AS_SEQUENCE
    message.append(uint8_t(0x01)); // 1 ASN to follow
    message.append(reverseByteOrder(localASN)); // our ASN

    if (prefix.network.is6)
    {
      // MP_REACH_NLRI
      message.append(uint8_t(0b1000'0000)); // optional, non-transitive
      message.append(uint8_t(0x0e)); // MP_REACH_NLRI
      uint32_t attrib_len_idx = message.size();
      message.append(uint8_t(0x00));

      message.append(reverseByteOrder(uint16_t(0x02))); // AFI == ipv6
      message.append(uint8_t(0x01)); // SAFI == unicast

      message.append(uint8_t(0x10)); // 16, length of gateway address
      message.append(gateway.v6, 0x10);

      message.append(uint8_t(0x00)); // reserved

      message.append(uint8_t(prefix.cidr));
      message.append(prefix.network.v6, nBytesForCIDR(prefix.cidr));

      message[attrib_len_idx] = uint8_t(message.size() - attrib_len_idx - 1);
    }
    else
    {
      // NEXT_HOP
      message.append(uint8_t(0b0100'0000)); // transitive
      message.append(uint8_t(0x03)); // next_hop
      message.append(uint8_t(0x04)); // len
      message.append(gateway.v6, 4); // next hop address ipv4
    }

    if (community > 0)
    {
      // COMMUNITY
      message.append(uint8_t(0b1100'0000)); // optional + transitive
      message.append(uint8_t(0x08)); // COMMUNITY
      message.append(uint8_t(0x04)); // only one community so len always 4
      message.append(reverseByteOrder(uint32_t(community)));
    }

    uint16_t len = reverseByteOrder(uint16_t(message.size() - total_attributes_len_idx - 2)); // -2 -> don't count this length in the total length
    memcpy(message.data() + total_attributes_len_idx, &len, 2);

    if (prefix.network.is6 == false)
    {
      message.append(uint8_t(prefix.cidr));
      message.append(prefix.network.v6, nBytesForCIDR(prefix.cidr));
    }

    uint16_t hlen = message.size();
    uint16_t nlen = reverseByteOrder(hlen);
    memcpy(message.data() + sizeof(marker), &nlen, 2);
  }

private:
  uint16_t fillWithdrawPrefixMessage(Buffer& wBuffer, const IPPrefix& prefix)
  {
    uint32_t header_offset = wBuffer.size();

    wBuffer.append(marker, sizeof(marker));
    wBuffer.advance(2); // message len

    wBuffer.append(uint8_t(0x02)); // Update

    if (prefix.network.is6)
    {
      wBuffer.append(uint16_t(0x00)); // withdrawn length 0
    }
    else
    {
      // RFC 4271 section 4.3: Withdrawn Routes Length (2 octets) precedes the
      // IPv4 withdrawn routes.
      const uint8_t prefixBytes = nBytesForCIDR(prefix.cidr);
      wBuffer.append(reverseByteOrder(uint16_t(1 + prefixBytes)));
      wBuffer.append(uint8_t(prefix.cidr));
      wBuffer.append(prefix.network.v6, prefixBytes);
    }

    uint32_t total_attributes_len_idx = wBuffer.size();
    wBuffer.advance(2);

    if (prefix.network.is6)
    {
      // MP_UNREACH_NLRI
      wBuffer.append(uint8_t(0b1000'0000)); // optional, non-transitive
      wBuffer.append(uint8_t(0x0f)); // MP_UNREACH_NLRI

      uint32_t attrib_len_idx = wBuffer.size();
      wBuffer.append(uint8_t(0x00));

      wBuffer.append(reverseByteOrder(uint16_t(0x02))); // AFI == ipv6
      wBuffer.append(uint8_t(0x01)); // SAFI == unicast

      wBuffer.append(uint8_t(prefix.cidr));
      wBuffer.append(prefix.network.v6, nBytesForCIDR(prefix.cidr));

      wBuffer[attrib_len_idx] = uint8_t(wBuffer.size() - attrib_len_idx - 1);
    }

    uint16_t len = reverseByteOrder(uint16_t(wBuffer.size() - total_attributes_len_idx - 2)); // -2 -> don't count this length in the total length
    memcpy(wBuffer.data() + total_attributes_len_idx, &len, 2);

    uint16_t hlen = wBuffer.size() - header_offset;
    uint16_t nlen = reverseByteOrder(hlen);
    memcpy(wBuffer.data() + header_offset + sizeof(marker), &nlen, 2);

    return hlen;
  }

  uint16_t fillEndOfRibMessage(Buffer& wBuffer)
  {
    wBuffer.append(marker, sizeof(marker));
    if (is6)
    {
      // RFC 4724 section 2: IPv6 unicast EOR is an UPDATE carrying an
      // empty MP_UNREACH_NLRI, rather than the legacy IPv4 marker.
      wBuffer.append(reverseByteOrder(uint16_t(0x1d))); // message_len = 29
      wBuffer.append(uint8_t(0x02)); // Update
      wBuffer.append(uint16_t(0x00)); // withdrawn IPv4 routes length 0
      wBuffer.append(reverseByteOrder(uint16_t(0x0006))); // attributes length
      wBuffer.append(uint8_t(0x80)); // optional, non-transitive
      wBuffer.append(uint8_t(0x0f)); // MP_UNREACH_NLRI
      wBuffer.append(uint8_t(0x03)); // AFI + SAFI length
      wBuffer.append(reverseByteOrder(uint16_t(BGP_AFI_IPV6)));
      wBuffer.append(BGP_SAFI_UNICAST);
      return 29;
    }

    wBuffer.append(reverseByteOrder(uint16_t(0x17))); // message_len = 23
    wBuffer.append(uint8_t(0x02)); // Update
    wBuffer.append(uint16_t(0x00)); // withdrawn length 0
    wBuffer.append(uint16_t(0x00)); // attributes length 0
    return 23;
  }

  void fillKeepaliveMessage(Buffer& wBuffer)
  {
    constexpr uint8_t keepalive[19] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x13, 0x04};
    wBuffer.append(keepalive, 19);
  }

  void pushRoutes(void)
  {
    for (const auto& [prefix, message] : routes)
    {
#if BASICS_DEBUG
      (void)printMessage(message.data(), message.size());
#endif
      wBuffer.need(message.size());
      wBuffer.append(message);
    }

    wBuffer.need(is6 ? 29 : 23);
    fillEndOfRibMessage(wBuffer);

    Ring::queueSend(this);
  }

  bytell_hash_map<IPPrefix, String> routes;

public:

  // RFC 4271 sections 4.2, 8 and 10. The hold time we advertise; the session
  // uses the smaller of it and the peer's. Until the peer's OPEN arrives the
  // hold timer runs with the suggested large value (4 minutes).
  static constexpr uint16_t localHoldTimeSeconds = 180;
  static constexpr uint16_t largeHoldTimeSeconds = 240;

  // Session timers run from TCP connect until the session closes. Times are
  // milliseconds on sessionClockMs(), which a wall-clock step (NTP, VM
  // resume, an operator date change) never moves: on CLOCK_REALTIME a forward
  // step would expire every session at once and a backward one would stall
  // keepalives until the peer dropped us.
  static int64_t sessionClockMs(void)
  {
    return Time::msSinceBoot();
  }

  bool sessionTimersRunning = false;
  uint16_t negotiatedHoldTimeSeconds = localHoldTimeSeconds;
  int64_t lastReceivedMs = 0;
  int64_t lastKeepaliveSentMs = 0;

  void startSessionTimers(int64_t nowMs)
  {
    sessionTimersRunning = true;
    negotiatedHoldTimeSeconds = localHoldTimeSeconds;
    lastReceivedMs = nowMs;
    lastKeepaliveSentMs = nowMs;
  }

  void stopSessionTimers(void)
  {
    sessionTimersRunning = false;
  }

  BGPSessionTimerAction evaluateSessionTimers(int64_t nowMs) const
  {
    if (!sessionTimersRunning) return BGPSessionTimerAction::none;
    if (state == BGPState::opensent)
    {
      return nowMs - lastReceivedMs >= int64_t(largeHoldTimeSeconds) * 1000
          ? BGPSessionTimerAction::holdTimerExpired
          : BGPSessionTimerAction::none;
    }
    if (state != BGPState::openconfirm && state != BGPState::established) return BGPSessionTimerAction::none;
    // A negotiated hold time of zero disables both timers (RFC 4271 4.4).
    if (negotiatedHoldTimeSeconds == 0) return BGPSessionTimerAction::none;
    const int64_t holdMs = int64_t(negotiatedHoldTimeSeconds) * 1000;
    if (nowMs - lastReceivedMs >= holdMs) return BGPSessionTimerAction::holdTimerExpired;
    if (nowMs - lastKeepaliveSentMs >= holdMs / 3) return BGPSessionTimerAction::sendKeepalive;
    return BGPSessionTimerAction::none;
  }

  // The peer went silent past the hold time: send NOTIFICATION Hold Timer
  // Expired (best effort) and close, so the hub reconnects and re-announces.
  void expireHoldTimer(void)
  {
    std::fprintf(stderr, "BGP hold timer expired holdSeconds=%u\n", unsigned(negotiatedHoldTimeSeconds));
    stopSessionTimers();
    constexpr uint8_t notification[21] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x15, 0x03, 0x04, 0x00};
    wBuffer.need(sizeof(notification));
    wBuffer.append(notification, sizeof(notification));
    Ring::queueSend(this);
    state = BGPState::failed;
    Ring::queueClose(this);
  }

  uint32_t bgpid;
  uint16_t peerASN = 0;
  uint16_t localASN = 35'870;
  IPAddress peerAddress = {};
  BGPState state = BGPState::idle;
  uint32_t reconnectFailures = 0;
  bool is6;
  uint8_t hopLimit {0}; // 0 = use system default

  void clearSessionBuffers(void)
  {
    stopSessionTimers();
    receiveErrorCode = 0;
    receiveErrorSubcode = 0;
    rBuffer.clear();
    wBuffer.clear();
  }

  // TCP-MD5 authentication (RFC 2385) support
  String md5Key; // stored in-memory only; do not log
  bool hasMD5 = false;
  // Set when the key could not be applied to the current socket. Such a
  // socket must never connect: the session would run unauthenticated or be
  // dropped silently by the peer.
  bool md5ConfigurationFailed = false;

  // The hub's close completion has run (or no socket could be connected) and
  // the bounded reconnect owner will retry; no socket operation is in flight.
  bool awaitingReconnect = false;

  bool socketReadyToConnect(void) const
  {
    return fd >= 0 && md5ConfigurationFailed == false;
  }

#ifdef __linux__
  bool applyMD5ToSocket()
  {
    if (!hasMD5) return true;
    if (fd < 0) return false;

    struct tcp_md5sig opt = {};
    // Copy destination address for matching
    memcpy(&opt.tcpm_addr, daddr<struct sockaddr_storage>(), sizeof(struct sockaddr_storage));
    // Prefixlen: 32 for IPv4, 128 for IPv6
    if (is6)
    {
      opt.tcpm_prefixlen = 128;
    }
    else
    {
      opt.tcpm_prefixlen = 32;
    }
    // Key
    opt.tcpm_keylen = (uint32_t)std::min<size_t>(md5Key.size(), TCP_MD5SIG_MAXKEYLEN);
    memcpy(opt.tcpm_key, md5Key.data(), opt.tcpm_keylen);
    // Apply to this socket
    const bool configured = setsockopt(fd, SOL_TCP, TCP_MD5SIG, &opt, sizeof(opt)) == 0;
    if (!configured)
    {
      const int failure = errno;
      std::fprintf(stderr, "BGP TCP-MD5 socket configuration failed errno=%d\n", failure);
    }
    // Zeroize local copy of key buffer used for setsockopt stack struct
    memset(opt.tcpm_key, 0, sizeof(opt.tcpm_key));
    return configured;
  }
#else
  bool applyMD5ToSocket() { return true; }
#endif

  bool setMD5Password(const String& key)
  {
    md5Key = key;
    hasMD5 = (md5Key.size() > 0);
    md5ConfigurationFailed = applyMD5ToSocket() == false; // if socket and daddr are ready, apply immediately
    return md5ConfigurationFailed == false;
  }

  void setHopLimit(uint8_t ttl)
  {
    hopLimit = ttl;
    // addPeer() creates the socket before it supplies the provider-specific
    // hop limit. Apply it to that first socket as well as later recreations.
    if (fd >= 0 && hopLimit > 0)
    {
      int v = hopLimit;
      const int result = is6
          ? setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &v, sizeof(v))
          : setsockopt(fd, IPPROTO_IP, IP_TTL, &v, sizeof(v));
      if (result != 0)
      {
        const int failure = errno;
        std::fprintf(stderr, "BGP hop-limit socket configuration failed family=%s errno=%d\n",
                     is6 ? "ipv6" : "ipv4", failure);
      }
    }
  }

  void sendOpen(void)
  {
    wBuffer.need(128);

    uint32_t len = fillOpenMesage(wBuffer, bgpid, is6, localASN);
#if BASICS_DEBUG
    (void)printMessage(wBuffer.pTail() - len, len);
#else
    (void)len;
#endif

    Ring::queueSend(this);
    state = BGPState::opensent;
  }

  void sendKeepalive(void)
  {
    lastKeepaliveSentMs = sessionClockMs();

    wBuffer.need(19);
    fillKeepaliveMessage(wBuffer);
    Ring::queueSend(this);
  }

  void announcePrefix(const IPPrefix& prefix, const IPAddress& gateway, bool globally, uint32_t community = 0)
  {
    String& message = routes[prefix];
    message.clear();
    message.reserve(128);
    fillAnnouncePrefixMessage(message, prefix, gateway, globally, community);

    if (state == BGPState::established)
    {
#if BASICS_DEBUG
      (void)printMessage(message.data(), message.size());
#endif

      wBuffer.need(message.size());
      wBuffer.append(message);
      Ring::queueSend(this);
    }
  }

  void announceAnycastPrefix(const IPPrefix& prefix, const IPAddress& gateway)
  {
    announcePrefix(prefix, gateway, true, 0);
  }

  void announceLocalPrefix(const IPPrefix& prefix, const IPAddress& gateway)
  {
    announcePrefix(prefix, gateway, false, 0);
  }

  void withdrawPrefix(const IPPrefix& prefix)
  {
    routes.erase(prefix);

    if (state == BGPState::established)
    {
      wBuffer.need(128);

      uint32_t len = fillWithdrawPrefixMessage(wBuffer, prefix);
#if BASICS_DEBUG
      (void)printMessage(wBuffer.pTail() - len, len);
#else
      (void)len;
#endif
      Ring::queueSend(this);
    }
  }

  static bool openASNMatches(const uint8_t *open, size_t length, uint16_t expectedASN)
  {
    return open != nullptr && length >= 29 &&
        (expectedASN == 0 || (uint16_t(open[20]) << 8 | uint16_t(open[21])) == expectedASN);
  }

  // RFC 4271 section 4.1 bounds every BGP message to 19..4096 octets.  This
  // speaker never advertises the BGP Extended Message capability (RFC 8654),
  // so a peer may not send anything larger.
  static constexpr uint16_t messageHeaderLength = 19;
  static constexpr uint16_t maximumMessageLength = 4096;

  // RFC 4271 section 6 error (code, subcode) for the last frame this peer
  // rejected.  No NOTIFICATION is transmitted: the session is closed at once.
  uint8_t receiveErrorCode = 0;
  uint8_t receiveErrorSubcode = 0;

  bool failReceivedMessage(uint8_t code, uint8_t subcode, const char *reason, uint32_t value)
  {
    std::fprintf(stderr, "BGP message rejected: %s value=%u error=%u/%u\n", reason, value, unsigned(code), unsigned(subcode));
    receiveErrorCode = code;
    receiveErrorSubcode = subcode;
    // The byte stream is no longer synchronized; never parse any more of it.
    rBuffer.consume(rBuffer.outstandingBytes(), false);
    state = BGPState::failed;
    Ring::queueClose(this);
    return false;
  }

  bool handleMessage(void)
  {
    while (rBuffer.outstandingBytes() >= 18)
    {
      // messages are not aligned, so we can't make any assumptions

      const uint8_t *cursor = rBuffer.pHead();

      if (memcmp(cursor, marker, sizeof(marker)) != 0)
      {
        return failReceivedMessage(1, 1, "marker is not all ones (Connection Not Synchronized)", 0);
      }

      const uint16_t message_len = uint16_t(uint16_t(cursor[16]) << 8 | cursor[17]);

      if (message_len < messageHeaderLength || message_len > maximumMessageLength)
      {
        return failReceivedMessage(1, 2, "invalid length (Bad Message Length)", message_len);
      }

      if (rBuffer.outstandingBytes() < messageHeaderLength) return true;

      const uint8_t message_type = cursor[18];

      if (message_type < 1 || message_type > 5)
      {
        return failReceivedMessage(1, 3, "invalid type (Bad Message Type)", message_type);
      }

      if ((message_type == 1 && message_len < 29) ||
          (message_type == 2 && message_len < 23) ||
          (message_type == 3 && message_len < 21) ||
          (message_type == 4 && message_len != 19) ||
          (message_type == 5 && message_len < 23))
      {
        return failReceivedMessage(1, 2, "invalid length for type (Bad Message Length)", message_len);
      }

      if (rBuffer.outstandingBytes() < message_len)
      {
        // Ring::queueRecv only grows a completely full buffer.  The declared
        // length is bounded above, so guarantee the whole frame can arrive
        // rather than waiting forever on a frame that cannot fit.
        if (rBuffer.tentativeCapacity() < maximumMessageLength && rBuffer.reserve(maximumMessageLength) == false)
        {
          return failReceivedMessage(1, 2, "frame exceeds receive buffer (Bad Message Length)", message_len);
        }
        return true;
      }

      cursor = rBuffer.pHead();
#if BASICS_DEBUG
      (void)printMessage(cursor, message_len);
#endif
      // RFC 4271 section 6: any complete, well-formed message restarts the
      // hold timer (only KEEPALIVE and UPDATE are required to).
      lastReceivedMs = sessionClockMs();

      switch (message_type)
      {
        case 1: // Open
          {
            const uint16_t openedASN = uint16_t(uint16_t(cursor[20]) << 8 | cursor[21]);
            if (!openASNMatches(cursor, message_len, peerASN))
            {
              std::fprintf(stderr, "BGP OPEN rejected expected peer AS=%hu received AS=%hu\n", peerASN, openedASN);
              return failReceivedMessage(2, 2, "unexpected peer AS (Bad Peer AS)", openedASN);
            }
            // RFC 4271 section 4.2: hold time is 0 or at least 3 seconds;
            // the session uses the smaller of ours and the peer's.
            const uint16_t peerHoldTime = uint16_t(uint16_t(cursor[22]) << 8 | cursor[23]);
            if (peerHoldTime == 1 || peerHoldTime == 2)
            {
              return failReceivedMessage(2, 6, "hold time 1 or 2 seconds (Unacceptable Hold Time)", peerHoldTime);
            }
            negotiatedHoldTimeSeconds = std::min(peerHoldTime, localHoldTimeSeconds);
            sendKeepalive();
            state = BGPState::openconfirm;

            break;
          }
        case 2: // Update
          {
            if (const uint8_t subcode = updateFramingError(cursor, message_len); subcode != 0)
            {
              return failReceivedMessage(3, subcode, "malformed UPDATE framing (UPDATE Message Error)", message_len);
            }
            break;
          }
        case 3: // Notification
          {
            std::fprintf(stderr, "BGP NOTIFICATION received error=%u/%u\n", unsigned(cursor[19]), unsigned(cursor[20]));
            rBuffer.consume(rBuffer.outstandingBytes(), false);
            state = BGPState::failed;
            Ring::queueClose(this);
            return false;
          }
        case 4: // Keepalive
          {
            if (state == BGPState::openconfirm)
            {
              state = BGPState::established;
              reconnectFailures = 0;
              basics_log("BGP peer session established\n");
              pushRoutes();
            }
            // In established, a KEEPALIVE only restarts the hold timer (done
            // above). Our own KEEPALIVEs come from the session timer at a third
            // of the negotiated hold time; echoing would double the traffic.

            break;
          }
        case 5: // Route Refresh
        default:
          {
            // RFC 2918: we never advertise Route Refresh, so ignore it.
            break;
          }
      }

      rBuffer.consume(message_len, false);
    }
    return true;
  }

  void goIdle(void)
  {
    state = BGPState::idle;
  }

  BGPPeer()
  {
    rBuffer.reserve(maximumMessageLength);
    wBuffer.reserve(4_KB);
  }

  // Ensure MD5 is re-applied on socket recreation
  void configureSocket(void) override
  {
    TCPSocket::configureSocket();
    md5ConfigurationFailed = applyMD5ToSocket() == false;
    if (hopLimit > 0)
    {
      int v = hopLimit;
      const int result = is6
          ? setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &v, sizeof(v))
          : setsockopt(fd, IPPROTO_IP, IP_TTL, &v, sizeof(v));
      if (result != 0)
      {
        const int failure = errno;
        std::fprintf(stderr, "BGP hop-limit socket reconfiguration failed family=%s errno=%d\n",
                     is6 ? "ipv6" : "ipv4", failure);
      }
    }
  }
};

class BGPHub : public RingInterface {
private:

  bytell_hash_set<BGPPeer *> peers;
  bool shuttingDown = false;
  TimeoutPacket reconnectTimer = {};
  bool reconnectTimerQueued = false;
  bool reconnectTimerCancellationQueued = false;
  // One periodic tick drives every peer's RFC 4271 hold and keepalive timers.
  TimeoutPacket sessionTimer = {};
  bool sessionTimerQueued = false;
  bool sessionTimerCancellationQueued = false;

  bool timersQueued(void) const
  {
    return reconnectTimerQueued || sessionTimerQueued;
  }

  void armSessionTimer(void)
  {
    if (shuttingDown || sessionTimerQueued || peers.empty()) return;
    sessionTimer.clear();
    sessionTimer.originator = this;
    sessionTimer.setTimeoutMs(sessionTimerTickMs);
    sessionTimerQueued = true;
    sessionTimerCancellationQueued = false;
    RingDispatcher::installMultiplexee(this, this);
    Ring::queueTimeout(&sessionTimer);
  }

  // Connect only a socket that exists and carries its configured MD5 key;
  // otherwise leave the peer failed for the bounded reconnect owner.
  void connectOrRetry(BGPPeer *peer)
  {
    if (!peer->socketReadyToConnect())
    {
      if (peer->fd >= 0 && peer->isFixedFile == false)
      {
        ::close(peer->fd);
        peer->fd = -1;
      }
      peer->state = BGPState::failed;
      peer->awaitingReconnect = true;
      scheduleReconnect(peer);
      return;
    }
    peer->awaitingReconnect = false;
    Ring::installFDIntoFixedFileSlot(peer);
    if (!Ring::queueConnect(peer))
    {
      peer->state = BGPState::failed;
      peer->awaitingReconnect = true;
      scheduleReconnect(peer);
    }
  }

  void registerPeer(BGPPeer *peer)
  {
    peers.insert(peer);
    RingDispatcher::installMultiplexee(peer, this);
    armSessionTimer();
    connectOrRetry(peer);
  }

  void scheduleReconnect(BGPPeer *peer)
  {
    if (shuttingDown || reconnectTimerQueued)
    {
      return;
    }

    if (peer->reconnectFailures < 7)
    {
      peer->reconnectFailures += 1;
    }
    reconnectTimer.clear();
    reconnectTimer.originator = this;
    reconnectTimer.setTimeoutMs(reconnectDelayMs(peer->reconnectFailures));
    reconnectTimerQueued = true;
    reconnectTimerCancellationQueued = false;
    RingDispatcher::installMultiplexee(this, this);
    basics_log("BGP peer reconnect scheduled failures=%u delayMs=%u\n",
               unsigned(peer->reconnectFailures),
               unsigned(reconnectDelayMs(peer->reconnectFailures)));
    Ring::queueTimeout(&reconnectTimer);
  }

public:

  uint32_t ourBGPID;
  uint16_t ourASN = 35'870;

  constexpr static uint32_t sessionTimerTickMs = 1000;

  size_t peerCount(void) const
  {
    return peers.size();
  }

  // Applies each peer's session timers. Returns how many peers needed action.
  uint32_t serviceSessionTimers(int64_t nowMs)
  {
    uint32_t actions = 0;
    for (BGPPeer *peer : peers)
    {
      switch (peer->evaluateSessionTimers(nowMs))
      {
        case BGPSessionTimerAction::none:
          break;
        case BGPSessionTimerAction::sendKeepalive:
          peer->sendKeepalive();
          actions += 1;
          break;
        case BGPSessionTimerAction::holdTimerExpired:
          // closeHandler schedules the reconnect; pushRoutes re-announces
          // every retained prefix once the new session is established.
          peer->expireHoldTimer();
          actions += 1;
          break;
      }
    }
    return actions;
  }

  constexpr static uint32_t reconnectDelayMs(uint32_t failures)
  {
    constexpr uint32_t initialDelayMs = 1000;
    constexpr uint32_t maximumExponent = 6;
    const uint32_t exponent = failures > 0 ? std::min(failures - 1, maximumExponent) : 0;
    return initialDelayMs << exponent;
  }

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& srcAddress)
  {
    constexpr static uint16_t BGP_PORT = 179;

    BGPPeer *peer = new BGPPeer();
    peer->bgpid = ourBGPID;
    peer->peerASN = peerASN;
    peer->peerAddress = peerAddress;

    if (peerAddress.is6)
    {
      peer->is6 = true;
      peer->setIPVersion(AF_INET6);
      peer->setDaddr(peerAddress, BGP_PORT);
    }
    else
    {
      peer->is6 = false;
      peer->setIPVersion(AF_INET);
      peer->setDaddr(peerAddress, BGP_PORT);
    }

    peer->setSaddr(srcAddress);
    peer->setDatacenterCongestion();

    registerPeer(peer);
  }

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& srcAddress, const String& md5Password)
  {
    constexpr static uint16_t BGP_PORT = 179;

    BGPPeer *peer = new BGPPeer();
    peer->bgpid = ourBGPID;
    peer->peerASN = peerASN;
    peer->peerAddress = peerAddress;

    if (peerAddress.is6)
    {
      peer->is6 = true;
      peer->setIPVersion(AF_INET6);
      peer->setDaddr(peerAddress, BGP_PORT);
    }
    else
    {
      peer->is6 = false;
      peer->setIPVersion(AF_INET);
      peer->setDaddr(peerAddress, BGP_PORT);
    }

    peer->setSaddr(srcAddress);
    peer->setDatacenterCongestion();
    // A failed key leaves md5ConfigurationFailed set; registerPeer then
    // retries through the reconnect owner instead of connecting unsigned.
    (void)peer->setMD5Password(md5Password);

    registerPeer(peer);
  }

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& srcAddress, const String& md5Password, uint8_t hopLimit)
  {
    constexpr static uint16_t BGP_PORT = 179;

    BGPPeer *peer = new BGPPeer();
    peer->bgpid = ourBGPID;
    peer->peerASN = peerASN;
    peer->peerAddress = peerAddress;
    peer->localASN = ourASN;

    if (peerAddress.is6)
    {
      peer->is6 = true;
      peer->setIPVersion(AF_INET6);
      peer->setDaddr(peerAddress, BGP_PORT);
    }
    else
    {
      peer->is6 = false;
      peer->setIPVersion(AF_INET);
      peer->setDaddr(peerAddress, BGP_PORT);
    }

    peer->setSaddr(srcAddress);
    if (peer->fd < 0)
    {
      delete peer;
      return;
    }
    peer->setDatacenterCongestion();
    (void)peer->setMD5Password(md5Password);
    peer->setHopLimit(hopLimit);

    registerPeer(peer);
  }

  void withdrawPeer(const IPAddress& peerAddress)
  {
    for (auto it = peers.begin(); it != peers.end(); it++)
    {
      BGPPeer *peer = *it;

      if (peer->is6 == peerAddress.is6)
      {
        if (peer->daddrEqual(peerAddress))
        {
          peers.erase(it);
          peer->stopSessionTimers();
          if (peer->awaitingReconnect && !(peer->isFixedFile && peer->fslot > -1))
          {
            // Already closed and waiting for reconnect: no close completion
            // will arrive, and Ring::queueClose aborts on a released slot.
            if (peer->isFixedFile == false && peer->fd >= 0) ::close(peer->fd);
            RingDispatcher::eraseMultiplexee(peer);
            delete peer;
          }
          else
          {
            // closeHandler deletes a peer that is no longer registered.
            Ring::queueClose(peer);
          }
          break;
        }
      }
    }
  }

  void withdrawPrefix(const IPPrefix& prefix)
  {
    for (BGPPeer *peer : peers)
    {
      if (prefix.network.is6 == peer->is6)
      {
        peer->withdrawPrefix(prefix);
      }
    }
  }

  void announceAnycastPrefix(const IPPrefix& prefix, const IPAddress& gateway)
  {
    for (BGPPeer *peer : peers)
    {
      if (prefix.network.is6 == peer->is6)
      {
        peer->announceAnycastPrefix(prefix, gateway);
      }
    }
  }

  void announceLocalPrefix(const IPPrefix& prefix, const IPAddress& gateway)
  {
    for (BGPPeer *peer : peers)
    {
      if (prefix.network.is6 == peer->is6)
      {
        peer->announceLocalPrefix(prefix, gateway);
      }
    }
  }

  // Provider-driven community: announce a prefix with a specific 32-bit community
  void announceWithCommunity(const IPPrefix& prefix, const IPAddress& gateway, uint32_t community)
  {
    for (BGPPeer *peer : peers)
    {
      if (prefix.network.is6 == peer->is6)
      {
        peer->announcePrefix(prefix, gateway, false, community);
      }
    }
  }

  void connectHandler(void *socket, int result) override
  {
    BGPPeer *peer = static_cast<BGPPeer *>(socket);

    if (result == 0)
    {
      basics_log("BGP peer TCP connected\n");
      peer->startSessionTimers(BGPPeer::sessionClockMs());
      peer->sendOpen();
      Ring::queueRecv(peer);
    }
    else
    {
      peer->state = BGPState::failed;
      basics_log("BGP peer TCP connect failed result=%d\n", result);
      Ring::queueClose(peer);
    }
  }

  void recvHandler(void *socket, int result) override
  {
    BGPPeer *peer = static_cast<BGPPeer *>(socket);
    peer->pendingRecv = false;

    if (peers.contains(peer)) // otherwise being withdrawn
    {
      if (result > 0)
      {
        peer->rBuffer.advance(result);
        if (peer->handleMessage()) Ring::queueRecv(peer);
      }
      else if (result == 0)
      {
        peer->state = BGPState::failed;
        Ring::queueClose(peer);
      }
      else if (result != -9)
      {
        peer->state = BGPState::failed;
        Ring::queueClose(peer);
      }
    }
  }

  void sendHandler(void *socket, int result) override
  {
    BGPPeer *peer = static_cast<BGPPeer *>(socket);

    peer->pendingSend = false;
    peer->pendingSendBytes = 0;

    if (peers.contains(peer)) // otherwise being withdrawn
    {
      if (result > 0)
      {
        peer->wBuffer.consume(result, true);
        peer->wBuffer.noteSendCompleted();

        if (peer->wBuffer.outstandingBytes() > 0)
        {
          Ring::queueSend(peer);
        }
      }
      else if (result != -9)
      {
        peer->wBuffer.noteSendCompleted();
        peer->state = BGPState::failed;
        Ring::queueClose(peer);
      }
      else
      {
        peer->wBuffer.noteSendCompleted();
      }
    }
    else
    {
      peer->wBuffer.noteSendCompleted();
    }
  }

  virtual void hasShutdownBGP(void) = 0;

  // Update MD5 key on all peers (used for key rotation)
  void updateAllPeersMD5(const String& key)
  {
    for (BGPPeer *peer : peers)
    {
      peer->setMD5Password(key);
    }
  }

  void closeHandler(void *socket) override
  {
    BGPPeer *peer = static_cast<BGPPeer *>(socket);

    if (peers.contains(peer)) // otherwise being withdrawn
    {
      if (shuttingDown)
      {
        peers.erase(peer);
        RingDispatcher::eraseMultiplexee(peer);
        delete peer;
        if (peers.empty() && !timersQueued())
        {
          hasShutdownBGP();
        }
      }
      else
      {
        peer->stopSessionTimers();
        peer->state = BGPState::failed;
        peer->awaitingReconnect = true;
        scheduleReconnect(peer);
      }
    }
    else
    {
      RingDispatcher::eraseMultiplexee(peer);
      delete peer;
    }
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override
  {
    if (packet == &sessionTimer)
    {
      sessionTimerQueued = false;
      sessionTimerCancellationQueued = false;
      if (!timersQueued()) RingDispatcher::eraseMultiplexee(this);
      if (result == -ECANCELED || shuttingDown)
      {
        if (shuttingDown && peers.empty() && !timersQueued()) hasShutdownBGP();
        return;
      }
      (void)serviceSessionTimers(BGPPeer::sessionClockMs());
      armSessionTimer();
      return;
    }

    if (packet != &reconnectTimer)
    {
      return;
    }

    reconnectTimerQueued = false;
    reconnectTimerCancellationQueued = false;
    if (!timersQueued()) RingDispatcher::eraseMultiplexee(this);
    if (result == -ECANCELED || shuttingDown)
    {
      if (shuttingDown && peers.empty() && !timersQueued()) hasShutdownBGP();
      return;
    }

    for (BGPPeer *peer : peers)
    {
      // A failed peer whose close is still in flight is reconnected after its
      // close completion schedules the retry; its socket is not ours yet.
      if (peer->state == BGPState::failed && peer->awaitingReconnect)
      {
        basics_log("BGP peer reconnect attempt failures=%u\n", unsigned(peer->reconnectFailures));
        // The closed TCP session may have left a partial frame or unsent data.
        peer->clearSessionBuffers();
        peer->recreateSocket();
        // Socket recreation can fail, and so can re-applying the MD5 key to
        // the new socket. No close CQE exists in either case, so re-arm the
        // existing bounded reconnect owner instead of submitting fd=-1 or
        // connecting without authentication.
        connectOrRetry(peer);
      }
    }
    armSessionTimer();
  }

  void shutdown(void)
  {
    shuttingDown = true;

    if (reconnectTimerQueued && !reconnectTimerCancellationQueued)
    {
      reconnectTimerCancellationQueued = true;
      Ring::queueCancelTimeout(&reconnectTimer);
    }

    if (sessionTimerQueued && !sessionTimerCancellationQueued)
    {
      sessionTimerCancellationQueued = true;
      Ring::queueCancelTimeout(&sessionTimer);
    }

    for (BGPPeer *peer : peers)
    {
      if (peer->fslot > -1)
      {
        Ring::queueClose(peer);
        peer->state = BGPState::failed;
      }
    }
  }
};
