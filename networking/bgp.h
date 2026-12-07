#pragma once

#include <array>
#include <cstring>
#ifdef __linux__
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>
#endif

class IPAddress;

enum class BGPState : uint8_t {

  idle = 0,
  opensent,
  openconfirm,
  established,
  failed
};

constexpr static uint16_t BGP_AFI_IPV6 = 2;
constexpr static uint8_t BGP_SAFI_UNICAST = 1;
constexpr static uint32_t BGP_IPV6_UNICAST_IMPORT_MAX_NLRI = 128;
// CONNECT-IP forwards the connector's inner packet once before delivery.
constexpr static uint8_t BGP_PRIVATE_MASQUE_HOP_LIMIT = 2;
constexpr static uint8_t BGP_ROUTED_IPV6_HOP_LIMIT = 64;

enum class BGPPrivateDeviceBinding : uint8_t { interface, routedAddress };
#ifdef __linux__
static inline bool bgpConfigurePrivateMasqueHopLimit(int fd, int hopLimit = BGP_PRIVATE_MASQUE_HOP_LIMIT)
{
  return fd >= 0 && setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hopLimit, sizeof(hopLimit)) == 0;
}
#endif

// This is a pure desired-state transition.  The owner of a BGP session uses
// it to make announcement and withdrawal reconciliation idempotent without
// letting a control-plane projection send on a socket itself.
enum class BGPIPv6UnicastAdvertisementAction : uint8_t { none = 0, announce, withdraw };

static inline bool bgpIPv6UnicastAdvertisementActionValid(BGPIPv6UnicastAdvertisementAction action)
{
  return action == BGPIPv6UnicastAdvertisementAction::none ||
      action == BGPIPv6UnicastAdvertisementAction::announce ||
      action == BGPIPv6UnicastAdvertisementAction::withdraw;
}

static inline BGPIPv6UnicastAdvertisementAction bgpIPv6UnicastAdvertisementTransition(
    bool currentlyAdvertised, bool shouldAdvertise)
{
  if (currentlyAdvertised == shouldAdvertise) return BGPIPv6UnicastAdvertisementAction::none;
  return shouldAdvertise ? BGPIPv6UnicastAdvertisementAction::announce :
      BGPIPv6UnicastAdvertisementAction::withdraw;
}

struct BGPIPv6UnicastImport {
  std::array<uint8_t, 16> prefix = {};
  std::array<uint8_t, 16> nextHop = {};
  uint8_t cidr = 0;
  bool withdrawn = false;
};

using BGPIPv6UnicastImportObserver = void (*)(void *, const BGPIPv6UnicastImport&);
// State changes are emitted by the hub, rather than inferred by an owner from
// socket lifetime.  A route imported from a session must disappear as soon as
// that session stops being established.
using BGPSessionStateObserver = void (*)(void *, const IPAddress&, bool established);

static inline bool bgpIPv6UnicastNextHopValid(const uint8_t *nextHop)
{
  if (nextHop == nullptr || nextHop[0] == 0xff || (nextHop[0] == 0xfe && (nextHop[1] & 0xc0u) == 0x80u)) return false;
  uint8_t aggregate = 0;
  for (uint32_t index = 0; index < 16; ++index) aggregate |= nextHop[index];
  return aggregate != 0;
}

static inline bool bgpDecodeCanonicalIPv6NLRI(const uint8_t *&cursor, const uint8_t *tail,
                                              BGPIPv6UnicastImport& imported)
{
  if (cursor == tail) return false;
  imported.cidr = *cursor++;
  if (imported.cidr > 128) return false;
  const uint8_t bytes = uint8_t((imported.cidr + 7) / 8);
  if (size_t(tail - cursor) < bytes) return false;
  imported.prefix = {};
  if (bytes != 0) std::memcpy(imported.prefix.data(), cursor, bytes);
  if ((imported.cidr & 7u) != 0 && (imported.prefix[bytes - 1] & uint8_t((1u << (8u - (imported.cidr & 7u))) - 1u)) != 0) return false;
  cursor += bytes;
  return true;
}

// Parses only MP_REACH_NLRI and MP_UNREACH_NLRI IPv6-unicast attributes from
// one BGP UPDATE body. It is deliberately observer-only: no kernel route or
// peer state is changed. Results are emitted only after the entire UPDATE is
// structurally valid, preventing partial imports from malformed messages.
static inline bool bgpObserveIPv6UnicastUpdate(const uint8_t *body, size_t length,
                                               BGPIPv6UnicastImportObserver observer, void *context)
{
  if (body == nullptr || observer == nullptr || length < 4) return false;
  const uint8_t *cursor = body, *tail = body + length;
  auto read16 = [&](uint16_t& value) -> bool {
    if (size_t(tail - cursor) < 2) return false;
    value = uint16_t(cursor[0]) << 8 | uint16_t(cursor[1]); cursor += 2; return true;
  };
  uint16_t withdrawnLength = 0, attributesLength = 0;
  if (!read16(withdrawnLength) || size_t(tail - cursor) < withdrawnLength) return false;
  // IPv6-only import sessions must not silently skip legacy IPv4 NLRI. A
  // nonempty section would otherwise invalidate the whole-UPDATE fence.
  if (withdrawnLength != 0) return false;
  cursor += withdrawnLength; // legacy IPv4 withdrawn NLRI
  if (!read16(attributesLength) || size_t(tail - cursor) < attributesLength) return false;
  const uint8_t *attributesTail = cursor + attributesLength;
  std::array<BGPIPv6UnicastImport, BGP_IPV6_UNICAST_IMPORT_MAX_NLRI> imports = {};
  uint32_t count = 0;
  auto append = [&](const BGPIPv6UnicastImport& imported) -> bool {
    if (count >= imports.size()) return false;
    imports[count++] = imported; return true;
  };
  while (cursor < attributesTail)
  {
    if (size_t(attributesTail - cursor) < 3) return false;
    const uint8_t flags = *cursor++, type = *cursor++;
    uint16_t attributeLength = *cursor++;
    if (flags & 0x10u) { if (size_t(attributesTail - cursor) < 1) return false; attributeLength = uint16_t(attributeLength) << 8 | *cursor++; }
    if (size_t(attributesTail - cursor) < attributeLength) return false;
    const uint8_t *attributeTail = cursor + attributeLength;
    if (type == 14 || type == 15)
    {
      if (size_t(attributeTail - cursor) < 3) return false;
      const uint16_t afi = uint16_t(cursor[0]) << 8 | uint16_t(cursor[1]); cursor += 2;
      const uint8_t safi = *cursor++;
      if (afi == BGP_AFI_IPV6 && safi == BGP_SAFI_UNICAST)
      {
        BGPIPv6UnicastImport imported = {}; imported.withdrawn = type == 15;
        if (type == 14)
        {
          if (cursor == attributeTail) return false;
          const uint8_t nextHopLength = *cursor++;
          if ((nextHopLength != 16 && nextHopLength != 32) || size_t(attributeTail - cursor) < size_t(nextHopLength) + 1) return false;
          std::memcpy(imported.nextHop.data(), cursor, imported.nextHop.size());
          if (!bgpIPv6UnicastNextHopValid(imported.nextHop.data())) return false;
          cursor += nextHopLength;
          if (*cursor++ != 0) return false;
        }
        while (cursor < attributeTail) { BGPIPv6UnicastImport next = imported; if (!bgpDecodeCanonicalIPv6NLRI(cursor, attributeTail, next) || !append(next)) return false; }
      }
    }
    cursor = attributeTail;
  }
  // The legacy IPv4 NLRI tail follows the attribute block. Reject it rather
  // than accepting a partially validated UPDATE on an IPv6 import session.
  if (attributesTail != tail) return false;
  for (uint32_t index = 0; index < count; ++index) observer(context, imports[index]);
  return true;
}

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

class BGPPrivateListener;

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
    wBuffer.append(reverseByteOrder(uint16_t(180))); // hold time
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
      wBuffer.append(uint8_t(prefix.cidr));
      wBuffer.append(prefix.network.v6, nBytesForCIDR(prefix.cidr));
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

  int64_t lastTime = 0;
  int64_t firstTime = 0;

public:

  uint32_t bgpid;
  uint16_t peerASN = 0;
  uint16_t localASN = 35'870;
  IPAddress peerAddress = {};
  BGPState state = BGPState::idle;
  uint32_t reconnectFailures = 0;
  bool is6;
  uint8_t hopLimit {0}; // 0 = use system default
  // Imports remain disabled unless the explicit peer owner supplies an
  // observer. Provider BGP sessions therefore preserve their advertise-only
  // behavior by default.
  BGPIPv6UnicastImportObserver ipv6UnicastImportObserver = nullptr;
  void *ipv6UnicastImportContext = nullptr;
  BGPSessionStateObserver sessionStateObserver = nullptr;
  void *sessionStateContext = nullptr;

  // Private cross-cluster peers live in the MASQUE gateway's network
  // namespace.  Retaining that namespace descriptor makes reconnects create
  // their sockets in the same namespace instead of silently falling back to
  // host routing.  Provider peers leave this unset and preserve the historic
  // path.
  int transportNetworkNamespaceFD = -1;
  String transportInterface = {};
  IPAddress transportSourceAddress = {};
  bool strictPrivateTransport = false;
  BGPPrivateDeviceBinding deviceBinding = BGPPrivateDeviceBinding::interface;
  // A peer accepted by a private listener is never eligible for the active
  // reconnect path.  Its listener owns admission and re-arms accept after the
  // child has fully closed.
  BGPPrivateListener *passiveOwner = nullptr;

  bool configurePrivateTransport(int networkNamespaceFD, const String& interface,
                                 const IPAddress& sourceAddress,
                                 BGPPrivateDeviceBinding binding = BGPPrivateDeviceBinding::interface)
  {
#ifdef __linux__
    if (networkNamespaceFD < 0 || interface.size() == 0 || interface.size() >= IFNAMSIZ ||
        !sourceAddress.is6 || sourceAddress.isNull()) return false;
    const int retained = ::fcntl(networkNamespaceFD, F_DUPFD_CLOEXEC, 3);
    if (retained < 0) return false;
    if (transportNetworkNamespaceFD >= 0) ::close(transportNetworkNamespaceFD);
    transportNetworkNamespaceFD = retained;
    transportInterface.assign(interface);
    transportSourceAddress = sourceAddress;
    deviceBinding = binding;
    strictPrivateTransport = true;
    return true;
#else
    (void)networkNamespaceFD; (void)interface; (void)sourceAddress; (void)binding;
    return false;
#endif
  }

  void setIPv6UnicastImportObserver(BGPIPv6UnicastImportObserver observer, void *context)
  {
    ipv6UnicastImportObserver = observer;
    ipv6UnicastImportContext = context;
  }

  void setSessionStateObserver(BGPSessionStateObserver observer, void *context)
  { sessionStateObserver = observer; sessionStateContext = context; }
  void notifySessionState(bool established)
  { if (sessionStateObserver) sessionStateObserver(sessionStateContext, peerAddress, established); }

  void clearSessionBuffers(void)
  {
    receiveErrorCode = 0;
    receiveErrorSubcode = 0;
    rBuffer.clear();
    wBuffer.clear();
  }

  void adoptAcceptedPrivateSocket(
      int acceptedSlot, uint32_t localBGPID, uint16_t expectedPeerASN, uint16_t selectedLocalASN,
      const IPAddress& localAddress, const IPAddress& expectedPeerAddress,
      BGPIPv6UnicastImportObserver importObserver, void *importContext,
      BGPSessionStateObserver stateObserver, void *stateContext,
      BGPPrivateListener *owner)
  {
    domain = AF_INET6;
    type = SOCK_STREAM;
    protocol = IPPROTO_TCP;
    bgpid = localBGPID;
    peerASN = expectedPeerASN;
    localASN = selectedLocalASN;
    peerAddress = expectedPeerAddress;
    is6 = true;
    setSaddr(localAddress, 179);
    setDaddr(expectedPeerAddress, 179);
    fslot = acceptedSlot;
    isFixedFile = true;
    passiveOwner = owner;
    setIPv6UnicastImportObserver(importObserver, importContext);
    setSessionStateObserver(stateObserver, stateContext);
  }

  // TCP-MD5 authentication (RFC 2385) support
  String md5Key; // stored in-memory only; do not log
  bool hasMD5 = false;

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
#ifdef __linux__
    if (strictPrivateTransport && (key.empty() || key.size() > TCP_MD5SIG_MAXKEYLEN)) return false;
#endif
    md5Key = key;
    hasMD5 = (md5Key.size() > 0);
    return applyMD5ToSocket(); // if socket and daddr are ready, apply immediately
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
    int64_t timeNow = Time::now<TimeResolution::sec>();

    if (firstTime == 0)
    {
      firstTime = timeNow;
      lastTime = timeNow;
    }

    lastTime = timeNow;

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
    notifySessionState(false);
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

            if (ipv6UnicastImportObserver != nullptr)
            {
              // The observer sees only a wholly valid MP IPv6-unicast
              // UPDATE and cannot install routes through this parser path.
              (void)bgpObserveIPv6UnicastUpdate(cursor + messageHeaderLength, message_len - messageHeaderLength,
                                                 ipv6UnicastImportObserver, ipv6UnicastImportContext);
            }
            break;
          }
        case 3: // Notification
          {
            std::fprintf(stderr, "BGP NOTIFICATION received error=%u/%u\n", unsigned(cursor[19]), unsigned(cursor[20]));
            rBuffer.consume(rBuffer.outstandingBytes(), false);
            state = BGPState::failed;
            notifySessionState(false);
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
              notifySessionState(true);
              pushRoutes();
            }
            else
            {
              // something is screwed up with our timer but if we send keepalives when we get one we should be good and never expire
              sendKeepalive();
            }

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

  ~BGPPeer()
  {
#ifdef __linux__
    if (transportNetworkNamespaceFD >= 0) ::close(transportNetworkNamespaceFD);
#endif
    transportNetworkNamespaceFD = -1;
  }

  void createSocket(void) override
  {
#ifdef __linux__
    if (strictPrivateTransport)
    {
      const int callerNamespace = ::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
      if (callerNamespace < 0 || transportNetworkNamespaceFD < 0 ||
          ::setns(transportNetworkNamespaceFD, CLONE_NEWNET) != 0)
      {
        const int failure = errno;
        if (callerNamespace >= 0) ::close(callerNamespace);
        fd = -1;
        std::fprintf(stderr, "private BGP socket namespace entry failed namespaceFD=%d errno=%d\n",
                     transportNetworkNamespaceFD, failure);
        return;
      }
      TCPSocket::createSocket();
      const bool restored = ::setns(callerNamespace, CLONE_NEWNET) == 0;
      ::close(callerNamespace);
      // Continuing the Neuron event loop in a container namespace could
      // route unrelated control traffic through the tunnel.  Fail hard if
      // the kernel cannot restore the caller namespace.
      if (!restored) std::abort();
      return;
    }
#endif
    TCPSocket::createSocket();
  }

  // Ensure MD5 is re-applied on socket recreation
  void configureSocket(void) override
  {
    TCPSocket::configureSocket();
    if (strictPrivateTransport)
    {
#ifdef __linux__
      const bool deviceReady = fd >= 0 && (deviceBinding == BGPPrivateDeviceBinding::routedAddress ||
          ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
                       transportInterface.c_str(), socklen_t(transportInterface.size() + 1)) == 0);
      sockaddr_in6 source = {};
      source.sin6_family = AF_INET6;
      std::memcpy(&source.sin6_addr, transportSourceAddress.v6, sizeof(source.sin6_addr));
      const bool sourceBound = deviceReady &&
          ::bind(fd, reinterpret_cast<const sockaddr *>(&source), sizeof(source)) == 0;
      if (!sourceBound)
      {
        const int failure = errno;
        if (fd >= 0) ::close(fd);
        fd = -1;
        std::fprintf(stderr,
                     "private BGP socket tunnel bind failed interface=%s errno=%d\n",
                     transportInterface.c_str(), failure);
        return;
      }
#else
      if (fd >= 0) ::close(fd);
      fd = -1;
      return;
#endif
    }
    if (!applyMD5ToSocket() && strictPrivateTransport)
    {
      if (fd >= 0) ::close(fd);
      fd = -1;
      return;
    }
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

// The private cross-cluster listener is deliberately separate from BGPPeer.
// TCP-MD5 authenticates the SYN, so it must be configured on the listening
// socket before bind/listen; applying it only to an accepted child is too late.
class BGPPrivateListener final : public TCPSocket {
public:
  int transportNetworkNamespaceFD = -1;
  String transportInterface = {};
  uint8_t hopLimit = BGP_PRIVATE_MASQUE_HOP_LIMIT;
  BGPPrivateDeviceBinding deviceBinding = BGPPrivateDeviceBinding::interface;
  IPAddress localAddress = {};
  IPAddress peerAddress = {};
  uint16_t peerASN = 0;
  uint16_t localASN = 35'870;
  uint32_t localBGPID = 0;
  String md5Key = {};
  BGPIPv6UnicastImportObserver ipv6UnicastImportObserver = nullptr;
  void *ipv6UnicastImportContext = nullptr;
  BGPSessionStateObserver sessionStateObserver = nullptr;
  void *sessionStateContext = nullptr;
  bytell_hash_map<IPPrefix, IPAddress> localPrefixes = {};
  BGPPeer *acceptedPeer = nullptr;
  bool acceptPending = false;
  bool closing = false;

private:
  bool transportConfigured = false;

  void createSocket(void) override
  {
#ifdef __linux__
    transportConfigured = false;
    const int callerNamespace = ::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (callerNamespace < 0 || transportNetworkNamespaceFD < 0 ||
        ::setns(transportNetworkNamespaceFD, CLONE_NEWNET) != 0)
    {
      if (callerNamespace >= 0) ::close(callerNamespace);
      fd = -1;
      return;
    }
    TCPSocket::createSocket();
    const bool restored = ::setns(callerNamespace, CLONE_NEWNET) == 0;
    ::close(callerNamespace);
    // Continuing the event loop in the gateway namespace could redirect
    // unrelated control traffic.  Restoration failure is unrecoverable.
    if (!restored) std::abort();
#else
    fd = -1;
#endif
  }

  void configureSocket(void) override
  {
    TCPSocket::configureSocket();
#ifdef __linux__
    if (fd < 0 || transportInterface.size() == 0 ||
        transportInterface.size() >= IFNAMSIZ || !peerAddress.is6 ||
        peerAddress.isNull() || md5Key.size() == 0 ||
        md5Key.size() > TCP_MD5SIG_MAXKEYLEN)
    {
      if (fd >= 0) ::close(fd);
      fd = -1;
      return;
    }

    const int ipv6Only = 1;
    bool configured =
        bgpConfigurePrivateMasqueHopLimit(fd, hopLimit) &&
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
                     &ipv6Only, sizeof(ipv6Only)) == 0 &&
        (deviceBinding == BGPPrivateDeviceBinding::routedAddress ||
         ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, transportInterface.c_str(),
                      socklen_t(transportInterface.size() + 1)) == 0);

    struct tcp_md5sig option = {};
    auto *peer = reinterpret_cast<struct sockaddr_in6 *>(&option.tcpm_addr);
    peer->sin6_family = AF_INET6;
    std::memcpy(&peer->sin6_addr, peerAddress.v6, sizeof(peer->sin6_addr));
    option.tcpm_prefixlen = 128;
    option.tcpm_keylen = uint32_t(md5Key.size());
    std::memcpy(option.tcpm_key, md5Key.data(), option.tcpm_keylen);
    configured = configured &&
        ::setsockopt(fd, SOL_TCP, TCP_MD5SIG, &option, sizeof(option)) == 0;
    std::memset(option.tcpm_key, 0, sizeof(option.tcpm_key));
    if (!configured)
    {
      const int failure = errno;
      ::close(fd);
      fd = -1;
      std::fprintf(stderr,
                   "private BGP listener tunnel/authentication configuration failed interface=%s errno=%d\n",
                   transportInterface.c_str(), failure);
      return;
    }
    transportConfigured = true;
#else
    if (fd >= 0) ::close(fd);
    fd = -1;
#endif
  }

public:
  bool start(int networkNamespaceFD, const String& interface,
             const IPAddress& local, const IPAddress& peer,
             const String& password)
  {
#ifdef __linux__
    constexpr static uint16_t BGP_PORT = 179;
    if (networkNamespaceFD < 0 || interface.size() == 0 ||
        interface.size() >= IFNAMSIZ || !local.is6 || !peer.is6 ||
        local.isNull() || peer.isNull() || local.equals(peer) ||
        password.size() == 0 || password.size() > TCP_MD5SIG_MAXKEYLEN)
      return false;
    const int retained = ::fcntl(networkNamespaceFD, F_DUPFD_CLOEXEC, 3);
    if (retained < 0) return false;
    transportNetworkNamespaceFD = retained;
    transportInterface.assign(interface);
    localAddress = local;
    peerAddress = peer;
    md5Key = password;
    domain = AF_INET6;
    type = SOCK_STREAM;
    protocol = IPPROTO_TCP;
    createSocket();
    if (fd < 0 || !transportConfigured) return false;
    setSaddr(localAddress, BGP_PORT);
    setDaddr(peerAddress, BGP_PORT);
    setDatacenterCongestion();
    if (::bind(fd, saddr<struct sockaddr>(), saddrLen) != 0 ||
        ::listen(fd, SOMAXCONN) != 0)
    {
      const int failure = errno;
      ::close(fd);
      fd = -1;
      std::fprintf(stderr,
                   "private BGP listener bind/listen failed interface=%s errno=%d\n",
                   transportInterface.c_str(), failure);
      return false;
    }
    return true;
#else
    (void)networkNamespaceFD; (void)interface; (void)local; (void)peer;
    (void)password;
    return false;
#endif
  }

  bool accepts(const struct sockaddr_storage& remote, socklen_t length) const
  {
    if (length < sizeof(struct sockaddr_in6) || remote.ss_family != AF_INET6)
      return false;
    const auto *address = reinterpret_cast<const struct sockaddr_in6 *>(&remote);
    return std::memcmp(&address->sin6_addr, peerAddress.v6,
                       sizeof(address->sin6_addr)) == 0;
  }

  void rememberLocalPrefix(const IPPrefix& prefix, const IPAddress& gateway)
  { localPrefixes.insert_or_assign(prefix, gateway); }

  void forgetPrefix(const IPPrefix& prefix) { localPrefixes.erase(prefix); }

  ~BGPPrivateListener()
  {
#ifdef __linux__
    if (transportNetworkNamespaceFD >= 0) ::close(transportNetworkNamespaceFD);
#endif
    transportNetworkNamespaceFD = -1;
    if (md5Key.size() != 0) std::memset(md5Key.data(), 0, md5Key.size());
  }
};

class BGPHub : public RingInterface {
private:

  bytell_hash_set<BGPPeer *> peers;
  bytell_hash_set<BGPPrivateListener *> privateListeners;
  bytell_hash_set<BGPPrivateListener *> retiringPrivateListeners;
  bool shuttingDown = false;
  TimeoutPacket reconnectTimer = {};
  bool reconnectTimerQueued = false;
  bool reconnectTimerCancellationQueued = false;

  void queuePrivateAccept(BGPPrivateListener *listener)
  {
    if (listener == nullptr || listener->closing || listener->acceptPending ||
        listener->acceptedPeer != nullptr || !privateListeners.contains(listener) ||
        Ring::socketIsClosing(listener)) return;
    listener->acceptPending = true;
    Ring::queueAccept(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
  }

  void retirePrivateListener(BGPPrivateListener *listener)
  {
    if (listener == nullptr || !privateListeners.contains(listener)) return;
    listener->closing = true;
    privateListeners.erase(listener);
    retiringPrivateListeners.insert(listener);
    if (listener->acceptedPeer != nullptr)
    {
      BGPPeer *peer = listener->acceptedPeer;
      listener->acceptedPeer = nullptr;
      peer->passiveOwner = nullptr;
      if (peers.contains(peer)) peers.erase(peer);
      peer->notifySessionState(false);
      if (!Ring::socketIsClosing(peer)) Ring::queueClose(peer);
    }
    if (!Ring::socketIsClosing(listener)) Ring::queueClose(listener);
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

    peers.insert(peer);

    RingDispatcher::installMultiplexee(peer, this);
    Ring::installFDIntoFixedFileSlot(peer);
    Ring::queueConnect(peer);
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
    peer->setMD5Password(md5Password);

    peers.insert(peer);

    RingDispatcher::installMultiplexee(peer, this);
    Ring::installFDIntoFixedFileSlot(peer);
    Ring::queueConnect(peer);
  }

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& srcAddress, const String& md5Password, uint8_t hopLimit)
  {
    addPeer(peerASN, peerAddress, srcAddress, md5Password, hopLimit, nullptr, nullptr, nullptr, nullptr);
  }

  // Cross-cluster owners must explicitly opt into UPDATE observation. The
  // established provider overload above deliberately remains advertise-only.
  bool addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& srcAddress, const String& md5Password, uint8_t hopLimit,
               BGPIPv6UnicastImportObserver importObserver, void *importContext,
               BGPSessionStateObserver stateObserver = nullptr, void *stateContext = nullptr,
               int networkNamespaceFD = -1, const String *boundInterface = nullptr,
               BGPPrivateDeviceBinding binding = BGPPrivateDeviceBinding::interface)
  {
    constexpr static uint16_t BGP_PORT = 179;

    BGPPeer *peer = new BGPPeer();
    peer->bgpid = ourBGPID;
    peer->peerASN = peerASN;
    peer->peerAddress = peerAddress;

    peer->localASN = ourASN;
    const bool strictPrivateTransport = networkNamespaceFD >= 0 || boundInterface != nullptr ||
        binding == BGPPrivateDeviceBinding::routedAddress;
    if (strictPrivateTransport &&
        (networkNamespaceFD < 0 || boundInterface == nullptr ||
         !peer->configurePrivateTransport(networkNamespaceFD, *boundInterface, srcAddress, binding)))
    {
      delete peer;
      return false;
    }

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

    if (!strictPrivateTransport) peer->setSaddr(srcAddress);
    if (peer->fd < 0)
    {
      delete peer;
      return false;
    }
    peer->setDatacenterCongestion();
    if (!peer->setMD5Password(md5Password) && strictPrivateTransport)
    {
      if (peer->fd >= 0) ::close(peer->fd);
      peer->fd = -1;
      delete peer;
      return false;
    }
    peer->setHopLimit(hopLimit);
    peer->setIPv6UnicastImportObserver(importObserver, importContext);
    peer->setSessionStateObserver(stateObserver, stateContext);

    peers.insert(peer);

    RingDispatcher::installMultiplexee(peer, this);
    Ring::installFDIntoFixedFileSlot(peer);
    Ring::queueConnect(peer);
    return true;
  }

  // The MASQUE listener side owns the passive TCP/179 half of the private BGP
  // session.  It binds only the exact inside address in the exact gateway
  // namespace/TUN and authenticates the remote inside address at the SYN.
  bool listenPrivatePeer(
      uint16_t peerASN, const IPAddress& peerAddress,
      const IPAddress& localAddress, const String& md5Password,
      BGPIPv6UnicastImportObserver importObserver, void *importContext,
      BGPSessionStateObserver stateObserver, void *stateContext,
      int networkNamespaceFD, const String& boundInterface,
      uint8_t hopLimit = BGP_PRIVATE_MASQUE_HOP_LIMIT,
      BGPPrivateDeviceBinding binding = BGPPrivateDeviceBinding::interface)
  {
    if (!peerAddress.is6 || !localAddress.is6 || peerASN == 0 ||
        networkNamespaceFD < 0 || boundInterface.size() == 0) return false;
    for (BGPPrivateListener *existing : privateListeners)
      if (existing->peerAddress.equals(peerAddress)) return false;
    for (BGPPeer *existing : peers)
      if (existing->peerAddress.equals(peerAddress)) return false;

    BGPPrivateListener *listener = new BGPPrivateListener();
    listener->hopLimit = hopLimit;
    listener->deviceBinding = binding;
    listener->peerASN = peerASN;
    listener->localBGPID = ourBGPID;
    listener->localASN = ourASN;
    listener->ipv6UnicastImportObserver = importObserver;
    listener->ipv6UnicastImportContext = importContext;
    listener->sessionStateObserver = stateObserver;
    listener->sessionStateContext = stateContext;
    if (!listener->start(networkNamespaceFD, boundInterface, localAddress,
                         peerAddress, md5Password))
    {
      delete listener;
      return false;
    }

    privateListeners.insert(listener);
    RingDispatcher::installMultiplexee(listener, this);
    Ring::installFDIntoFixedFileSlot(listener);
    queuePrivateAccept(listener);
    return true;
  }

  void withdrawPeer(const IPAddress& peerAddress)
  {
    for (auto it = privateListeners.begin(); it != privateListeners.end(); ++it)
    {
      BGPPrivateListener *listener = *it;
      if (listener->peerAddress.equals(peerAddress))
      {
        retirePrivateListener(listener);
        break;
      }
    }
    for (auto it = peers.begin(); it != peers.end(); it++)
    {
      BGPPeer *peer = *it;

      if (peer->is6 == peerAddress.is6)
      {
        if (peer->daddrEqual(peerAddress))
        {
          peers.erase(it);
          Ring::queueClose(peer);
          break;
        }
      }
    }
  }

  void withdrawPrefix(const IPPrefix& prefix)
  {
    for (BGPPrivateListener *listener : privateListeners)
      listener->forgetPrefix(prefix);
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
    for (BGPPrivateListener *listener : privateListeners)
      if (prefix.network.is6) listener->rememberLocalPrefix(prefix, gateway);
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

  void acceptHandler(void *socket, int fslot) override
  {
    BGPPrivateListener *listener = nullptr;
    for (BGPPrivateListener *candidate : privateListeners)
    {
      if (static_cast<void *>(candidate) == socket) { listener = candidate; break; }
    }
    if (listener == nullptr)
    {
      // A close/withdraw can retire the listener while an accept completion is
      // already in flight.  Such a child belongs to no current authority.
      if (fslot >= 0) Ring::queueCloseRaw(fslot);
      return;
    }

    listener->acceptPending = false;
    if (fslot < 0)
    {
      queuePrivateAccept(listener);
      return;
    }

    struct sockaddr_storage remote = {};
    socklen_t remoteLength = 0;
    const bool exactPeer = Ring::takeAcceptedPeerAddress(
        fslot, remote, remoteLength) && listener->accepts(remote, remoteLength);
    if (!exactPeer || listener->closing || listener->acceptedPeer != nullptr)
    {
      Ring::queueCloseRaw(fslot);
      queuePrivateAccept(listener);
      return;
    }

    BGPPeer *peer = new BGPPeer();
    peer->adoptAcceptedPrivateSocket(
        fslot, listener->localBGPID, listener->peerASN, listener->localASN,
        listener->localAddress, listener->peerAddress,
        listener->ipv6UnicastImportObserver,
        listener->ipv6UnicastImportContext,
        listener->sessionStateObserver, listener->sessionStateContext,
        listener);
    listener->acceptedPeer = peer;
    peers.insert(peer);
    RingDispatcher::installMultiplexee(peer, this);
    for (const auto& [prefix, gateway] : listener->localPrefixes)
      peer->announceLocalPrefix(prefix, gateway);
    peer->sendOpen();
    Ring::queueRecv(peer);
  }

  void connectHandler(void *socket, int result) override
  {
    BGPPeer *peer = static_cast<BGPPeer *>(socket);

    if (result == 0)
    {
      basics_log("BGP peer TCP connected\n");
      peer->sendOpen();
      Ring::queueRecv(peer);
    }
    else
    {
      peer->state = BGPState::failed;
      if (peer->sessionStateObserver) peer->sessionStateObserver(peer->sessionStateContext, peer->peerAddress, false);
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
        if (peer->sessionStateObserver) peer->sessionStateObserver(peer->sessionStateContext, peer->peerAddress, false);
        Ring::queueClose(peer);
      }
      else if (result != -9)
      {
        peer->state = BGPState::failed;
        if (peer->sessionStateObserver) peer->sessionStateObserver(peer->sessionStateContext, peer->peerAddress, false);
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
        if (peer->sessionStateObserver) peer->sessionStateObserver(peer->sessionStateContext, peer->peerAddress, false);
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
    for (auto it = retiringPrivateListeners.begin();
         it != retiringPrivateListeners.end(); ++it)
    {
      BGPPrivateListener *listener = *it;
      if (static_cast<void *>(listener) != socket) continue;
      retiringPrivateListeners.erase(it);
      RingDispatcher::eraseMultiplexee(listener);
      delete listener;
      if (shuttingDown && peers.empty() && privateListeners.empty() &&
          retiringPrivateListeners.empty() && !reconnectTimerQueued) hasShutdownBGP();
      return;
    }

    for (auto it = privateListeners.begin(); it != privateListeners.end(); ++it)
    {
      BGPPrivateListener *listener = *it;
      if (static_cast<void *>(listener) != socket) continue;
      privateListeners.erase(it);
      listener->closing = true;
      if (listener->acceptedPeer != nullptr)
      {
        BGPPeer *accepted = listener->acceptedPeer;
        listener->acceptedPeer = nullptr;
        accepted->passiveOwner = nullptr;
        if (peers.contains(accepted)) peers.erase(accepted);
        accepted->notifySessionState(false);
        if (!Ring::socketIsClosing(accepted)) Ring::queueClose(accepted);
      }
      RingDispatcher::eraseMultiplexee(listener);
      delete listener;
      if (shuttingDown && peers.empty() && privateListeners.empty() &&
          retiringPrivateListeners.empty() && !reconnectTimerQueued) hasShutdownBGP();
      return;
    }

    BGPPeer *peer = static_cast<BGPPeer *>(socket);

    if (peers.contains(peer)) // otherwise being withdrawn
    {
      if (peer->passiveOwner != nullptr)
      {
        BGPPrivateListener *listener = peer->passiveOwner;
        peer->passiveOwner = nullptr;
        if (listener->acceptedPeer == peer) listener->acceptedPeer = nullptr;
        peers.erase(peer);
        peer->notifySessionState(false);
        RingDispatcher::eraseMultiplexee(peer);
        delete peer;
        queuePrivateAccept(listener);
      }
      else if (shuttingDown)
      {
        peers.erase(peer);
        RingDispatcher::eraseMultiplexee(peer);
        delete peer;
        if (peers.empty() && privateListeners.empty() &&
            retiringPrivateListeners.empty() && !reconnectTimerQueued)
        {
          hasShutdownBGP();
        }
      }
      else
      {
        peer->state = BGPState::failed;
        if (peer->sessionStateObserver) peer->sessionStateObserver(peer->sessionStateContext, peer->peerAddress, false);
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
    if (packet != &reconnectTimer)
    {
      return;
    }

    reconnectTimerQueued = false;
    reconnectTimerCancellationQueued = false;
    RingDispatcher::eraseMultiplexee(this);
    if (result == -ECANCELED || shuttingDown)
    {
      if (shuttingDown && peers.empty() && privateListeners.empty() &&
          retiringPrivateListeners.empty()) hasShutdownBGP();
      return;
    }

    for (BGPPeer *peer : peers)
    {
      if (peer->state == BGPState::failed)
      {
        basics_log("BGP peer reconnect attempt failures=%u\n", unsigned(peer->reconnectFailures));
        // The closed TCP session may have left a partial frame or unsent data.
        peer->clearSessionBuffers();
        peer->recreateSocket();
        // A strict private peer can fail while recreating its socket (for
        // example while its gateway namespace or TUN is transiently
        // unavailable). No close CQE exists in that case, so re-arm the
        // existing bounded reconnect owner instead of submitting fd=-1.
        if (peer->fd < 0)
        {
          scheduleReconnect(peer);
          continue;
        }
        Ring::installFDIntoFixedFileSlot(peer);
        if (!Ring::queueConnect(peer)) scheduleReconnect(peer);
      }
    }
  }

  void shutdown(void)
  {
    shuttingDown = true;

    if (reconnectTimerQueued && !reconnectTimerCancellationQueued)
    {
      reconnectTimerCancellationQueued = true;
      Ring::queueCancelTimeout(&reconnectTimer);
    }

    while (!privateListeners.empty())
      retirePrivateListener(*privateListeners.begin());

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
