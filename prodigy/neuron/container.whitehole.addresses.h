#pragma once

#include <cerrno>
#include <cstdint>
#include <cstring>

#include <arpa/inet.h>
#include <sys/socket.h>

#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <prodigy/types.h>
#include <networking/netlink.h>

// Appends one attribute to an unfinished address request.
static bool appendAddressAttribute(NetlinkMessage *request, uint16_t type, const void *value, uint32_t size)
{
  auto *header = reinterpret_cast<nlmsghdr *>(request->data);
  const uint32_t attributeLength = RTA_LENGTH(size);
  const uint32_t offset = NLMSG_ALIGN(header->nlmsg_len);
  const uint32_t nextLength = offset + RTA_ALIGN(attributeLength);
  if (nextLength > sizeof(request->data)) return false;
  auto *attribute = reinterpret_cast<rtattr *>(request->data + offset);
  std::memset(attribute, 0, RTA_ALIGN(attributeLength));
  attribute->rta_type = type;
  attribute->rta_len = attributeLength;
  std::memcpy(RTA_DATA(attribute), value, size);
  header->nlmsg_len = nextLength;
  request->setPayloadLen(nextLength);
  return true;
}

// A whitehole address can be the machine's own public address
// (hostPublicAddress). The host stack owns every port of it that no whitehole
// binds, so an unbound socket must never choose it as its kernel default
// source. Install IPv6 whitehole addresses deprecated: a zero preferred
// lifetime excludes them from default source selection (RFC 6724 rule 3) and
// leaves the container's own address as the source. Explicit binds and inbound
// delivery still use a deprecated address. The request creates the address or
// replaces an existing one's flags and lifetimes, so a retained network
// namespace converges to the same state.
static constexpr uint32_t containerWhiteholeIPv6ValidLifetime = 0xFFFFFFFFu; // INFINITY_LIFE_TIME

static bool appendContainerWhiteholeIPv6AddressLifetime(NetlinkMessage *request)
{
  if (request == nullptr)
  {
    return false;
  }

  auto *header = reinterpret_cast<nlmsghdr *>(request->data);
  if (header->nlmsg_type != RTM_NEWADDR || header->nlmsg_len < NLMSG_LENGTH(sizeof(ifaddrmsg)))
  {
    return false;
  }

  auto *address = reinterpret_cast<ifaddrmsg *>(NLMSG_DATA(header));
  if (address->ifa_family != AF_INET6)
  {
    return false;
  }

  ifa_cacheinfo lifetimes = {};
  lifetimes.ifa_prefered = 0;
  lifetimes.ifa_valid = containerWhiteholeIPv6ValidLifetime;
  if (appendAddressAttribute(request, IFA_CACHEINFO, &lifetimes, sizeof(lifetimes)) == false)
  {
    return false;
  }

  address->ifa_flags |= IFA_F_NODAD;
  header->nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
  return true;
}

// Marks a management endpoint on the machine's own lo. The address outlives the
// Neuron that put it there, and the next one finds by this mark what it may
// take away.
static constexpr uint8_t managementEndpointAddressMark = 180;

// Adds the address, or replaces an existing one, deprecated like a whitehole's.
static bool addNeuronLoopbackAddress(NetDevice& loopback, const IPPrefix& prefix, uint8_t mark)
{
  bool complete = false;
  return loopback.generateRequest([&](NetlinkMessage *request) {
    loopback.socket.addIPtoInterface(request, 0, prefix, loopback.ifidx);
    complete = appendContainerWhiteholeIPv6AddressLifetime(request) &&
               appendAddressAttribute(request, IFA_PROTO, &mark, sizeof(mark));
    if (complete == false) reinterpret_cast<nlmsghdr *>(request->data)->nlmsg_type = NLMSG_NOOP;
  }) && loopback.flushDiscardChecked() && complete;
}

// hostPublicAddress whiteholes share one address across many ports, so install
// each distinct address once, one acknowledged request at a time.
template <typename Whiteholes>
static bool installContainerWhiteholeIPv6Addresses(NetDevice& device, const Whiteholes& whiteholes)
{
  Vector<IPAddress> installed = {};
  for (const auto& whitehole : whiteholes)
  {
    if (whitehole.hasAddress == false || whitehole.address.isNull() || whitehole.address.is6 == false)
    {
      continue;
    }

    bool seen = false;
    for (const IPAddress& address : installed)
    {
      if (std::memcmp(address.v6, whitehole.address.v6, sizeof(address.v6)) == 0)
      {
        seen = true;
        break;
      }
    }
    if (seen)
    {
      continue;
    }
    installed.push_back(whitehole.address);

    IPPrefix whiteholeAddress = {};
    whiteholeAddress.network = whitehole.address;
    whiteholeAddress.cidr = 128;
    bool deprecated = false;
    const bool generated = device.generateRequest([&](NetlinkMessage *request) {
      device.socket.addIPtoInterface(request, 0, whiteholeAddress, device.ifidx);
      deprecated = appendContainerWhiteholeIPv6AddressLifetime(request);
      if (deprecated == false)
      {
        // The kernel acknowledges a control message without acting on it;
        // never install the address with a nonzero preferred lifetime.
        auto *header = reinterpret_cast<nlmsghdr *>(request->data);
        header->nlmsg_type = NLMSG_NOOP;
      }
    });
    if (generated == false || device.flushDiscardChecked() == false || deprecated == false)
    {
      return false;
    }
  }

  return true;
}

// IPv4 has no deprecated state, and a container owns no IPv4 address of its
// own. Its IPv4 default route is a device route with no preferred source, so
// the kernel sources an unbound socket from the first universe-scope primary
// address on the peer (inet_select_addr). An ordinary IPv4 whitehole /32 won
// that choice, so every unbound IPv4 socket sourced from a whitehole, possibly
// the machine's own public address, with a port no whitehole binds. Install
// IPv4 whitehole addresses with host scope instead: default source selection
// skips them, while explicit binds and inbound local delivery still use them.
// An unbound IPv4 socket then sources from an IPv4 wormhole address when the
// container has one, and otherwise from 0.0.0.0, which egress drops.
static constexpr uint8_t containerWhiteholeIPv4Scope = RT_SCOPE_HOST;

struct ContainerIPv4AddressScope {
  uint32_t address = 0; // network order
  uint8_t scope = 0;
};

// Read-only RTM_GETADDR dump of one family's addresses on device.ifidx through
// the device's own netlink socket, which lives in the namespace of the device.
// The stream must be idle so no queued response interleaves.
template <typename Each>
static bool dumpDeviceAddresses(NetDevice& device, uint8_t family, Each&& each)
{
  if (device.socket.fd < 0 || device.ifidx <= 0 || device.pendingRequests.empty() == false ||
      device.nPendingResponses != 0 || device.responseCursor != 0)
  {
    return false;
  }

  struct {
    nlmsghdr header;
    ifaddrmsg message;
  } request = {};
  static constexpr uint32_t dumpSequence = 0x49503453u; // "IP4S"
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
  request.header.nlmsg_type = RTM_GETADDR;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = dumpSequence;
  request.message.ifa_family = family;
  ssize_t sent = 0;
  do
  {
    sent = ::send(device.socket.fd, &request, request.header.nlmsg_len, 0);
  } while (sent < 0 && errno == EINTR);
  if (sent != ssize_t(request.header.nlmsg_len))
  {
    return false;
  }

  alignas(nlmsghdr) uint8_t buffer[32768];
  for (;;)
  {
    ssize_t received = 0;
    do
    {
      received = ::recv(device.socket.fd, buffer, sizeof(buffer), 0);
    } while (received < 0 && errno == EINTR);
    if (received <= 0)
    {
      return false;
    }

    int remaining = int(received);
    for (nlmsghdr *header = reinterpret_cast<nlmsghdr *>(buffer); NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining))
    {
      if (header->nlmsg_seq != dumpSequence || header->nlmsg_type == NLMSG_ERROR ||
          (header->nlmsg_flags & NLM_F_DUMP_INTR))
      {
        return false;
      }
      if (header->nlmsg_type == NLMSG_DONE)
      {
        return true;
      }
      if (header->nlmsg_type != RTM_NEWADDR || header->nlmsg_len < NLMSG_LENGTH(sizeof(ifaddrmsg)))
      {
        continue;
      }

      auto *message = reinterpret_cast<ifaddrmsg *>(NLMSG_DATA(header));
      if (message->ifa_family == family && int(message->ifa_index) == device.ifidx)
      {
        each(*message, IFA_RTA(message), int(IFA_PAYLOAD(header)));
      }
    }
  }
}

static bool readContainerIPv4AddressScopes(NetDevice& device, Vector<ContainerIPv4AddressScope>& scopes)
{
  scopes.clear();
  return dumpDeviceAddresses(device, AF_INET, [&](const ifaddrmsg& message, rtattr *attribute, int attributeLength) {
    for (; RTA_OK(attribute, attributeLength); attribute = RTA_NEXT(attribute, attributeLength))
    {
      if (attribute->rta_type == IFA_LOCAL && RTA_PAYLOAD(attribute) == sizeof(uint32_t))
      {
        ContainerIPv4AddressScope entry = {};
        std::memcpy(&entry.address, RTA_DATA(attribute), sizeof(entry.address));
        entry.scope = message.ifa_scope;
        scopes.push_back(entry);
        break;
      }
    }
  });
}

// The IPv6 addresses of this device that carry the mark.
static bool readMarkedAddresses(NetDevice& device, uint8_t mark, Vector<IPPrefix>& addresses)
{
  addresses.clear();
  return dumpDeviceAddresses(device, AF_INET6, [&](const ifaddrmsg& message, rtattr *attribute, int attributeLength) {
    IPPrefix prefix = {};
    prefix.network.is6 = true;
    prefix.cidr = message.ifa_prefixlen;
    bool marked = false;
    for (; RTA_OK(attribute, attributeLength); attribute = RTA_NEXT(attribute, attributeLength))
    {
      if (attribute->rta_type == IFA_ADDRESS && RTA_PAYLOAD(attribute) == 16) std::memcpy(prefix.network.v6, RTA_DATA(attribute), 16);
      else if (attribute->rta_type == IFA_PROTO && RTA_PAYLOAD(attribute) >= 1)
        marked = *reinterpret_cast<const uint8_t *>(RTA_DATA(attribute)) == mark;
    }
    if (marked) addresses.push_back(prefix);
  });
}

// Sets the scope of a completed RTM_NEWADDR request for an IPv4 whitehole.
// Returns false, leaving the request unchanged, when it is not one.
static bool setContainerWhiteholeIPv4AddressScope(NetlinkMessage *request)
{
  if (request == nullptr)
  {
    return false;
  }

  auto *header = reinterpret_cast<nlmsghdr *>(request->data);
  if (header->nlmsg_type != RTM_NEWADDR || header->nlmsg_len < NLMSG_LENGTH(sizeof(ifaddrmsg)))
  {
    return false;
  }

  auto *address = reinterpret_cast<ifaddrmsg *>(NLMSG_DATA(header));
  if (address->ifa_family != AF_INET || address->ifa_prefixlen != 32)
  {
    return false;
  }

  address->ifa_scope = containerWhiteholeIPv4Scope;
  return true;
}

// Installs each distinct IPv4 whitehole address once as a host-scope /32.
// A retained namespace may hold one as a universe-scope address; the kernel
// keeps an existing IPv4 address's scope on NLM_F_REPLACE, so such an address
// is deleted and added again with host scope. When the deleted address was the
// last IPv4 address on the device, the kernel also flushes the device's IPv4
// routes, so a conversion replaces the IPv4 default route afterwards. The
// caller reapplies any default-route MTU metric after this returns.
// convertedRetained reports whether any retained address was converted.
template <typename Whiteholes>
static bool installContainerWhiteholeIPv4Addresses(NetDevice& device, const Whiteholes& whiteholes, bool& convertedRetained)
{
  convertedRetained = false;

  bool any = false;
  for (const auto& whitehole : whiteholes)
  {
    if (whitehole.hasAddress && whitehole.address.isNull() == false && whitehole.address.is6 == false)
    {
      any = true;
      break;
    }
  }
  if (any == false)
  {
    return true;
  }

  Vector<ContainerIPv4AddressScope> existing = {};
  if (readContainerIPv4AddressScopes(device, existing) == false)
  {
    return false;
  }

  Vector<uint32_t> installed = {};
  for (const auto& whitehole : whiteholes)
  {
    if (whitehole.hasAddress == false || whitehole.address.isNull() || whitehole.address.is6)
    {
      continue;
    }

    uint32_t address4 = 0;
    std::memcpy(&address4, whitehole.address.v6, sizeof(address4));
    bool seen = false;
    for (uint32_t done : installed)
    {
      if (done == address4)
      {
        seen = true;
        break;
      }
    }
    if (seen)
    {
      continue;
    }
    installed.push_back(address4);

    bool present = false;
    bool hostScoped = false;
    for (const ContainerIPv4AddressScope& entry : existing)
    {
      if (entry.address == address4)
      {
        present = true;
        hostScoped = entry.scope == containerWhiteholeIPv4Scope;
        break;
      }
    }
    if (hostScoped)
    {
      continue;
    }

    if (present)
    {
      char text[INET_ADDRSTRLEN] = {0};
      if (::inet_ntop(AF_INET, &address4, text, sizeof(text)) == nullptr)
      {
        return false;
      }
      String addressText = {};
      addressText.assign(text);
      if (device.generateRequest([&](NetlinkMessage *request) {
            device.socket.removeIPFromInterface(request, 0, addressText, 32, false, device.ifidx);
          }) == false ||
          device.flushDiscardChecked() == false)
      {
        return false;
      }
      convertedRetained = true;
    }

    IPPrefix whiteholeAddress = {};
    whiteholeAddress.network = whitehole.address;
    whiteholeAddress.cidr = 32;
    bool scoped = false;
    const bool generated = device.generateRequest([&](NetlinkMessage *request) {
      device.socket.addIPtoInterface(request, 0, whiteholeAddress, device.ifidx);
      scoped = setContainerWhiteholeIPv4AddressScope(request);
      if (scoped == false)
      {
        // The kernel acknowledges a control message without acting on it;
        // never install the address with universe scope.
        auto *header = reinterpret_cast<nlmsghdr *>(request->data);
        header->nlmsg_type = NLMSG_NOOP;
      }
    });
    if (generated == false || device.flushDiscardChecked() == false || scoped == false)
    {
      return false;
    }
  }

  if (convertedRetained)
  {
    IPPrefix defaultRoute = {};
    defaultRoute.network.is6 = false;
    bool replacing = false;
    const bool generated = device.generateRequest([&](NetlinkMessage *request) {
      IPAddress none = {};
      device.socket.addRoute(request, 0, device.ifidx, defaultRoute, none, none);
      auto *header = reinterpret_cast<nlmsghdr *>(request->data);
      replacing = header->nlmsg_type == RTM_NEWROUTE;
      if (replacing)
      {
        header->nlmsg_flags |= NLM_F_REPLACE;
      }
      else
      {
        header->nlmsg_type = NLMSG_NOOP;
      }
    });
    if (generated == false || device.flushDiscardChecked() == false || replacing == false)
    {
      return false;
    }
  }

  return true;
}
