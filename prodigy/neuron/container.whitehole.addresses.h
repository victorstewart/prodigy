#pragma once

#include <cstdint>
#include <cstring>

#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <prodigy/types.h>
#include <networking/netlink.h>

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

  const uint32_t attributeLength = RTA_LENGTH(sizeof(ifa_cacheinfo));
  const uint32_t offset = NLMSG_ALIGN(header->nlmsg_len);
  const uint32_t nextLength = offset + RTA_ALIGN(attributeLength);
  if (nextLength > sizeof(request->data))
  {
    return false;
  }

  auto *attribute = reinterpret_cast<rtattr *>(request->data + offset);
  std::memset(attribute, 0, RTA_ALIGN(attributeLength));
  attribute->rta_type = IFA_CACHEINFO;
  attribute->rta_len = attributeLength;
  ifa_cacheinfo lifetimes = {};
  lifetimes.ifa_prefered = 0;
  lifetimes.ifa_valid = containerWhiteholeIPv6ValidLifetime;
  std::memcpy(RTA_DATA(attribute), &lifetimes, sizeof(lifetimes));

  address->ifa_flags |= IFA_F_NODAD;
  header->nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
  header->nlmsg_len = nextLength;
  request->setPayloadLen(nextLength);
  return true;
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
