#pragma once

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>

#include <cerrno>
#include <cstring>
#include <cstdlib>

#include <prodigy/types.h>

static inline bool prodigyParsePeerAddressCIDRLiteral(const String& literal, ClusterMachinePeerAddress& candidate)
{
  candidate = {};

  if (literal.size() == 0)
  {
    return false;
  }

  uint64_t slashOffset = literal.size();
  for (uint64_t index = literal.size(); index > 0; --index)
  {
    if (literal[index - 1] == '/')
    {
      slashOffset = index - 1;
      break;
    }
  }

  String addressText = {};
  if (slashOffset < literal.size())
  {
    addressText.assign(literal.substr(0, slashOffset, Copy::yes));

    String prefixText = {};
    prefixText.assign(literal.substr(slashOffset + 1, literal.size() - slashOffset - 1, Copy::yes));
    char *tail = nullptr;
    errno = 0;
    unsigned long long parsedCidr = std::strtoull(prefixText.c_str(), &tail, 10);
    if (errno != 0 || tail == prefixText.c_str() || (tail && *tail != '\0') || parsedCidr > 255ull)
    {
      return false;
    }

    candidate.cidr = uint8_t(parsedCidr);
  }
  else
  {
    addressText.assign(literal);
  }

  candidate.address = addressText;
  ClusterMachinePeerAddress normalized = {};
  if (prodigyNormalizeClusterMachinePeerAddress(candidate, normalized) == false)
  {
    return false;
  }

  candidate = normalized;
  return true;
}

static inline uint8_t prodigyPrefixLengthFromSockaddrNetmask(const struct sockaddr *netmask)
{
  if (netmask == nullptr)
  {
    return 0;
  }

  if (netmask->sa_family == AF_INET)
  {
    const struct sockaddr_in *in4 = reinterpret_cast<const struct sockaddr_in *>(netmask);
    uint32_t mask = ntohl(in4->sin_addr.s_addr);
    uint8_t prefixLength = 0;
    while (mask & 0x80000000u)
    {
      prefixLength += 1;
      mask <<= 1;
    }
    return prefixLength;
  }

  if (netmask->sa_family == AF_INET6)
  {
    const struct sockaddr_in6 *in6 = reinterpret_cast<const struct sockaddr_in6 *>(netmask);
    uint8_t prefixLength = 0;
    for (uint32_t index = 0; index < 16; ++index)
    {
      uint8_t byte = in6->sin6_addr.s6_addr[index];
      while (byte & 0x80u)
      {
        prefixLength += 1;
        byte <<= 1;
      }

      if (byte != 0)
      {
        break;
      }
    }

    return prefixLength;
  }

  return 0;
}

// A configured interface address, with the prefix that it reaches directly.
class ProdigyInterfaceAddress {
public:
  String interface;
  uint32_t index = 0;
  bool loopback = false;
  IPAddress address = {};
  uint8_t prefix = 0;
};

static inline bool prodigyAddressIsLinkLocal6(const IPAddress& address)
{
  return address.is6 && address.v6[0] == 0xfe && (address.v6[1] & 0xc0) == 0x80;
}

// False when the interfaces cannot be read.
static inline bool prodigyCollectInterfaceAddresses(Vector<ProdigyInterfaceAddress>& addresses)
{
  addresses.clear();
  struct ifaddrs *interfaces = nullptr;
  if (getifaddrs(&interfaces) != 0) return false;
  for (const struct ifaddrs *entry = interfaces; entry != nullptr; entry = entry->ifa_next)
  {
    if (entry->ifa_addr == nullptr || entry->ifa_name == nullptr ||
        (entry->ifa_addr->sa_family != AF_INET && entry->ifa_addr->sa_family != AF_INET6)) continue;
    ProdigyInterfaceAddress held = {};
    held.interface.assign(entry->ifa_name);
    held.index = if_nametoindex(entry->ifa_name);
    held.loopback = (entry->ifa_flags & IFF_LOOPBACK) != 0;
    held.prefix = prodigyPrefixLengthFromSockaddrNetmask(entry->ifa_netmask);
    if (entry->ifa_addr->sa_family == AF_INET)
    {
      held.address.v4 = reinterpret_cast<const struct sockaddr_in *>(entry->ifa_addr)->sin_addr.s_addr;
    }
    else
    {
      held.address.is6 = true;
      std::memcpy(held.address.v6, &reinterpret_cast<const struct sockaddr_in6 *>(entry->ifa_addr)->sin6_addr, 16);
      // BSD kernels keep the interface index inside a link-local address.
      if (prodigyAddressIsLinkLocal6(held.address)) held.address.v6[2] = held.address.v6[3] = 0;
    }
    addresses.push_back(std::move(held));
  }
  freeifaddrs(interfaces);
  return true;
}

static inline void prodigyCollectLocalPeerAddressCandidates(const String& preferredInterface, const IPAddress& fallbackPrivate4, Vector<ClusterMachinePeerAddress>& candidates)
{
  candidates.clear();

  auto collect = [&](bool preferredOnly) -> void {
    struct ifaddrs *interfaces = nullptr;
    if (getifaddrs(&interfaces) != 0 || interfaces == nullptr)
    {
      return;
    }

    for (const struct ifaddrs *ifa = interfaces; ifa != nullptr; ifa = ifa->ifa_next)
    {
      if (ifa->ifa_addr == nullptr || ifa->ifa_name == nullptr || (ifa->ifa_flags & IFF_LOOPBACK) != 0)
      {
        continue;
      }

      if (preferredOnly && preferredInterface.size() > 0 && (std::strncmp(reinterpret_cast<const char *>(preferredInterface.data()), ifa->ifa_name, preferredInterface.size()) != 0 || ifa->ifa_name[preferredInterface.size()] != '\0'))
      {
        continue;
      }

      ClusterMachinePeerAddress candidate = {};
      if (ifa->ifa_addr->sa_family == AF_INET)
      {
        const struct sockaddr_in *in4 = reinterpret_cast<const struct sockaddr_in *>(ifa->ifa_addr);
        candidate.address.assign(inet_ntoa(in4->sin_addr));
        candidate.cidr = prodigyPrefixLengthFromSockaddrNetmask(ifa->ifa_netmask);
      }
      else if (ifa->ifa_addr->sa_family == AF_INET6)
      {
        const struct sockaddr_in6 *in6 = reinterpret_cast<const struct sockaddr_in6 *>(ifa->ifa_addr);
        if ((in6->sin6_addr.s6_addr[0] == 0xfe && (in6->sin6_addr.s6_addr[1] & 0xc0) == 0x80))
        {
          continue;
        }

        IPAddress address = {};
        memcpy(address.v6, &in6->sin6_addr, sizeof(in6->sin6_addr));
        address.is6 = true;
        if (ClusterMachine::renderIPAddressLiteral(address, candidate.address) == false)
        {
          continue;
        }

        candidate.cidr = prodigyPrefixLengthFromSockaddrNetmask(ifa->ifa_netmask);
      }
      else
      {
        continue;
      }

      prodigyAppendUniqueClusterMachinePeerAddress(candidates, candidate);
    }

    freeifaddrs(interfaces);
  };

  if (preferredInterface.size() > 0)
  {
    collect(true);
  }

  if (candidates.empty())
  {
    collect(false);
  }

  if (fallbackPrivate4.v4 != 0)
  {
    String private4Text = {};
    if (ClusterMachine::renderIPAddressLiteral(fallbackPrivate4, private4Text))
    {
      prodigyAppendUniqueClusterMachinePeerAddress(candidates, ClusterMachinePeerAddress {private4Text, 0});
    }
  }
}

static inline uint16_t prodigyCommonAddressPrefixLength(const IPAddress& lhs, const IPAddress& rhs)
{
  if (lhs.is6 != rhs.is6)
  {
    return 0;
  }

  // Both address families are stored in network byte order by IPAddress.
  uint16_t prefixLength = 0;
  const uint32_t addressBytes = lhs.is6 ? 16 : 4;
  for (uint32_t index = 0; index < addressBytes; ++index)
  {
    uint8_t differingBits = lhs.v6[index] ^ rhs.v6[index];
    if (differingBits == 0)
    {
      prefixLength += 8;
      continue;
    }

    while ((differingBits & 0x80u) == 0)
    {
      prefixLength += 1;
      differingBits <<= 1;
    }
    break;
  }
  return prefixLength;
}

static inline bool prodigyResolvePreferredLocalSourceAddress(
    const Vector<ClusterMachinePeerAddress>& localCandidates,
    const ClusterMachinePeerAddress& remoteCandidate,
    IPAddress& sourceAddress,
    String *sourceAddressText = nullptr)
{
  sourceAddress = {};
  if (sourceAddressText)
  {
    sourceAddressText->clear();
  }

  IPAddress remoteAddress = {};
  if (ClusterMachine::parseIPAddressLiteral(remoteCandidate.address, remoteAddress) == false)
  {
    return false;
  }

  bool remoteIsPrivate = prodigyClusterMachinePeerAddressIsPrivate(remoteCandidate);
  String remotePrivateSubnet = {};
  bool haveRemotePrivateSubnet = prodigyClusterMachinePeerAddressSubnetKey(remoteCandidate, remotePrivateSubnet, true);
  String remoteSubnet = {};
  bool haveRemoteSubnet = prodigyClusterMachinePeerAddressSubnetKey(remoteCandidate, remoteSubnet, false);

  int bestScore = -1;
  uint16_t bestCommonPrefixLength = 0;
  for (const ClusterMachinePeerAddress& localCandidate : localCandidates)
  {
    IPAddress localAddress = {};
    if (ClusterMachine::parseIPAddressLiteral(localCandidate.address, localAddress) == false)
    {
      continue;
    }

    if (localAddress.is6 != remoteAddress.is6)
    {
      continue;
    }

    int score = 10;
    bool localIsPrivate = prodigyClusterMachinePeerAddressIsPrivate(localCandidate);
    if (localIsPrivate == remoteIsPrivate)
    {
      score += 20;
    }

    String localPrivateSubnet = {};
    if (haveRemotePrivateSubnet && prodigyClusterMachinePeerAddressSubnetKey(localCandidate, localPrivateSubnet, true) && localPrivateSubnet.equals(remotePrivateSubnet))
    {
      score += 100;
    }

    String localSubnet = {};
    if (haveRemoteSubnet && prodigyClusterMachinePeerAddressSubnetKey(localCandidate, localSubnet, false) && localSubnet.equals(remoteSubnet))
    {
      score += 40;
    }

    uint16_t commonPrefixLength = prodigyCommonAddressPrefixLength(localAddress, remoteAddress);
    if (score > bestScore || (score == bestScore && commonPrefixLength > bestCommonPrefixLength))
    {
      bestScore = score;
      bestCommonPrefixLength = commonPrefixLength;
      sourceAddress = localAddress;
      if (sourceAddressText)
      {
        sourceAddressText->assign(localCandidate.address);
      }
    }
  }

  return bestScore >= 0;
}

// The source to bind for a connection to `remoteCandidate`, or false when the
// kernel must choose it. A private IPv4 peer is reached through the NIC on its
// network. A host that knows only its public address, because that network has
// a NIC of its own, must not bind it: the answers would leave the peer through
// another NIC with a private source and be dropped.
static inline bool prodigyResolveConnectionSourceAddress(
    const Vector<ClusterMachinePeerAddress>& localCandidates,
    const ClusterMachinePeerAddress& remoteCandidate,
    IPAddress& sourceAddress)
{
  String sourceText = {};
  if (prodigyResolvePreferredLocalSourceAddress(localCandidates, remoteCandidate, sourceAddress, &sourceText) == false)
  {
    return false;
  }
  return sourceAddress.is6 || prodigyClusterMachinePeerAddressIsPrivate(remoteCandidate) == false ||
         prodigyClusterMachinePeerAddressIsPrivate(ClusterMachinePeerAddress {sourceText, 0});
}

// Whether `source` is a neighbour: a private, unique local or link-local
// address inside a prefix of the uplink, or of another interface that holds
// one of this machine's recorded addresses. Interfaces that face containers
// hold neither. A link-local source must name the interface that it is on.
static inline bool prodigySourceIsOnLink(const Vector<ProdigyInterfaceAddress>& held, const String& uplink,
                                         const Vector<ClusterMachinePeerAddress>& recorded, const IPAddress& source, uint32_t scope)
{
  const bool linkLocal = prodigyAddressIsLinkLocal6(source);
  if (linkLocal == false)
  {
    ClusterMachinePeerAddress candidate = {};
    if (ClusterMachine::renderIPAddressLiteral(source, candidate.address) == false ||
        prodigyClusterMachinePeerAddressIsPrivate(candidate) == false) return false;
  }
  const auto carriesClusterTraffic = [&](const ProdigyInterfaceAddress& entry) {
    if (uplink.size() > 0 && entry.interface.equals(uplink)) return true;
    for (const ProdigyInterfaceAddress& sibling : held)
    {
      if (sibling.index != entry.index) continue;
      for (const ClusterMachinePeerAddress& own : recorded)
      {
        IPAddress address = {};
        if (ClusterMachine::parseIPAddressLiteral(own.address, address) && address.equals(sibling.address)) return true;
      }
    }
    return false;
  };
  for (const ProdigyInterfaceAddress& entry : held)
  {
    if (entry.loopback || entry.prefix == 0 || entry.address.is6 != source.is6 || entry.address.equals(source) ||
        prodigyCommonAddressPrefixLength(entry.address, source) < entry.prefix) continue;
    if (linkLocal && entry.index != scope) continue;
    if (carriesClusterTraffic(entry)) return true;
  }
  return false;
}
