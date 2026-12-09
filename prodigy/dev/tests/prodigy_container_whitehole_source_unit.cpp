#include <networking/includes.h>
#include <services/debug.h>

#include <prodigy/types.h>
#include <networking/netlink.h>
#include <prodigy/neuron/container.whitehole.addresses.h>

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

// Runs only inside the private network namespace that
// prodigy_container_whitehole_source_isolated_unit.sh creates. The interface
// named by argv[1] is the peer of a private netkit pair in that namespace.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      std::printf("PASS: %s\n", name);
    }
    else
    {
      std::printf("FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static IPAddress parseAddress(const char *text)
{
  IPAddress address = {};
  if (std::strchr(text, ':'))
  {
    address.is6 = true;
    (void)::inet_pton(AF_INET6, text, address.v6);
  }
  else
  {
    address.is6 = false;
    (void)::inet_pton(AF_INET, text, address.v6);
  }
  return address;
}

static Whitehole makeWhitehole(const IPAddress& address, ExternalAddressSource source, uint16_t port)
{
  Whitehole whitehole = {};
  whitehole.transport = ExternalAddressTransport::quic;
  whitehole.family = address.is6 ? ExternalAddressFamily::ipv6 : ExternalAddressFamily::ipv4;
  whitehole.source = source;
  whitehole.hasAddress = true;
  whitehole.address = address;
  whitehole.sourcePort = port;
  whitehole.bindingNonce = 0x5eed0000u + port;
  return whitehole;
}

struct KernelAddressState {
  bool present = false;
  uint32_t flags = 0;
  uint32_t preferred = 0;
  uint32_t valid = 0;
};

// Read-only RTM_GETADDR dump of this namespace's IPv6 address on ifidx.
static KernelAddressState readIPv6AddressState(int ifidx, const IPAddress& address)
{
  KernelAddressState state = {};
  int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
  {
    return state;
  }

  struct {
    nlmsghdr header;
    ifaddrmsg message;
  } request = {};
  request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
  request.header.nlmsg_type = RTM_GETADDR;
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = 1;
  request.message.ifa_family = AF_INET6;
  if (::send(fd, &request, request.header.nlmsg_len, 0) < 0)
  {
    ::close(fd);
    return state;
  }

  alignas(nlmsghdr) char buffer[32768];
  bool done = false;
  while (done == false)
  {
    ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
    if (received <= 0)
    {
      break;
    }

    int remaining = int(received);
    for (nlmsghdr *header = reinterpret_cast<nlmsghdr *>(buffer); NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining))
    {
      if (header->nlmsg_type == NLMSG_DONE || header->nlmsg_type == NLMSG_ERROR)
      {
        done = true;
        break;
      }
      if (header->nlmsg_type != RTM_NEWADDR)
      {
        continue;
      }

      auto *message = reinterpret_cast<ifaddrmsg *>(NLMSG_DATA(header));
      if (int(message->ifa_index) != ifidx || message->ifa_family != AF_INET6)
      {
        continue;
      }

      bool matches = false;
      uint32_t flags = message->ifa_flags;
      ifa_cacheinfo lifetimes = {};
      int attributeLength = int(IFA_PAYLOAD(header));
      for (rtattr *attribute = IFA_RTA(message); RTA_OK(attribute, attributeLength); attribute = RTA_NEXT(attribute, attributeLength))
      {
        if ((attribute->rta_type == IFA_ADDRESS || attribute->rta_type == IFA_LOCAL) &&
            RTA_PAYLOAD(attribute) == 16 && std::memcmp(RTA_DATA(attribute), address.v6, 16) == 0)
        {
          matches = true;
        }
        else if (attribute->rta_type == IFA_FLAGS && RTA_PAYLOAD(attribute) >= sizeof(uint32_t))
        {
          std::memcpy(&flags, RTA_DATA(attribute), sizeof(uint32_t));
        }
        else if (attribute->rta_type == IFA_CACHEINFO && RTA_PAYLOAD(attribute) >= sizeof(ifa_cacheinfo))
        {
          std::memcpy(&lifetimes, RTA_DATA(attribute), sizeof(lifetimes));
        }
      }

      if (matches)
      {
        state.present = true;
        state.flags = flags;
        state.preferred = lifetimes.ifa_prefered;
        state.valid = lifetimes.ifa_valid;
      }
    }
  }

  ::close(fd);
  return state;
}

static bool ipv6AddressDeprecatedForever(const KernelAddressState& state)
{
  return state.present && (state.flags & IFA_F_DEPRECATED) && (state.flags & IFA_F_NODAD) &&
         (state.flags & IFA_F_PERMANENT) && (state.flags & IFA_F_TENTATIVE) == 0 &&
         state.preferred == 0 && state.valid == containerWhiteholeIPv6ValidLifetime;
}

// UDP connect() selects a source and sends nothing; this namespace has no
// path out regardless.
static bool connectedUDPSource(const IPAddress *bindAddress, uint16_t bindPort, const IPAddress& destination,
                               uint16_t destinationPort, IPAddress& source, uint16_t& sourcePort)
{
  const int family = destination.is6 ? AF_INET6 : AF_INET;
  int fd = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
  {
    return false;
  }

  bool ok = true;
  if (destination.is6)
  {
    if (bindAddress)
    {
      sockaddr_in6 local = {};
      local.sin6_family = AF_INET6;
      local.sin6_port = htons(bindPort);
      std::memcpy(&local.sin6_addr, bindAddress->v6, 16);
      ok = ::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
    }
    sockaddr_in6 remote = {};
    remote.sin6_family = AF_INET6;
    remote.sin6_port = htons(destinationPort);
    std::memcpy(&remote.sin6_addr, destination.v6, 16);
    ok = ok && ::connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0;
    sockaddr_in6 selected = {};
    socklen_t length = sizeof(selected);
    ok = ok && ::getsockname(fd, reinterpret_cast<sockaddr *>(&selected), &length) == 0;
    source = {};
    source.is6 = true;
    std::memcpy(source.v6, &selected.sin6_addr, 16);
    sourcePort = ntohs(selected.sin6_port);
  }
  else
  {
    if (bindAddress)
    {
      sockaddr_in local = {};
      local.sin_family = AF_INET;
      local.sin_port = htons(bindPort);
      std::memcpy(&local.sin_addr, bindAddress->v6, 4);
      ok = ::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
    }
    sockaddr_in remote = {};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(destinationPort);
    std::memcpy(&remote.sin_addr, destination.v6, 4);
    ok = ok && ::connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0;
    sockaddr_in selected = {};
    socklen_t length = sizeof(selected);
    ok = ok && ::getsockname(fd, reinterpret_cast<sockaddr *>(&selected), &length) == 0;
    source = {};
    source.is6 = false;
    std::memcpy(source.v6, &selected.sin_addr, 4);
    sourcePort = ntohs(selected.sin_port);
  }

  ::close(fd);
  return ok;
}

static bool sameAddress(const IPAddress& lhs, const IPAddress& rhs)
{
  return lhs.is6 == rhs.is6 && std::memcmp(lhs.v6, rhs.v6, lhs.is6 ? 16 : 4) == 0;
}

static void logAddress(const char *label, const IPAddress& address, uint16_t port)
{
  char text[INET6_ADDRSTRLEN] = {0};
  (void)::inet_ntop(address.is6 ? AF_INET6 : AF_INET, address.v6, text, sizeof(text));
  std::printf("INFO: %s %s port %u\n", label, text, unsigned(port));
}

int main(int argc, char **argv)
{
  if (argc != 2)
  {
    std::fprintf(stderr, "usage: %s <private-netns-interface>\n", argv[0]);
    return 2;
  }

  TestSuite suite = {};
  struct stat ownNet = {}, initNet = {};
  suite.expect(std::getenv("PRODIGY_CONTAINER_WHITEHOLE_SOURCE_UNIT_ISOLATED") != nullptr &&
                   ::stat("/proc/self/ns/net", &ownNet) == 0 && ::stat("/proc/1/ns/net", &initNet) == 0 &&
                   (ownNet.st_dev != initNet.st_dev || ownNet.st_ino != initNet.st_ino),
               "whitehole_source_requires_private_netns");
  if (suite.failed != 0)
  {
    return 1;
  }

  NetDevice peer = {};
  peer.name.assign(argv[1]);
  peer.getInfo();
  suite.expect(peer.ifidx > 0, "whitehole_source_resolves_private_peer");
  if (suite.failed != 0)
  {
    return 1;
  }
  peer.bringUp();

  // The container's own mesh address, a hostPublicAddress whitehole shared
  // by two ports, and a registered-prefix whitehole. Public, non-Teredo
  // prefixes keep the RFC 6724 label equal to a public destination's.
  const IPAddress containerAddress = parseAddress("fd8a:1c00:0:1::42");
  const IPAddress hostPublicAddress = parseAddress("2a01:4f8:c0c:1234::10");
  const IPAddress registeredAddress = parseAddress("2a01:4f8:c0c:5678::20");
  const IPAddress hostPublicAddress4 = parseAddress("203.0.113.10");
  const IPAddress publicDestination = parseAddress("2606:4700:4700::1111");
  const IPAddress publicDestination4 = parseAddress("198.51.100.53");

  IPPrefix containerPrefix = {};
  containerPrefix.network = containerAddress;
  containerPrefix.cidr = 128;
  peer.addIP(containerPrefix);

  // A retained namespace from before this change holds the whitehole as an
  // ordinary preferred address. That state reproduces the defect: the kernel
  // default source for a public destination is the whitehole.
  IPPrefix legacyWhitehole = {};
  legacyWhitehole.network = hostPublicAddress;
  legacyWhitehole.cidr = 128;
  peer.addIP(legacyWhitehole);
  peer.addDefaultRoutes();

  IPAddress source = {};
  uint16_t sourcePort = 0;
  KernelAddressState legacyState = readIPv6AddressState(peer.ifidx, hostPublicAddress);
  suite.expect(legacyState.present && (legacyState.flags & IFA_F_DEPRECATED) == 0,
               "whitehole_source_legacy_address_is_preferred");
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination, 443, source, sourcePort) &&
                   sameAddress(source, hostPublicAddress),
               "whitehole_source_legacy_preferred_whitehole_is_default_source");
  logAddress("legacy unbound IPv6 source", source, sourcePort);

  Vector<Whitehole> whiteholes = {};
  whiteholes.push_back(makeWhitehole(hostPublicAddress, ExternalAddressSource::hostPublicAddress, 49152));
  whiteholes.push_back(makeWhitehole(hostPublicAddress, ExternalAddressSource::hostPublicAddress, 49153));
  whiteholes.push_back(makeWhitehole(registeredAddress, ExternalAddressSource::registeredRoutablePrefix, 443));
  whiteholes.push_back(makeWhitehole(hostPublicAddress4, ExternalAddressSource::hostPublicAddress, 49152));

  // Restore path: the retained address converges in place.
  suite.expect(installContainerWhiteholeIPv6Addresses(peer, whiteholes),
               "whitehole_source_install_replaces_retained_and_creates_new");
  suite.expect(ipv6AddressDeprecatedForever(readIPv6AddressState(peer.ifidx, hostPublicAddress)),
               "whitehole_source_retained_host_public_address_is_deprecated_nodad_permanent");
  suite.expect(ipv6AddressDeprecatedForever(readIPv6AddressState(peer.ifidx, registeredAddress)),
               "whitehole_source_new_registered_address_is_deprecated_nodad_permanent");

  // Setup path for IPv4 whiteholes: an ordinary /32.
  IPPrefix whitehole4 = {};
  whitehole4.network = hostPublicAddress4;
  whitehole4.cidr = 32;
  peer.addIP(whitehole4);

  suite.expect(connectedUDPSource(nullptr, 0, publicDestination, 443, source, sourcePort) &&
                   sameAddress(source, containerAddress),
               "whitehole_source_unbound_udp_to_public_selects_container_address");
  logAddress("unbound IPv6 source", source, sourcePort);

  IPAddress bound = {};
  uint16_t boundPort = 0;
  suite.expect(connectedUDPSource(&hostPublicAddress, 49152, publicDestination, 443, bound, boundPort) &&
                   sameAddress(bound, hostPublicAddress) && boundPort == 49152,
               "whitehole_source_explicit_bind_to_host_public_whitehole_works");
  suite.expect(connectedUDPSource(&registeredAddress, 443, publicDestination, 443, bound, boundPort) &&
                   sameAddress(bound, registeredAddress) && boundPort == 443,
               "whitehole_source_explicit_bind_to_registered_whitehole_works");

  // A repeated install (another restore) keeps the deprecated state.
  suite.expect(installContainerWhiteholeIPv6Addresses(peer, whiteholes) &&
                   ipv6AddressDeprecatedForever(readIPv6AddressState(peer.ifidx, hostPublicAddress)),
               "whitehole_source_reinstall_keeps_deprecated_state");
  suite.expect(connectedUDPSource(nullptr, 0, publicDestination, 443, source, sourcePort) &&
                   sameAddress(source, containerAddress),
               "whitehole_source_unbound_after_reinstall_selects_container_address");

  // Report only: IPv4 has no deprecated state. With no other IPv4 address on
  // the peer, the kernel uses the IPv4 whitehole as the default source.
  if (connectedUDPSource(nullptr, 0, publicDestination4, 443, source, sourcePort))
  {
    logAddress("unbound IPv4 source", source, sourcePort);
  }

  std::printf("SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
