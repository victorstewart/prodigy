#pragma once

// A static BGP configuration that is the same for every machine of a cluster.
// Machines somebody owns have no provider that hands each its own peers, so a
// peer may leave out its source address, and the configuration its next hops.
// Each machine then takes the address from which it reaches that peer, and
// keeps following it when it changes.

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>

#include <prodigy/runtime.environment.h>

static inline bool prodigyBGPUsesOwnAddresses(const NeuronBGPConfig& config)
{
  if (!config.enabled) return false;
  if (config.nextHop4.isNull() && config.nextHop6.isNull()) return true;
  for (const NeuronBGPPeerConfig& peer : config.peers)
    if (peer.sourceAddress.isNull()) return true;
  return false;
}

// The address the kernel uses towards `peer` now. Sends nothing.
static inline bool prodigyAddressTowards(const IPAddress& peer, IPAddress& address)
{
  address = {};
  sockaddr_storage storage = {};
  socklen_t length = 0;
  if (peer.is6)
  {
    auto *to = reinterpret_cast<sockaddr_in6 *>(&storage);
    to->sin6_family = AF_INET6;
    to->sin6_port = htons(179);
    std::memcpy(&to->sin6_addr, peer.v6, 16);
    length = sizeof(*to);
  }
  else
  {
    auto *to = reinterpret_cast<sockaddr_in *>(&storage);
    to->sin_family = AF_INET;
    to->sin_port = htons(179);
    to->sin_addr.s_addr = peer.v4;
    length = sizeof(*to);
  }
  const int fd = ::socket(storage.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
#ifdef __linux__
  if (peer.is6)
  {
    // The router knows the machine by its lasting address, not by one that the
    // kernel replaces every day.
    constexpr int preference = 0x0002; // IPV6_PREFER_SRC_PUBLIC; <linux/in6.h> and <netinet/in.h> do not mix
    (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_ADDR_PREFERENCES, &preference, sizeof(preference));
  }
#endif
  const bool found = ::connect(fd, reinterpret_cast<const sockaddr *>(&storage), length) == 0 &&
                     ::getsockname(fd, reinterpret_cast<sockaddr *>(&storage), &length) == 0;
  ::close(fd);
  if (!found) return false;
  address.is6 = peer.is6;
  if (peer.is6) std::memcpy(address.v6, &reinterpret_cast<const sockaddr_in6 *>(&storage)->sin6_addr, 16);
  else address.v4 = reinterpret_cast<const sockaddr_in *>(&storage)->sin_addr.s_addr;
  return !address.isNull();
}

// Fills in what the configuration leaves to the machine. `towards(peer,
// address)` finds the own address. A peer without a route keeps the source it
// had in `previous`, since a session outlives a short loss of the route, and is
// left out if it had none. Without any peer the result is disabled, which ends
// no session that runs.
template <typename Towards>
static inline void prodigyFillBGPOwnAddresses(NeuronBGPConfig& config, const NeuronBGPConfig& previous, const IPAddress& private4, Towards&& towards)
{
  if (!prodigyBGPUsesOwnAddresses(config)) return;
  Vector<NeuronBGPPeerConfig> peers;
  for (NeuronBGPPeerConfig& peer : config.peers)
  {
    if (peer.sourceAddress.isNull() && !towards(peer.peerAddress, peer.sourceAddress))
    {
      peer.sourceAddress = {};
      for (const NeuronBGPPeerConfig& before : previous.peers)
        if (before.peerAddress.equals(peer.peerAddress)) peer.sourceAddress = before.sourceAddress;
    }
    if (peer.sourceAddress.isNull()) continue;
    IPAddress& nextHop = peer.peerAddress.is6 ? config.nextHop6 : config.nextHop4;
    if (nextHop.isNull() && peer.scope == NeuronBGPPeerScope::upstreamPublic) nextHop = peer.sourceAddress;
    peers.push_back(peer);
  }
  config.peers = std::move(peers);
  config.enabled = !config.peers.empty();
  if (config.ourBGPID != 0 || prodigyResolveEffectiveNeuronBGPID(config, private4, config.ourBGPID) || config.peers.empty()) return;
  // Only IPv6 here. The identifier may be any number that is not zero and that
  // no other speaker of the site uses.
  uint32_t id = 2'166'136'261u;
  for (const uint8_t byte : config.peers[0].sourceAddress.v6) id = (id ^ byte) * 16'777'619u;
  config.ourBGPID = id == 0 ? 1 : id;
}
