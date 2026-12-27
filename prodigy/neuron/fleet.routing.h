#pragma once

// The Neuron's part in the packets that cross between clusters of a fleet
// (switchboard/common/fleet.wrap.h). The Brain says once which clusters there
// are and gives the secret of each direction. From that this file keeps the
// rows the eBPF programs read: where this machine sends a wrapped packet from,
// and the wrapper keys of the next days, so that packets keep crossing while
// no Brain can be reached and while the Neuron restarts or updates.

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

#include <ebpf/common/structs.h>
#include <ebpf/program.h>
#include <prodigy/fleet.h>
#include <switchboard/common/fleet.route.h>
#include <switchboard/kernel/structs.h>

static_assert(SWITCHBOARD_FLEET_EPOCH_NS == uint64_t(prodigyFleetWrapEpochMs) * 1'000'000ull);

// How this machine reaches another cluster's gateway.
struct ProdigyFleetPath {
  std::array<uint8_t, 16> source = {};
  uint32_t ifindex = 0;
  uint32_t mtu = 0;

  bool operator==(const ProdigyFleetPath&) const = default;
};

// Asks the kernel, which knows the address the site's network expects from this
// machine on that route. The wrapper crosses networks that drop a packet whose
// source is not theirs, so only a global address will do.
static inline bool prodigyReadFleetPath(const IPAddress& gateway, ProdigyFleetPath& path)
{
  path = {};
  if (!gateway.is6) return false;
  const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) return false;
  struct
  {
    nlmsghdr header;
    rtmsg route;
    rtattr attribute;
    uint8_t destination[16];
  } request = {};
  request.header.nlmsg_len = sizeof(request);
  request.header.nlmsg_type = RTM_GETROUTE;
  request.header.nlmsg_flags = NLM_F_REQUEST;
  request.route.rtm_family = AF_INET6;
  request.route.rtm_dst_len = 128;
  request.attribute.rta_type = RTA_DST;
  request.attribute.rta_len = RTA_LENGTH(sizeof(request.destination));
  std::memcpy(request.destination, gateway.v6, sizeof(request.destination));
  alignas(nlmsghdr) uint8_t answer[4096];
  ssize_t bytes = ::send(fd, &request, sizeof(request), 0) == ssize_t(sizeof(request)) ? ::recv(fd, answer, sizeof(answer), 0) : -1;
  const auto *header = reinterpret_cast<const nlmsghdr *>(answer);
  bool haveSource = false;
  if (bytes >= ssize_t(NLMSG_LENGTH(sizeof(rtmsg))) && NLMSG_OK(header, size_t(bytes)) && header->nlmsg_type == RTM_NEWROUTE &&
      static_cast<const rtmsg *>(NLMSG_DATA(header))->rtm_type == RTN_UNICAST)
  {
    int remaining = int(RTM_PAYLOAD(header));
    for (auto *attribute = RTM_RTA(NLMSG_DATA(header)); RTA_OK(attribute, remaining); attribute = RTA_NEXT(attribute, remaining))
    {
      if (attribute->rta_type == RTA_PREFSRC && RTA_PAYLOAD(attribute) == path.source.size())
      {
        std::memcpy(path.source.data(), RTA_DATA(attribute), path.source.size());
        haveSource = (path.source[0] & 0xe0u) == 0x20u;
      }
      if (attribute->rta_type == RTA_OIF && RTA_PAYLOAD(attribute) == sizeof(path.ifindex))
        std::memcpy(&path.ifindex, RTA_DATA(attribute), sizeof(path.ifindex));
    }
  }
  ::close(fd);
  ifreq device = {};
  const int control = haveSource && path.ifindex != 0 && if_indextoname(path.ifindex, device.ifr_name) != nullptr
      ? ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
  if (control < 0) return false;
  const bool sized = ::ioctl(control, SIOCGIFMTU, &device) == 0 && device.ifr_mtu > 0;
  ::close(control);
  path.mtu = sized ? uint32_t(device.ifr_mtu) : 0;
  return sized;
}

// Makes a map of the programs hold exactly `rows`. It reads the map instead of
// remembering it, because the map outlives the Neuron.
template <typename Row>
static bool prodigySyncFleetRows(BPFProgram *program, StringType auto&& mapName, const Vector<std::pair<uint32_t, Row>>& rows)
{
  bool synced = false;
  if (program == nullptr) return false;
  program->openMap(mapName, [&](int fd) {
    if (fd < 0) return;
    synced = true;
    Vector<uint32_t> stale;
    uint32_t key = 0, next = 0;
    for (int result = bpf_map_get_next_key(fd, nullptr, &next); result == 0; result = bpf_map_get_next_key(fd, &key, &next))
    {
      key = next;
      if (std::none_of(rows.begin(), rows.end(), [&](const auto& row) { return row.first == key; })) stale.push_back(key);
    }
    for (uint32_t tag : stale) synced = (bpf_map_delete_elem(fd, &tag) == 0 || errno == ENOENT) && synced;
    // These maps allocate as they grow, from a small reserve that the kernel refills a moment later. Until then it
    // answers ENOMEM. The next refresh is far away, so wait for the reserve, but never more than 20 ms for all rows.
    uint32_t waits = 10;
    for (const auto& [tag, row] : rows)
    {
      Row held;
      if (bpf_map_lookup_elem(fd, &tag, &held) == 0 && std::memcmp(&held, &row, sizeof(row)) == 0) continue;
      bool written = bpf_map_update_elem(fd, &tag, &row, BPF_ANY) == 0;
      for (; !written && errno == ENOMEM && waits > 0; --waits)
      {
        ::usleep(2'000);
        written = bpf_map_update_elem(fd, &tag, &row, BPF_ANY) == 0;
      }
      synced = written && synced;
    }
  });
  return synced;
}

class ProdigyFleetDatapath {
public:

  // Rows are replaced after a day, with two days of keys left in them.
  static constexpr uint32_t keysBehind = 2, replaceAfterEpochs = 24;

  bool (*readPath)(const IPAddress&, ProdigyFleetPath&) = prodigyReadFleetPath;

private:

  struct Peer {
    ProdigyFleetRoute route;
    ProdigyFleetPath path;
    bool havePath = false;
    uint32_t firstEpoch = 0;
    switchboard_fleet_send send = {};
    switchboard_fleet_receive receive = {};
  };

  bool told = false;
  ProdigyFleetRouting current;
  Vector<Peer> peers;

  static bool deriveKeys(Peer& peer, uint32_t firstEpoch)
  {
    for (uint32_t index = 0; index < SWITCHBOARD_FLEET_KEY_EPOCHS; ++index)
    {
      std::array<uint8_t, SWITCHBOARD_FLEET_WRAP_KEY_BYTES> sending = {}, receiving = {};
      if (!prodigyFleetWrapKey(peer.route.sendSecret, uint64_t(firstEpoch) + index, sending) ||
          !prodigyFleetWrapKey(peer.route.receiveSecret, uint64_t(firstEpoch) + index, receiving)) return false;
      std::memcpy(peer.send.keys[index], sending.data(), sending.size());
      std::memcpy(peer.receive.keys[index], receiving.data(), receiving.size());
    }
    peer.firstEpoch = peer.send.first_epoch = peer.receive.first_epoch = firstEpoch;
    return true;
  }

public:

  // Whether a Brain has spoken since this Neuron started. Until then the maps
  // stay as the previous Neuron left them.
  bool received(void) const
  {
    return told;
  }

  const ProdigyFleetRouting& routing(void) const
  {
    return current;
  }

  static bool routingValid(const ProdigyFleetRouting& routing, uint8_t localTag)
  {
    if (routing.tag == 0) return routing.routes.empty() && routing.link.isNull();
    if (routing.tag != localTag || !routing.gateway.is6 || routing.gateway.isNull() ||
        (!routing.link.isNull() && !routing.link.is6)) return false;
    uint8_t previous = 0;
    for (const ProdigyFleetRoute& route : routing.routes)
    {
      if (route.tag <= previous || route.tag == localTag || !route.gateway.is6 || route.gateway.isNull() || route.innerMTU < 1280 ||
          !prodigyManagementNonZero(route.sendSecret.data(), 32) || !prodigyManagementNonZero(route.receiveSecret.data(), 32)) return false;
      previous = route.tag;
    }
    return true;
  }

  // Takes what the Brain said, whole. False leaves everything as it was.
  bool adopt(const ProdigyFleetRouting& routing, uint8_t localTag)
  {
    if (!routingValid(routing, localTag)) return false;
    Vector<Peer> next;
    for (const ProdigyFleetRoute& route : routing.routes)
    {
      Peer peer = {};
      for (const Peer& held : peers)
        if (held.route.tag == route.tag)
        {
          // Known keys and a known path stay in use.
          if (held.route.gateway.equals(route.gateway))
          {
            peer.path = held.path;
            peer.havePath = held.havePath;
          }
          if (held.route.sendSecret == route.sendSecret && held.route.receiveSecret == route.receiveSecret)
          {
            peer.firstEpoch = held.firstEpoch;
            peer.send = held.send;
            peer.receive = held.receive;
          }
        }
      peer.route = route;
      next.push_back(std::move(peer));
    }
    peers = std::move(next);
    current = routing;
    told = true;
    return true;
  }

  // Brings the rows up to date with the clock and with the machine's routes.
  void refresh(int64_t unixMs)
  {
    const uint32_t now = uint32_t(prodigyFleetWrapEpoch(unixMs));
    if (now < keysBehind) return;
    for (Peer& peer : peers)
    {
      const uint32_t age = now - peer.firstEpoch;
      if (peer.firstEpoch == 0 || age < keysBehind || age > keysBehind + replaceAfterEpochs)
      {
        if (!deriveKeys(peer, now - keysBehind))
        {
          basics_log("neuron fleet wrapper keys could not be derived tag=%u\n", unsigned(peer.route.tag));
          continue;
        }
      }
      // A path that cannot be read now may be back in a moment: a machine that
      // loses its route sends nothing anyway.
      ProdigyFleetPath path = {};
      if (readPath(peer.route.gateway, path))
      {
        peer.path = path;
        peer.havePath = true;
      }
      std::memcpy(peer.send.gateway6, peer.route.gateway.v6, sizeof(peer.send.gateway6));
      std::memcpy(peer.send.source6, peer.path.source.data(), sizeof(peer.send.source6));
      peer.send.egress_ifindex = peer.path.ifindex;
      peer.send.inner_mtu = peer.route.innerMTU;
      if (peer.path.mtu >= 1280 + SWITCHBOARD_FLEET_WRAP_OVERHEAD)
        peer.send.inner_mtu = std::min<uint32_t>(peer.route.innerMTU, peer.path.mtu - SWITCHBOARD_FLEET_WRAP_OVERHEAD);
    }
  }

  // Clusters this machine cannot send to now.
  uint32_t unreachable(void) const
  {
    return uint32_t(std::count_if(peers.begin(), peers.end(), [](const Peer& peer) { return !peer.havePath || peer.firstEpoch == 0; }));
  }

  Vector<std::pair<uint32_t, switchboard_fleet_send>> sendRows(void) const
  {
    Vector<std::pair<uint32_t, switchboard_fleet_send>> rows;
    for (const Peer& peer : peers)
      if (peer.havePath && peer.firstEpoch != 0) rows.push_back({uint32_t(peer.route.tag), peer.send});
    return rows;
  }

  // A machine of this cluster admits what any other cluster sends, whether or
  // not it could answer itself.
  Vector<std::pair<uint32_t, switchboard_fleet_receive>> receiveRows(void) const
  {
    Vector<std::pair<uint32_t, switchboard_fleet_receive>> rows;
    for (const Peer& peer : peers)
      if (peer.firstEpoch != 0) rows.push_back({uint32_t(peer.route.tag), peer.receive});
    return rows;
  }

  // The programs that receive at the gateway: host ingress and, where the
  // machine has one, the balancer in front of it.
  bool syncHost(BPFProgram *ingress, BPFProgram *balancer) const
  {
    if (!told || ingress == nullptr) return false;
    switchboard_fleet_config config = {};
    config.tag = current.tag;
    if (current.tag != 0) std::memcpy(config.gateway6, current.gateway.v6, sizeof(config.gateway6));
    const auto receiving = receiveRows();
    bool synced = prodigySyncFleetRows(ingress, "flt_send"_ctv, sendRows());
    for (BPFProgram *program : {ingress, balancer})
    {
      if (program == nullptr) continue;
      synced = prodigySyncFleetRows(program, "flt_recv"_ctv, receiving) && synced;
      bool configured = false;
      program->openMap("flt_config"_ctv, [&](int fd) {
        const uint32_t zero = 0;
        configured = fd >= 0 && bpf_map_update_elem(fd, &zero, &config, BPF_ANY) == 0;
      });
      synced = configured && synced;
    }
    return synced;
  }

  // The program that sends for one container. Its grants say what it may reach.
  bool syncContainer(BPFProgram *egress) const
  {
    return told && prodigySyncFleetRows(egress, "flt_send"_ctv, sendRows());
  }

  // Whether the container can send to that cluster this hour.
  static bool containerReaches(BPFProgram *egress, uint8_t tag, int64_t unixMs)
  {
    bool reaches = false;
    if (egress == nullptr) return false;
    egress->openMap("flt_send"_ctv, [&](int fd) {
      const uint32_t key = tag;
      switchboard_fleet_send row = {};
      reaches = fd >= 0 && bpf_map_lookup_elem(fd, &key, &row) == 0 &&
                uint32_t(prodigyFleetWrapEpoch(unixMs)) - row.first_epoch < SWITCHBOARD_FLEET_KEY_EPOCHS;
    });
    return reaches;
  }
};

// The grants of one container's pairings with containers of other clusters.
// containerCrossClusterTCPAllowed in switchboard/kernel/container.tcp.flow.h
// says what they mean.
namespace ProdigyFleetGrants {

// After a pairing ends, both sides have this long to close its connections.
static constexpr uint64_t closingNs = 15'000'000'000ull;

static inline flow_key key(const uint8_t container[16], uint128_t peer, uint16_t servicePort, bool advertisement)
{
  flow_key grant;
  std::memset(&grant, 0, sizeof(grant));
  std::memcpy(grant.srcv6, container, 16);
  std::memcpy(grant.dstv6, &peer, 16);
  grant.port16[advertisement ? 0 : 1] = htons(servicePort);
  grant.proto = IPPROTO_TCP;
  return grant;
}

static inline bool install(BPFProgram *program, const flow_key& grant)
{
  bool installed = false;
  if (program == nullptr) return false;
  program->openMap("ct_tcp_grants"_ctv, [&](int fd) {
    container_tcp_authorization standing = {};
    standing.authorizationExpiresAtNs = CONTAINER_TCP_GRANT_STANDING;
    standing.authorizationLo = 1;
    installed = fd >= 0 && bpf_map_update_elem(fd, &grant, &standing, BPF_ANY) == 0;
  });
  return installed;
}

// Ends every grant that is not in `wanted` and forgets those whose time has
// passed. `closing` counts the ones that still wait for that.
static inline bool retire(BPFProgram *program, Vector<flow_key> wanted, uint64_t monotonicNs, uint32_t& closing)
{
  bool retired = false;
  auto before = [](const flow_key& left, const flow_key& right) { return std::memcmp(&left, &right, sizeof(left)) < 0; };
  std::sort(wanted.begin(), wanted.end(), before);
  if (program == nullptr) return false;
  program->openMap("ct_tcp_grants"_ctv, [&](int fd) {
    if (fd < 0) return;
    retired = true;
    Vector<flow_key> ended;
    flow_key at = {}, next = {};
    for (int result = bpf_map_get_next_key(fd, nullptr, &next); result == 0; result = bpf_map_get_next_key(fd, &at, &next))
    {
      at = next;
      if (!std::binary_search(wanted.begin(), wanted.end(), at, before)) ended.push_back(at);
    }
    for (const flow_key& grant : ended)
    {
      container_tcp_authorization held = {};
      if (bpf_map_lookup_elem(fd, &grant, &held) != 0) continue;
      if (held.authorizationExpiresAtNs != CONTAINER_TCP_GRANT_STANDING && held.authorizationExpiresAtNs <= monotonicNs)
      {
        retired = (bpf_map_delete_elem(fd, &grant) == 0 || errno == ENOENT) && retired;
        continue;
      }
      closing += 1;
      if (held.authorizationExpiresAtNs != CONTAINER_TCP_GRANT_STANDING) continue;
      held.authorizationExpiresAtNs = monotonicNs + closingNs;
      retired = bpf_map_update_elem(fd, &grant, &held, BPF_EXIST) == 0 && retired;
    }
  });
  return retired;
}

} // namespace ProdigyFleetGrants
