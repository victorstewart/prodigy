#pragma once

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>

#include <bpf/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <ebpf/interface.h>

static inline bool switchboardGatewayMACUsable(const uint8_t mac[ETH_ALEN])
{
  return (mac[0] & 1u) == 0 && std::any_of(mac, mac + ETH_ALEN, [](uint8_t octet) { return octet != 0; });
}

// Writes a program's copy of the gateway MAC. An unresolved one never replaces
// the copy that a retained program still forwards with.
static inline void switchboardSyncGatewayMAC(BPFProgram *program, const uint8_t mac[ETH_ALEN])
{
  if (program == nullptr || switchboardGatewayMACUsable(mac) == false)
  {
    return;
  }
  program->openMap("gw_mac_map"_ctv, [&](int mapFD) -> void {
    const uint32_t zero = 0;
    if (mapFD >= 0)
    {
      (void)bpf_map_update_elem(mapFD, &zero, mac, BPF_ANY);
    }
  });
}

// Asks an IPv4 gateway for its MAC without blocking the caller: ask() sends
// the ARP request and answered(), some time later, reads what arrived.
class SwitchboardGatewayMACQuery {
public:

  struct __attribute__((packed)) Frame {
    uint8_t destination[ETH_ALEN];
    uint8_t source[ETH_ALEN];
    uint16_t etherType;
    uint16_t hardwareType;
    uint16_t protocolType;
    uint8_t hardwareBytes;
    uint8_t protocolBytes;
    uint16_t operation;
    uint8_t senderMAC[ETH_ALEN];
    uint32_t sender4;
    uint8_t targetMAC[ETH_ALEN];
    uint32_t target4;
  };
  static_assert(sizeof(Frame) == 42);

  static Frame request(const uint8_t ownMAC[ETH_ALEN], uint32_t own4, uint32_t gateway4)
  {
    Frame frame = {};
    std::memset(frame.destination, 0xff, sizeof(frame.destination));
    std::memcpy(frame.source, ownMAC, sizeof(frame.source));
    frame.etherType = htons(ETH_P_ARP);
    frame.hardwareType = htons(1); // Ethernet
    frame.protocolType = htons(ETH_P_IP);
    frame.hardwareBytes = ETH_ALEN;
    frame.protocolBytes = sizeof(gateway4);
    frame.operation = htons(1); // request
    std::memcpy(frame.senderMAC, ownMAC, sizeof(frame.senderMAC));
    frame.sender4 = own4;
    frame.target4 = gateway4;
    return frame;
  }

  // The MAC that a received frame gives for the gateway.
  static bool answers(const uint8_t *bytes, size_t size, uint32_t gateway4, uint8_t mac[ETH_ALEN])
  {
    Frame frame = {};
    if (size < sizeof(frame))
    {
      return false;
    }
    std::memcpy(&frame, bytes, sizeof(frame));
    if (frame.etherType != htons(ETH_P_ARP) || frame.protocolType != htons(ETH_P_IP) || frame.hardwareBytes != ETH_ALEN ||
        frame.protocolBytes != sizeof(gateway4) || frame.operation != htons(2) || frame.sender4 != gateway4 ||
        switchboardGatewayMACUsable(frame.senderMAC) == false)
    {
      return false;
    }
    std::memcpy(mac, frame.senderMAC, sizeof(frame.senderMAC));
    return true;
  }

  SwitchboardGatewayMACQuery() = default;
  // Takes a socket that already asked.
  explicit SwitchboardGatewayMACQuery(int askedFD) : fd(askedFD) {}
  SwitchboardGatewayMACQuery(const SwitchboardGatewayMACQuery&) = delete;
  SwitchboardGatewayMACQuery& operator=(const SwitchboardGatewayMACQuery&) = delete;
  ~SwitchboardGatewayMACQuery() { close(); }

  void close(void)
  {
    if (fd >= 0) (void)::close(fd);
    fd = -1;
  }

  bool ask(int ifindex, const uint8_t ownMAC[ETH_ALEN], uint32_t own4, uint32_t gateway4)
  {
    close();
    // Protocol 0 receives nothing until bind() names this interface.
    fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    struct sockaddr_ll link = {};
    link.sll_family = AF_PACKET;
    link.sll_protocol = htons(ETH_P_ARP);
    link.sll_ifindex = ifindex;
    link.sll_halen = ETH_ALEN;
    std::memset(link.sll_addr, 0xff, ETH_ALEN);
    const Frame frame = request(ownMAC, own4, gateway4);
    if (fd >= 0 && ::bind(fd, reinterpret_cast<const struct sockaddr *>(&link), sizeof(link)) == 0 &&
        ::sendto(fd, &frame, sizeof(frame), 0, reinterpret_cast<const struct sockaddr *>(&link), sizeof(link)) == ssize_t(sizeof(frame)))
    {
      return true;
    }
    close();
    return false;
  }

  // Reads the answers and closes the query. While the MAC in use is still
  // answered for, another router's answer does not replace it.
  bool answered(uint32_t gateway4, const uint8_t current[ETH_ALEN], uint8_t mac[ETH_ALEN])
  {
    bool found = false;
    uint8_t bytes[128] = {};
    for (uint32_t frames = 0; fd >= 0 && frames < 4096; ++frames)
    {
      const ssize_t received = ::recv(fd, bytes, sizeof(bytes), 0);
      if (received < 0 && errno == EINTR) continue;
      if (received < 0) break;
      uint8_t candidate[ETH_ALEN] = {};
      if (answers(bytes, size_t(received), gateway4, candidate) == false) continue;
      const bool inUse = std::memcmp(candidate, current, sizeof(candidate)) == 0;
      if (found == false || inUse) std::memcpy(mac, candidate, sizeof(candidate));
      found = true;
      if (inUse) break;
    }
    close();
    return found;
  }

private:

  int fd = -1;
};
