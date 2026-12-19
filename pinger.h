#include <networking/includes.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/msg.h>
#include <networking/message.h>
#include <networking/icmp.h>
#include <prodigy/machine.pinger.timer.h>
#include <services/debug.h>
#include <services/time.h>

#pragma once

class PingSubscriber {
public:

  virtual void machinePingable(MachineBase *machine) = 0;
  virtual void machineUnpingable(MachineBase *machine) = 0;
};

class MachinePinger : public ICMPSocket, public RingInterface, public RecvmsgMultishoter {
private:

  class Pingee {
  public:

    MachineBase *machine;

    uint32_t nOutstanding = 0;

    // one of these is non-zero
    int64_t untilMs = 0;
    uint32_t nRemaining = 0;
    bool finiteCount = false;

    // basic rate limiting / backoff scheduling
    int64_t nextMs = 0; // earliest time to send next ping

    bool indefinitely(void)
    {
      return (untilMs == 0 && finiteCount == false);
    }
  };

#define IP_DF 0x4000

  constexpr static inline uint32_t ping_interval_ms = 250;

public:

  using ICMPMessage = msg<0, sizeof(struct iphdr) + sizeof(struct icmphdr)>;

private:

  Pool<ICMPMessage, true> pool {256};
  bytell_hash_map<uint32_t, Pingee *> pingeesByPrivate4;

  PingSubscriber *subscriber = nullptr;
  uint32_t src = 0;
  // Replies are matched on this identifier, so another process's echo
  // traffic on the same raw socket never counts as our pong.
  uint16_t echoID = 0;
  uint16_t nextEchoSequence = 0;
  bool ringConfigured = false;
  bool loggedSendFailure = false;
  MachinePingerTimer timer;

  static void timerTick(void *context)
  {
    static_cast<MachinePinger *>(context)->sendPings();
  }

  static void timerFailure(void *context, int result)
  {
    static_cast<MachinePinger *>(context)->timerFailed(result);
  }

  Pingee *createPingee(MachineBase *machine)
  {
    if (auto it = pingeesByPrivate4.find(machine->private4); it != pingeesByPrivate4.end())
    {
      Pingee *pingee = it->second;
      pingee->machine = machine;
      pingee->nOutstanding = 0;
      pingee->untilMs = 0;
      pingee->nRemaining = 0;
      pingee->finiteCount = false;
      pingee->nextMs = 0;
      return pingee;
    }

    Pingee *pingee = new Pingee();
    pingee->machine = machine;
    pingee->finiteCount = false;
    pingee->nRemaining = 0;
    pingee->nextMs = 0;
    pingeesByPrivate4.emplace(machine->private4, pingee);

    if (pingeesByPrivate4.size() == 1)
    {
      timer.start();
    }

    return pingee;
  }

public:

  MachinePinger()
      : echoID(uint16_t(Random::generateNumberWithNBits<16, uint32_t>())),
        timer(this, timerTick, timerFailure, ping_interval_ms)
  {}

  ~MachinePinger()
  {
    RingDispatcher::eraseMultiplexee(this);

    if (isFixedFile && fslot >= 0 && Ring::getRingFD() > 0)
    {
      Ring::queueCloseRaw(fslot);
      fslot = -1;
    }
    else if (isFixedFile == false && fd >= 0)
    {
      ::close(fd);
      fd = -1;
    }

    isFixedFile = false;

    for (auto& [private4, pingee] : pingeesByPrivate4)
    {
      (void)private4;
      delete pingee;
    }
    pingeesByPrivate4.clear();
  }

  // RFC 1071 internet checksum. Sums the bytes as big-endian 16-bit words and
  // returns the complement in network byte order, ready to store in a header.
  // Summing a header that already holds its correct checksum returns 0.
  static uint16_t internetChecksum(const uint8_t *data, size_t length)
  {
    uint32_t sum = 0;
    for (size_t i = 0; i < length; i += 2)
    {
      sum += (uint32_t(data[i]) << 8) | (i + 1 < length ? uint32_t(data[i + 1]) : 0u);
    }
    while (sum >> 16)
    {
      sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return htons(uint16_t(~sum));
  }

  // Builds a complete echo request in a (possibly recycled) pool message:
  // every header field, the destination address and the payload length.
  static void buildEchoRequest(ICMPMessage& message, uint32_t source, uint32_t destination, uint16_t id, uint16_t sequence)
  {
    message.reset();

    struct iphdr *ip_hdr = (struct iphdr *)message.payload();
    ip_hdr->ihl = 5; // Header length (5 words, 20 bytes)
    ip_hdr->version = 4;
    ip_hdr->tos = 0;
    ip_hdr->tot_len = htons(sizeof(struct iphdr) + sizeof(struct icmphdr));
    ip_hdr->id = 0;
    ip_hdr->frag_off = htons(IP_DF); // don't frag
    ip_hdr->ttl = 64;
    ip_hdr->protocol = IPPROTO_ICMP;
    ip_hdr->check = 0;
    ip_hdr->saddr = source;
    ip_hdr->daddr = destination;
    ip_hdr->check = internetChecksum((const uint8_t *)ip_hdr, sizeof(*ip_hdr));

    struct icmphdr *icmp_hdr = (struct icmphdr *)(message.payload() + sizeof(struct iphdr));
    icmp_hdr->type = ICMP_ECHO;
    icmp_hdr->code = 0;
    icmp_hdr->checksum = 0;
    icmp_hdr->un.echo.id = htons(id);
    icmp_hdr->un.echo.sequence = htons(sequence);
    icmp_hdr->checksum = internetChecksum((const uint8_t *)icmp_hdr, sizeof(struct icmphdr));

    // A raw socket needs the destination even though the IP header names it.
    struct sockaddr_in *destinationAddress = message.address<struct sockaddr_in>();
    destinationAddress->sin_family = AF_INET;
    destinationAddress->sin_port = 0;
    destinationAddress->sin_addr.s_addr = destination;
    message.setAddrLen(sizeof(struct sockaddr_in));

    message.setPayloadLen(sizeof(struct iphdr) + sizeof(struct icmphdr));
  }

  // Accepts only a well-formed IPv4 ICMP echo reply carrying our identifier.
  // The raw socket receives every ICMP packet addressed to this host, including
  // unreachable errors and other processes' traffic from the same source.
  static bool parseEchoReply(const uint8_t *packet, size_t length, uint16_t id, uint32_t& source)
  {
    source = 0;
    if (packet == nullptr || length < sizeof(struct iphdr))
    {
      return false;
    }
    const struct iphdr *ip_hdr = reinterpret_cast<const struct iphdr *>(packet);
    const size_t headerBytes = size_t(ip_hdr->ihl) * 4;
    if (ip_hdr->version != 4 || headerBytes < sizeof(struct iphdr) || ip_hdr->protocol != IPPROTO_ICMP ||
        length < headerBytes + sizeof(struct icmphdr))
    {
      return false;
    }
    const struct icmphdr *icmp_hdr = reinterpret_cast<const struct icmphdr *>(packet + headerBytes);
    if (icmp_hdr->type != ICMP_ECHOREPLY || icmp_hdr->code != 0 || icmp_hdr->un.echo.id != htons(id))
    {
      return false;
    }
    source = ip_hdr->saddr;
    return true;
  }

  uint16_t echoIdentifier(void) const
  {
    return echoID;
  }

  // The IP header is built by hand, so the socket must carry IP_HDRINCL.
  // ICMPSocket::configure() sets it; this pinger's own configure() hides that
  // overload, so call it explicitly and confirm the option took effect.
  bool enableHeaderInclude(void)
  {
    if (isFixedFile || fd < 0)
    {
      return false;
    }
    ICMPSocket::configure();
    int on = 0;
    socklen_t length = sizeof(on);
    return getsockopt(fd, IPPROTO_IP, IP_HDRINCL, &on, &length) == 0 && on != 0;
  }

  void sendPing(Pingee *pingee)
  {
    pingee->nOutstanding += 1;

    ICMPMessage *message = pool.get();
    buildEchoRequest(*message, src, pingee->machine->private4, echoID, nextEchoSequence++);

    if (Ring::queueSendmsg(this, reinterpret_cast<msghdr *>(message)) == 0)
    {
      // Nothing was queued, so no completion will return the message.
      pool.relinquish(message);
      noteSendFailure(-EBADF);
    }

    if (pingee->finiteCount && pingee->nRemaining > 0)
    {
      pingee->nRemaining -= 1;
    }

    int64_t jitter = Random::generateNumberWithNBits<16, uint32_t>() % 50;
    pingee->nextMs = Time::now<TimeResolution::ms>() + ping_interval_ms + jitter;
  }

  void noteSendFailure(int result)
  {
    // A failed send leaves the ping outstanding, so the pingee is reported
    // unpingable when its attempts run out. Log the first failure only.
    if (loggedSendFailure == false)
    {
      loggedSendFailure = true;
      basics_log("MachinePinger echo send failed result=%d\n", result);
    }
  }

  void pingSent(struct msghdr *msg, int result)
  {
    if (result < 0)
    {
      noteSendFailure(result);
    }

    ICMPMessage *message = reinterpret_cast<ICMPMessage *>(msg);

    pool.relinquish(message);
  }

  void receivePing(uint32_t source)
  {
    // Match the source address read from the IP header.
    auto it = pingeesByPrivate4.find(source);

    if (it != pingeesByPrivate4.end())
    {
      Pingee *pingee = it->second;
      pingee->nOutstanding = 0;

      if (pingee->indefinitely() == false)
      {
        MachineBase *machine = pingee->machine;
        delete pingee;
        pingeesByPrivate4.erase(it);
        if (pingeesByPrivate4.size() == 0)
        {
          timer.stop();
        }

        PingSubscriber *recipient = subscriber;
        recipient->machinePingable(machine);
      }
    }
  }

  void sendPings(void)
  {
    int64_t nowMs = Time::now<TimeResolution::ms>();
    Vector<MachineBase *> unpingable;

    for (auto it = pingeesByPrivate4.begin(); it != pingeesByPrivate4.end();)
    {
      Pingee *pingee = it->second;
      bool erase = false;

      if (pingee->untilMs > 0 && nowMs >= pingee->untilMs)
      {
        if (pingee->nOutstanding > 0)
        {
          unpingable.push_back(pingee->machine);
        }

        erase = true;
      }
      else if (pingee->nextMs <= nowMs)
      {
        if (pingee->finiteCount)
        {
          if (pingee->nRemaining == 0)
          {
            if (pingee->nOutstanding > 0)
            {
              unpingable.push_back(pingee->machine);
            }

            erase = true;
          }
          else
          {
            sendPing(pingee);
          }
        }
        else
        {
          sendPing(pingee);
        }
      }

      if (erase)
      {
        delete pingee;
        auto eraseIt = it++;
        pingeesByPrivate4.erase(eraseIt);
      }
      else
      {
        ++it;
      }
    }

    if (pingeesByPrivate4.size() == 0)
    {
      timer.stop();
    }

    PingSubscriber *recipient = subscriber;
    for (MachineBase *machine : unpingable)
    {
      recipient->machineUnpingable(machine);
    }
  }

  void timerFailed(int result)
  {
    basics_log("MachinePinger multishot timer failed result=%d\n", result);

    Vector<MachineBase *> unpingable;
    unpingable.reserve(pingeesByPrivate4.size());
    for (const auto& [private4, pingee] : pingeesByPrivate4)
    {
      (void)private4;
      unpingable.push_back(pingee->machine);
      delete pingee;
    }
    pingeesByPrivate4.clear();

    PingSubscriber *recipient = subscriber;
    for (MachineBase *machine : unpingable)
    {
      recipient->machineUnpingable(machine);
    }
  }

  void pingMachine(MachineBase *machine)
  {
    Pingee *pingee = createPingee(machine);

    pingee->finiteCount = false;
    pingee->nRemaining = 0;

    sendPing(pingee);
  }

  void pingMachineN(MachineBase *machine, uint32_t nTimes)
  {
    Pingee *pingee = createPingee(machine);
    pingee->finiteCount = true;
    pingee->nRemaining = nTimes;

    sendPing(pingee);
  }

  void pingMachineUntil(MachineBase *machine, int64_t nMs)
  {
    Pingee *pingee = createPingee(machine);
    pingee->untilMs = nMs + Time::now<TimeResolution::ms>();
    pingee->finiteCount = false;
    pingee->nRemaining = 0;

    sendPing(pingee);
  }

  void removeMachine(MachineBase *machine)
  {
    if (auto it = pingeesByPrivate4.find(machine->private4); it != pingeesByPrivate4.end())
    {
      Pingee *pingee = it->second;
      delete pingee;
      pingeesByPrivate4.erase(it);

      if (pingeesByPrivate4.size() == 0)
      {
        timer.stop();
      }
    }
  }

  // Returns false when the raw socket is unusable; probes then expire and are
  // reported unpingable, which never justifies a failover.
  bool configure(PingSubscriber *_subscriber, uint32_t ourPrivate4)
  {
    subscriber = _subscriber;
    src = ourPrivate4;
    if (ringConfigured)
    {
      return true;
    }

    // Set before the fixed-file install relinquishes the process fd.
    if (enableHeaderInclude() == false)
    {
      basics_log("MachinePinger raw socket unavailable or IP_HDRINCL refused fd=%d errno=%d\n", fd, errno);
      return false;
    }

    RingDispatcher::installMultiplexee(this, this);
    Ring::installFDIntoFixedFileSlot(this);

    // Room for IP options on a reply; longer packets are truncated and
    // rejected by parseEchoReply.
    bgid = Ring::createBufferRing(sizeof(struct io_uring_recvmsg_out) + 60 + sizeof(struct icmphdr), 256);
    Ring::queueRecvmsgMultishot(this);
    ringConfigured = true;
    return true;
  }

  void recvmsgMultishotHandler(void *socket, struct io_uring_recvmsg_out *package, int result, bool mustRefresh)
  {
    uint32_t source = 0;
    bool received = false;
    if (result > 0 && package)
    {
      const uint8_t *payload = reinterpret_cast<const uint8_t *>(io_uring_recvmsg_payload(package, &msgh));
      const size_t length = io_uring_recvmsg_payload_length(package, result, &msgh);
      received = parseEchoReply(payload, length, echoID, source);
    }

    if (package)
    {
      Ring::relinquishBufferToRing(this, reinterpret_cast<uint8_t *>(package));
    }
    if (mustRefresh)
    {
      Ring::queueRecvmsgMultishot(this);
    }
    if (received)
    {
      receivePing(source);
    }
  }

  void sendmsgHandler(void *socket, struct msghdr *msg, int result)
  {
    pingSent(msg, result);
  }

};
