#include <limits.h>
#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>

#include <bpf/libbpf.h>
#include <ebpf/common/structs.h>

#include <prodigy/neuron/neuron.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/quic.cid.generator.h>
#include <switchboard/common/checksum.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/overlay.route.h>

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <linux/pkt_cls.h>
#include <linux/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/if.h>
#include <sys/stat.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      std::fprintf(stderr, "PASS: %s\n", name);
    }
    else
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }

  bool require(bool condition, const char *name)
  {
    expect(condition, name);
    return condition;
  }
};

class ScopedRuntimeSyncRing final : public TimeoutDispatcher {
public:
  RingDispatcher dispatcher {false};
  RingInterface *savedInterfacer = nullptr;
  RingLifecycle *savedLifecycler = nullptr;
  RingDispatcher *savedDispatcher = nullptr;
  TimeoutPacket retry = {};
  std::function<bool()> ready = {};
  uint32_t retries = 0;
  bool complete = false;
  bool timedOut = false;

  ScopedRuntimeSyncRing()
  {
    savedInterfacer = Ring::interfacer;
    savedLifecycler = Ring::lifecycler;
    savedDispatcher = RingDispatcher::dispatcher;
    RingDispatcher::dispatcher = &dispatcher;
    Ring::interfacer = &dispatcher;
    Ring::lifecycler = &dispatcher;
    Ring::exit = false;
    Ring::shuttingDown = false;
    Ring::createRing(64, 128, 8, 2, -1, -1, 8);
    retry.dispatcher = this;
  }

  ~ScopedRuntimeSyncRing()
  {
    Ring::shutdownForExec();
    Ring::interfacer = savedInterfacer;
    Ring::lifecycler = savedLifecycler;
    RingDispatcher::dispatcher = savedDispatcher;
    Ring::exit = false;
    Ring::shuttingDown = false;
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet != &retry) return;
    if (ready && ready())
    {
      complete = true;
      Ring::exit = true;
    }
    else if (++retries < 500)
    {
      retry.clear();
      retry.setTimeoutMs(1);
      Ring::queueTimeout(&retry);
    }
    else
    {
      timedOut = true;
      Ring::exit = true;
    }
  }

  bool runUntil(std::function<bool()> condition)
  {
    if (condition()) return true;
    ready = std::move(condition);
    retry.clear();
    retry.setTimeoutMs(1);
    Ring::queueTimeout(&retry);
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    ready = {};
    return complete && timedOut == false;
  }
};

static IPPrefix makePrefix(const char *cidr)
{
  const char *slash = std::strrchr(cidr, '/');
  if (slash == nullptr)
  {
    std::fprintf(stderr, "unable to parse cidr: %s\n", cidr);
    std::abort();
  }

  String addressText = {};
  addressText.assign(cidr, uint64_t(slash - cidr));

  IPPrefix prefix = {};
  if (ClusterMachine::parseIPAddressLiteral(addressText, prefix.network) == false)
  {
    std::fprintf(stderr, "unable to parse cidr address: %s\n", cidr);
    std::abort();
  }

  prefix.cidr = uint8_t(std::strtoul(slash + 1, nullptr, 10));
  return prefix;
}

template <typename Key, typename Value>
static bool lookupProgramMapElement(BPFProgram& program, StringType auto&& mapName, const Key& key, Value& value)
{
  bool found = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    if (mapFD < 0)
    {
      return;
    }

    found = (bpf_map_lookup_elem(mapFD, &key, &value) == 0);
  });

  return found;
}

template <typename Key, typename Value>
static bool updateProgramMapElement(BPFProgram& program, StringType auto&& mapName, const Key& key, const Value& value)
{
  bool updated = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    if (mapFD < 0)
    {
      return;
    }

    updated = (bpf_map_update_elem(mapFD, &key, &value, BPF_ANY) == 0);
  });

  return updated;
}

template <typename Key>
static bool deleteProgramMapElement(BPFProgram& program, StringType auto&& mapName, const Key& key)
{
  bool removed = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    removed = mapFD >= 0 && bpf_map_delete_elem(mapFD, &key) == 0;
  });
  return removed;
}

static bool programHasMap(BPFProgram& program, StringType auto&& mapName)
{
  bool found = false;
  program.openMap(mapName, [&](int mapFD) -> void {
    found = mapFD >= 0;
  });
  return found;
}

static switchboard_wormhole_egress_key makeWormholeEgressKey(uint8_t datacenterPrefix,
                                                             uint32_t containerKey,
                                                             uint16_t containerPort,
                                                             uint8_t proto)
{
  switchboard_wormhole_egress_key key;
  std::memset(&key, 0, sizeof(key));
  key.container[0] = datacenterPrefix;
  key.container[1] = static_cast<uint8_t>((containerKey >> 16) & 0xFF);
  key.container[2] = static_cast<uint8_t>((containerKey >> 8) & 0xFF);
  key.container[3] = static_cast<uint8_t>(containerKey & 0xFF);
  key.container[4] = static_cast<uint8_t>((containerKey >> 24) & 0xFF);
  key.port = htons(containerPort);
  key.proto = proto;
  return key;
}

static Vector<uint8_t> makeIPv6UDPFrame(const char *srcIPv6,
                                        const char *dstIPv6,
                                        uint16_t sourcePort,
                                        uint16_t destPort,
                                        bool includeEthernet)
{
  const size_t ethBytes = includeEthernet ? sizeof(struct ethhdr) : 0u;
  Vector<uint8_t> frame = {};
  frame.resize(ethBytes + sizeof(struct ipv6hdr) + sizeof(struct udphdr));
  std::memset(frame.data(), 0, frame.size());

  if (includeEthernet)
  {
    struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
    eth->h_proto = bpf_htons(ETH_P_IPV6);
  }

  struct ipv6hdr *ip6h = reinterpret_cast<struct ipv6hdr *>(frame.data() + ethBytes);
  ip6h->version = 6;
  ip6h->nexthdr = IPPROTO_UDP;
  ip6h->payload_len = htons(sizeof(struct udphdr));
  if (inet_pton(AF_INET6, srcIPv6, ip6h->saddr.s6_addr) != 1 || inet_pton(AF_INET6, dstIPv6, ip6h->daddr.s6_addr) != 1)
  {
    std::fprintf(stderr, "unable to build ipv6 test frame\n");
    std::abort();
  }

  struct udphdr *udph = reinterpret_cast<struct udphdr *>(frame.data() + ethBytes + sizeof(struct ipv6hdr));
  udph->source = htons(sourcePort);
  udph->dest = htons(destPort);
  udph->len = htons(sizeof(struct udphdr));
  return frame;
}

static void parseIPv6Bytes(const char *text, uint8_t out[16])
{
  if (inet_pton(AF_INET6, text, out) != 1)
  {
    std::fprintf(stderr, "unable to parse ipv6 test address: %s\n", text);
    std::abort();
  }
}

static __u16 checksumIPv6Transport(const uint8_t source[16],
                                   const uint8_t destination[16],
                                   uint8_t protocol,
                                   const void *segment,
                                   size_t segmentBytes,
                                   size_t checksumOffset)
{
  uint64_t sum = 0;
  auto accumulate = [&](const void *value, size_t bytes, size_t zeroOffset = SIZE_MAX) -> void {
    const uint8_t *data = static_cast<const uint8_t *>(value);
    for (size_t offset = 0; offset < bytes; offset += 2)
    {
      if (offset == zeroOffset)
      {
        continue;
      }
      sum += uint64_t(data[offset]) << 8;
      if (offset + 1 < bytes)
      {
        sum += data[offset + 1];
      }
    }
  };

  accumulate(source, 16);
  accumulate(destination, 16);
  const uint8_t length[4] = {
      uint8_t(segmentBytes >> 24),
      uint8_t(segmentBytes >> 16),
      uint8_t(segmentBytes >> 8),
      uint8_t(segmentBytes)};
  const uint8_t nextHeader[4] = {0, 0, 0, protocol};
  accumulate(length, sizeof(length));
  accumulate(nextHeader, sizeof(nextHeader));
  accumulate(segment, segmentBytes, checksumOffset);

  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  __u16 checksum = __u16(~sum);
  return htons(checksum == 0 ? 0xffffu : checksum);
}

static in_addr parseIPv4Address(const char *text)
{
  in_addr address = {};
  if (inet_pton(AF_INET, text, &address) != 1)
  {
    std::fprintf(stderr, "unable to parse ipv4 test address: %s\n", text);
    std::abort();
  }

  return address;
}

static switchboard_wormhole_egress4_key makeWormholeEgress4Key(const char *sourceIPv4,
                                                               uint16_t containerPort,
                                                               uint8_t proto)
{
  switchboard_wormhole_egress4_key key;
  std::memset(&key, 0, sizeof(key));
  key.addr = parseIPv4Address(sourceIPv4).s_addr;
  key.port = htons(containerPort);
  key.proto = proto;
  return key;
}

// These synthetic frames have no Neuron to install their exact source binding.
static bool bindFixtureWhiteholeSource(BPFProgram& program, const char *address, bool ipv6, uint8_t proto, uint16_t port)
{
  portal_definition source = {};
  if (ipv6)
  {
    parseIPv6Bytes(address, reinterpret_cast<uint8_t *>(source.addr6));
  }
  else
  {
    source.addr4 = parseIPv4Address(address).s_addr;
  }
  source.proto = proto;
  source.port = htons(port);
  switchboard_whitehole_binding binding = {};
  binding.container.hasID = true;
  constexpr uint8_t owner[] = {1, 0, 0, 1, 2};
  std::memcpy(binding.container.value, owner, sizeof(owner));
  binding.nonce = 1;
  return updateProgramMapElement(program, "whiteholes"_ctv, source, binding);
}

static Vector<uint8_t> makeIPv4L4FrameWithPayload(const char *srcIPv4,
                                                  const char *dstIPv4,
                                                  uint8_t proto,
                                                  uint16_t sourcePort,
                                                  uint16_t destPort,
                                                  const Vector<uint8_t>& payload)
{
  const size_t l4Size = (proto == IPPROTO_TCP) ? sizeof(struct tcphdr) : sizeof(struct udphdr);
  Vector<uint8_t> frame = {};
  frame.resize(sizeof(struct ethhdr) + sizeof(struct iphdr) + l4Size + payload.size());
  std::memset(frame.data(), 0, frame.size());

  struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
  eth->h_proto = bpf_htons(ETH_P_IP);

  struct iphdr *ip4 = reinterpret_cast<struct iphdr *>(eth + 1);
  ip4->version = 4;
  ip4->ihl = 5;
  ip4->ttl = 64;
  ip4->protocol = proto;
  ip4->tot_len = htons(static_cast<uint16_t>(sizeof(struct iphdr) + l4Size + payload.size()));
  ip4->saddr = parseIPv4Address(srcIPv4).s_addr;
  ip4->daddr = parseIPv4Address(dstIPv4).s_addr;

  uint8_t *l4 = reinterpret_cast<uint8_t *>(ip4 + 1);
  if (proto == IPPROTO_TCP)
  {
    struct tcphdr *tcph = reinterpret_cast<struct tcphdr *>(l4);
    tcph->source = htons(sourcePort);
    tcph->dest = htons(destPort);
    tcph->doff = 5;
    tcph->syn = 1;
    std::memcpy(tcph + 1, payload.data(), payload.size());
  }
  else
  {
    struct udphdr *udph = reinterpret_cast<struct udphdr *>(l4);
    udph->source = htons(sourcePort);
    udph->dest = htons(destPort);
    udph->len = htons(static_cast<uint16_t>(sizeof(struct udphdr) + payload.size()));
    std::memcpy(udph + 1, payload.data(), payload.size());
  }

  return frame;
}

static Vector<uint8_t> makeIPv6L4FrameWithPayload(const char *srcIPv6,
                                                  const char *dstIPv6,
                                                  uint8_t proto,
                                                  uint16_t sourcePort,
                                                  uint16_t destPort,
                                                  const Vector<uint8_t>& payload,
                                                  bool includeEthernet)
{
  const size_t ethBytes = includeEthernet ? sizeof(struct ethhdr) : 0u;
  const size_t l4Size = (proto == IPPROTO_TCP) ? sizeof(struct tcphdr) : sizeof(struct udphdr);
  Vector<uint8_t> frame = {};
  frame.resize(ethBytes + sizeof(struct ipv6hdr) + l4Size + payload.size());
  std::memset(frame.data(), 0, frame.size());

  if (includeEthernet)
  {
    struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
    eth->h_proto = bpf_htons(ETH_P_IPV6);
  }

  struct ipv6hdr *ip6h = reinterpret_cast<struct ipv6hdr *>(frame.data() + ethBytes);
  ip6h->version = 6;
  ip6h->nexthdr = proto;
  ip6h->hop_limit = 64;
  ip6h->payload_len = htons(static_cast<uint16_t>(l4Size + payload.size()));
  parseIPv6Bytes(srcIPv6, ip6h->saddr.s6_addr);
  parseIPv6Bytes(dstIPv6, ip6h->daddr.s6_addr);

  uint8_t *l4 = frame.data() + ethBytes + sizeof(struct ipv6hdr);
  if (proto == IPPROTO_TCP)
  {
    struct tcphdr *tcph = reinterpret_cast<struct tcphdr *>(l4);
    tcph->source = htons(sourcePort);
    tcph->dest = htons(destPort);
    tcph->doff = 5;
    tcph->syn = 1;
    std::memcpy(tcph + 1, payload.data(), payload.size());
    tcph->check = checksumIPv6Transport(
        ip6h->saddr.s6_addr,
        ip6h->daddr.s6_addr,
        IPPROTO_TCP,
        tcph,
        static_cast<__u32>(sizeof(struct tcphdr) + payload.size()),
        __builtin_offsetof(struct tcphdr, check));
  }
  else
  {
    struct udphdr *udph = reinterpret_cast<struct udphdr *>(l4);
    udph->source = htons(sourcePort);
    udph->dest = htons(destPort);
    udph->len = htons(static_cast<uint16_t>(sizeof(struct udphdr) + payload.size()));
    std::memcpy(udph + 1, payload.data(), payload.size());

    udph->check = checksumIPv6Transport(
        ip6h->saddr.s6_addr,
        ip6h->daddr.s6_addr,
        IPPROTO_UDP,
        udph,
        static_cast<__u32>(sizeof(struct udphdr) + payload.size()),
        __builtin_offsetof(struct udphdr, check));
  }

  return frame;
}

static Vector<uint8_t> makeIPv6UDPFrameWithPayload(const char *srcIPv6,
                                                   const char *dstIPv6,
                                                   uint16_t sourcePort,
                                                   uint16_t destPort,
                                                   const Vector<uint8_t>& payload,
                                                   bool includeEthernet)
{
  return makeIPv6L4FrameWithPayload(srcIPv6, dstIPv6, IPPROTO_UDP, sourcePort, destPort, payload, includeEthernet);
}

static Vector<uint8_t> makeIPv6QuicLongHeaderFrame(const char *srcIPv6,
                                                   const char *dstIPv6,
                                                   uint16_t sourcePort,
                                                   uint16_t destPort,
                                                   uint8_t packetType,
                                                   const ProdigyQuicCID& cid,
                                                   bool includeEthernet)
{
  if (cid.id_len == 0 || cid.id_len > QUIC_CID_LEN)
  {
    std::fprintf(stderr, "invalid quic cid length for test frame: %u\n", unsigned(cid.id_len));
    std::abort();
  }

  const size_t ethBytes = includeEthernet ? sizeof(struct ethhdr) : 0u;
  constexpr size_t quicPayloadBytes = sizeof(struct quic_long_header) + 1u;
  Vector<uint8_t> frame = {};
  frame.resize(ethBytes + sizeof(struct ipv6hdr) + sizeof(struct udphdr) + quicPayloadBytes);
  std::memset(frame.data(), 0, frame.size());

  if (includeEthernet)
  {
    struct ethhdr *eth = reinterpret_cast<struct ethhdr *>(frame.data());
    eth->h_proto = bpf_htons(ETH_P_IPV6);
  }

  struct ipv6hdr *ip6h = reinterpret_cast<struct ipv6hdr *>(frame.data() + ethBytes);
  ip6h->version = 6;
  ip6h->nexthdr = IPPROTO_UDP;
  ip6h->hop_limit = 64;
  ip6h->payload_len = htons(static_cast<uint16_t>(sizeof(struct udphdr) + quicPayloadBytes));
  parseIPv6Bytes(srcIPv6, ip6h->saddr.s6_addr);
  parseIPv6Bytes(dstIPv6, ip6h->daddr.s6_addr);

  struct udphdr *udph = reinterpret_cast<struct udphdr *>(ip6h + 1);
  udph->source = htons(sourcePort);
  udph->dest = htons(destPort);
  udph->len = htons(static_cast<uint16_t>(sizeof(struct udphdr) + quicPayloadBytes));

  struct quic_long_header *quic = reinterpret_cast<struct quic_long_header *>(udph + 1);
  quic->flags = QUIC_V1_LONG_HEADER | packetType;
  quic->version = 1;
  quic->conn_id_lens = cid.id_len;
  std::memcpy(quic->dst_cid, cid.id, cid.id_len);
  *(reinterpret_cast<uint8_t *>(quic + 1)) = 0;

  udph->check = checksumIPv6Transport(
      ip6h->saddr.s6_addr,
      ip6h->daddr.s6_addr,
      IPPROTO_UDP,
      udph,
      static_cast<__u32>(sizeof(struct udphdr) + quicPayloadBytes),
      __builtin_offsetof(struct udphdr, check));

  return frame;
}

static switchboard_wormhole_egress_key makeLookupKeyFromFrame(const Vector<uint8_t>& frame, __be16 protocol)
{
  switchboard_ipv6_skb_layout layout = {};
  if (switchboardResolveIPv6SKBLayout(frame.data(), frame.data() + frame.size(), protocol, &layout) == false)
  {
    std::fprintf(stderr, "unable to resolve ipv6 skb layout for test frame\n");
    std::abort();
  }

  switchboard_wormhole_egress_key key = {};
  const struct ipv6hdr *ip6h = reinterpret_cast<const struct ipv6hdr *>(frame.data() + layout.l3Offset);
  const __be16 *sourcePort = reinterpret_cast<const __be16 *>(frame.data() + layout.sourcePortOffset);
  std::memcpy(key.container, ip6h->saddr.s6_addr + 11, sizeof(key.container));
  key.port = *sourcePort;
  key.proto = ip6h->nexthdr;
  return key;
}

static bool wormholeEgressKeysEqual(const switchboard_wormhole_egress_key& lhs, const switchboard_wormhole_egress_key& rhs)
{
  return std::memcmp(lhs.container, rhs.container, sizeof(lhs.container)) == 0 && lhs.port == rhs.port && lhs.proto == rhs.proto;
}

class NoopNeuronIaaS final : public NeuronIaaS {
public:

  void gatherSelfData(CoroutineStack *, uint128_t& uuid, String& metro, bool& isBrain, EthDevice& eth, IPAddress& private4) override
  {
    uuid = 0;
    metro.clear();
    isBrain = false;
    (void)eth;
    private4 = {};
  }

};

class SwitchboardRingTestAccess {
public:
  static void setBoundaryRouter(Switchboard& board, BPFProgram *program)
  {
    board.bpf_router = program;
  }
};

class OverlayTestNeuron final : public Neuron {
public:

  using Neuron::adoptGatewayMAC;
  using Neuron::readyPrivateOverlayInterfaceIndex;

  NoopNeuronIaaS localIaaS = {};
  uint32_t privateOverlayMTUForTest = 0;
  uint32_t prefixPublicationsForTest = 0;

  void publishOrdinaryPublicForwardingPrefixes(void) override
  {
    prefixPublicationsForTest += 1;
    Neuron::publishOrdinaryPublicForwardingPrefixes();
  }

  uint32_t readyPrivateOverlayMTU() const override
  {
    return privateOverlayMTUForTest;
  }

  OverlayTestNeuron()
  {
    iaas = &localIaaS;
  }

  void pushContainer(Container *container) override
  {
    (void)container;
  }

  void popContainer(Container *container) override
  {
    (void)container;
  }

  bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    if (failureReport)
    {
      failureReport->clear();
    }
    return true;
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    (void)coro;
    (void)deploymentID;
  }

  void seedOverlayRoutingConfigForTest(const SwitchboardOverlayRoutingConfig& config)
  {
    overlayRoutingConfig = config;
    overlayRoutingConfigReceived = true;
  }

  void syncOverlayRoutingProgramsForTest(void)
  {
    syncOverlayRoutingPrograms();
  }

  void forgetIngressOverlayMirrorsForTest(void)
  {
    installedIngressOverlayPeers4 = {};
    installedIngressOverlayPeers6 = {};
  }

  // Serve wormholes through loaded but unattached host programs.
  void serveWormholesForTest(uint32_t ifindex, BPFProgram& balancer, BPFProgram& hostIngress, BPFProgram& hostEgress,
                             const Vector<IPPrefix>& prefixes)
  {
    eth.ifidx = ifindex;
    eth.mtu = 9000;
    tcx_ingress_program = &hostIngress;
    tcx_egress_program = &hostEgress;
    SwitchboardRingTestAccess::setBoundaryRouter(*ensureSwitchboard(), &balancer);
    ensureSwitchboard()->setHostedIngressPrefixes(prefixes);
  }

  void openWormholesForTest(uint32_t containerID, const Vector<Wormhole>& wormholes)
  {
    SwitchboardWormholeOperation operation = {};
    SwitchboardWormholeDesiredState desired = {};
    desired.wormholes = wormholes;
    operation.containerID = containerID;
    (void)prodigyEncodeWormholeDesiredState(desired, operation.desired);
    (void)prodigyComputeWormholeDesiredStateRevision(containerID, operation.desired, operation.revision);
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, operation);
    Message::construct(frame, NeuronTopic::openSwitchboardWormholes, serialized);
    neuronHandler(reinterpret_cast<Message *>(frame.data()));
  }

  void closeWormholesForTest(uint32_t containerID)
  {
    String frame = {};
    Message::construct(frame, NeuronTopic::closeSwitchboardWormholesToContainer, containerID);
    neuronHandler(reinterpret_cast<Message *>(frame.data()));
  }

  bool quiesceWormholesForTest(void)
  {
    return switchboard->quiesceRingPreparationForExec();
  }

  void stopServingWormholesForTest(void)
  {
    // The programs belong to the test and were never attached.
    SwitchboardRingTestAccess::setBoundaryRouter(*switchboard, nullptr);
    tcx_ingress_program = nullptr;
    tcx_egress_program = nullptr;
    switchboard->setHostIngressRouter(nullptr);
    switchboard->setHostEgressRouter(nullptr);
    switchboard.reset();
  }

  void attachPrivateOverlayForTest(uint32_t ifindex)
  {
    privateOverlayEth = std::make_unique<EthDevice>();
    privateOverlayEth->ifidx = ifindex;
    privateOverlayHostRoutingReady = true;
  }

  void dropSwitchboardForTest(void)
  {
    switchboard.reset();
  }

  void registerContainerForTest(Container *container)
  {
    containers.insert_or_assign(container->plan.uuid, container);
  }

  void unregisterContainerForTest(uint128_t uuid)
  {
    containers.erase(uuid);
  }
};

static void testContainerRouterBPFPathsResolveAlongsideExecutable(TestSuite& suite)
{
  String executablePath = {};
  suite.require(prodigyResolveCurrentExecutablePath(executablePath), "container_router_bpf_paths_resolve_current_executable");

  String executableDirectory = {};
  prodigyDirname(executablePath, executableDirectory);

  struct ContainerRouterObject {
    ContainerNetworkAccess networkAccess;
    bool ingress;
    const char *filename;
  };

  constexpr static ContainerRouterObject objects[] = {
      {ContainerNetworkAccess::unrestricted, false, "container.egress.router.ebpf.o"},
      {ContainerNetworkAccess::unrestricted, true, "container.ingress.router.ebpf.o"},
      {ContainerNetworkAccess::declaredOnly, false, "container.egress.router.declared.ebpf.o"},
      {ContainerNetworkAccess::declaredOnly, true, "container.ingress.router.declared.ebpf.o"}};

  for (const ContainerRouterObject& object : objects)
  {
    String resolved = {};
    String failure = {};
    String expected = executableDirectory;
    if (expected.size() > 0 && expected[expected.size() - 1] != '/')
    {
      expected.append('/');
    }
    expected.append(object.filename);

    suite.expect(prodigyResolveContainerRouterBPFPath(object.networkAccess, object.ingress, resolved, &failure),
                 "container_router_bpf_path_resolves_bundled_object");
    suite.expect(resolved.equals(expected), "container_router_bpf_path_uses_executable_directory");
    suite.expect(prodigyFileReadable(resolved), "container_router_bpf_path_is_readable");
    suite.expect(failure.size() == 0, "container_router_bpf_path_keeps_failure_empty");

    // Opening the ELF through libbpf only enumerates its map metadata; this
    // focused path never loads or attaches a BPF program.
    struct bpf_object *bpfObject = bpf_object__open_file(resolved.c_str(), nullptr);
    bool opened = bpfObject != nullptr && libbpf_get_error(bpfObject) == 0;
    if (suite.require(opened, "container_router_bpf_grants_map_opens_offline"))
    {
      struct bpf_map *grants = bpf_object__find_map_by_name(bpfObject, "ct_tcp_grants");
      if (suite.require(grants != nullptr, "container_router_bpf_grants_map_is_present"))
      {
        suite.expect(bpf_map__max_entries(grants) == CONTAINER_SERVICE_PAIRINGS_MAX_ENTRIES,
                     "container_router_bpf_grants_map_supports_authenticated_sessions");
      }
      bpf_object__close(bpfObject);
    }
  }
}

static void testContainerPeerOverlayRoutingSyncPopulatesMapsAndRemovesStaleEntries(TestSuite& suite)
{
  OverlayTestNeuron neuron = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &neuron;

  SwitchboardOverlayRoutingConfig config = {};
  config.containerNetworkViaOverlay = true;
  config.overlaySubnets.push_back(makePrefix("198.18.55.77/12"));
  config.overlaySubnets.push_back(makePrefix("198.16.0.1/12"));
  config.overlaySubnets.push_back(makePrefix("2001:db8:abcd:1234:5678:9abc::1/64"));
  config.overlaySubnets.push_back(makePrefix("2001:db8:abcd:1234::beef/64"));

  SwitchboardOverlayMachineRoute route1 = {};
  route1.machineFragment = switchboardMakeOverlayMachineIdentity(1, 0x000001u);
  route1.nextHop = IPAddress("198.51.100.44", false);
  route1.sourceAddress = IPAddress("198.51.100.10", false);
  route1.useGatewayMAC = true;

  SwitchboardOverlayMachineRoute route2 = {};
  route2.machineFragment = switchboardMakeOverlayMachineIdentity(1, 0x000002u);
  route2.nextHop = IPAddress("2001:db8::44", true);
  route2.sourceAddress = IPAddress("2001:db8::10", true);
  route2.nextHopMAC = "fa:6d:18:7d:9f:5e"_ctv;

  SwitchboardOverlayMachineRoute route3 = {};
  // Same 24-bit machine tag at another datacenter must retain a distinct full
  // route while making the IPv4 low-8 compatibility lookup ambiguous.
  route3.machineFragment = switchboardMakeOverlayMachineIdentity(2, 0x000002u);
  route3.nextHop = IPAddress("2001:db8::45", true);
  route3.sourceAddress = IPAddress("2001:db8::11", true);

  SwitchboardOverlayMachineRoute siteRoute = {};
  siteRoute.machineFragment = switchboardMakeOverlayDatacenterRouteKey(2);
  siteRoute.nextHop = IPAddress("2001:db8::45", true);
  siteRoute.sourceAddress = IPAddress("2001:db8::11", true);
  siteRoute.useGatewayMAC = true;
  SwitchboardOverlayMachineRoute alternateSiteRoute = siteRoute;
  alternateSiteRoute.nextHop = IPAddress("2001:db8::47", true);
  alternateSiteRoute.sourceAddress = IPAddress("2001:db8::13", true);
  route3.useGatewayMAC = true;

  SwitchboardOverlayMachineRoute invalidRoute = {};
  invalidRoute.machineFragment = 0;
  invalidRoute.nextHop = IPAddress("2001:db8::46", true);
  invalidRoute.sourceAddress = IPAddress("2001:db8::12", true);

  config.machineRoutes.push_back(route1);
  config.machineRoutes.push_back(route2);
  config.machineRoutes.push_back(route3);
  config.machineRoutes.push_back(siteRoute);
  config.machineRoutes.push_back(alternateSiteRoute);
  config.machineRoutes.push_back(invalidRoute);

  SwitchboardOverlayHostedIngressRoute hostedIngress4 = {};
  hostedIngress4.prefix = makePrefix("203.0.113.77/32");
  hostedIngress4.machineFragment = route1.machineFragment;
  config.hostedIngressRoutes.push_back(hostedIngress4);

  SwitchboardOverlayHostedIngressRoute hostedIngress6 = {};
  hostedIngress6.prefix = makePrefix("2001:db8:100::c/128");
  hostedIngress6.machineFragment = route2.machineFragment;
  config.hostedIngressRoutes.push_back(hostedIngress6);

  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);
  String ingressObjectPath = {};
  ingressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  BPFProgram ingressProgram = {};
  Container container = {};
  container.plan.uuid = 0x8801;
  container.peer_program = &peerProgram;
  neuron.registerContainerForTest(&container);

  bool peerLoaded = suite.require(peerProgram.load(objectPath, "ct_egress"_ctv),
                                  "container_peer_overlay_sync_loads_egress_router");
  bool ingressLoaded = suite.require(ingressProgram.load(ingressObjectPath, "host_ingress"_ctv),
                                     "container_peer_overlay_sync_loads_host_ingress_router");
  if (peerLoaded && ingressLoaded)
  {
    neuron.tcx_ingress_program = &ingressProgram;
    neuron.seedOverlayRoutingConfigForTest(config);
    neuron.syncOverlayRoutingProgramsForTest();

    suite.expect(programHasMap(ingressProgram, "ovl_peer4"_ctv) && programHasMap(ingressProgram, "ovl_peer6"_ctv),
                 "container_peer_overlay_sync_materializes_peer_auth_maps_only_on_host_ingress");
    suite.expect(programHasMap(peerProgram, "ovl_peer4"_ctv) == false && programHasMap(peerProgram, "ovl_peer6"_ctv) == false,
                 "container_peer_overlay_sync_omits_peer_auth_maps_from_container_egress");

    switchboard_overlay_ingress_peer4_key peer4 = {
        .source = route1.nextHop.v4,
        .destination = route1.sourceAddress.v4,
    };
    switchboard_overlay_ingress_peer6_key retainedPeer6 = {};
    std::memcpy(retainedPeer6.source, route2.nextHop.v6, sizeof(retainedPeer6.source));
    std::memcpy(retainedPeer6.destination, route2.sourceAddress.v6, sizeof(retainedPeer6.destination));
    switchboard_overlay_ingress_peer6_key stalePeer6 = {};
    std::memcpy(stalePeer6.source, route3.nextHop.v6, sizeof(stalePeer6.source));
    std::memcpy(stalePeer6.destination, route3.sourceAddress.v6, sizeof(stalePeer6.destination));
    __u8 peerPresent = 0;
    suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer4"_ctv, peer4, peerPresent) && peerPresent == 1,
                 "container_peer_overlay_sync_installs_exact_ipv4_peer_pair");
    peerPresent = 0;
    suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, retainedPeer6, peerPresent) && peerPresent == 1 &&
                     lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, stalePeer6, peerPresent),
                 "container_peer_overlay_sync_installs_exact_ipv6_peer_pairs");

    switchboard_overlay_config overlayConfig = {};
    peerProgram.getArrayElement("ovl_config"_ctv, 0, overlayConfig);
    suite.expect(overlayConfig.container_network_enabled == 1, "container_peer_overlay_sync_sets_overlay_enabled");

    Vector<switchboard_overlay_prefix4_key> desiredPrefixes4 = {};
    Vector<switchboard_overlay_prefix6_key> desiredPrefixes6 = {};
    switchboardBuildOverlayPrefixKeys(config.overlaySubnets, desiredPrefixes4, desiredPrefixes6);

    __u8 present = 0;
    suite.expect(desiredPrefixes4.size() == 1 && lookupProgramMapElement(peerProgram, "ovl_pfx4"_ctv, desiredPrefixes4[0], present) && present == 1,
                 "container_peer_overlay_sync_populates_ipv4_prefix_map");

    present = 0;
    suite.expect(desiredPrefixes6.size() == 1 && lookupProgramMapElement(peerProgram, "ovl_pfx6"_ctv, desiredPrefixes6[0], present) && present == 1,
                 "container_peer_overlay_sync_populates_ipv6_prefix_map");

    switchboard_overlay_machine_route routeValue = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_mach_full"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(route2.machineFragment),
                                         routeValue),
                 "container_peer_overlay_sync_populates_full_route_map");
    switchboard_overlay_machine_route expectedSiteRoute = {};
    switchboard_overlay_machine_route expectedAlternateSiteRoute = {};
    switchboardBuildOverlayMachineRouteValue(siteRoute, expectedSiteRoute);
    switchboardBuildOverlayMachineRouteValue(alternateSiteRoute, expectedAlternateSiteRoute);
    switchboard_overlay_site_route_set siteRoutes = {};
    const auto containsSiteRoute = [](const switchboard_overlay_site_route_set& routes,
                                      const switchboard_overlay_machine_route& expected) {
      for (uint32_t index = 0; index < routes.count; ++index)
        if (switchboardOverlayMachineRouteEquals(routes.candidates[index], expected)) return true;
      return false;
    };
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_site_rts_v2"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(siteRoute.machineFragment),
                                         siteRoutes) &&
                     siteRoutes.version == SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_VERSION &&
                     siteRoutes.count == 2 &&
                     containsSiteRoute(siteRoutes, expectedSiteRoute) &&
                     containsSiteRoute(siteRoutes, expectedAlternateSiteRoute),
                 "container_peer_overlay_sync_populates_datacenter_v2_route_candidates");
    suite.expect(routeValue.family == SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6, "container_peer_overlay_sync_preserves_route_family");
    suite.expect(routeValue.use_gateway_mac == 0, "container_peer_overlay_sync_preserves_direct_mac_flag");
    suite.expect(std::memcmp(routeValue.next_hop6, route2.nextHop.v6, sizeof(routeValue.next_hop6)) == 0, "container_peer_overlay_sync_preserves_route_next_hop");
    suite.expect(std::memcmp(routeValue.source6, route2.sourceAddress.v6, sizeof(routeValue.source6)) == 0, "container_peer_overlay_sync_preserves_route_source");
    const uint8_t expectedRoute2MAC[6] = {0xfa, 0x6d, 0x18, 0x7d, 0x9f, 0x5e};
    suite.expect(std::memcmp(routeValue.next_hop_mac, expectedRoute2MAC, sizeof(expectedRoute2MAC)) == 0, "container_peer_overlay_sync_preserves_route_direct_mac");

    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_mach_low8"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(route1.machineFragment & 0xFFu),
                                         routeValue),
                 "container_peer_overlay_sync_populates_unique_low8_route");
    suite.expect(routeValue.use_gateway_mac == 1, "container_peer_overlay_sync_preserves_gateway_route_flag");
    routeValue = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_mach_low8"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(route2.machineFragment & 0xFFu),
                                         routeValue) == false,
                 "container_peer_overlay_sync_drops_ambiguous_low8_route");

    switchboard_overlay_hosted_ingress_route4 hostedIngressValue4 = {};
    switchboard_overlay_prefix4_key hostedIngressKey4 = switchboardMakeOverlayPrefix4Key(hostedIngress4.prefix);
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_host4"_ctv,
                                         hostedIngressKey4,
                                         hostedIngressValue4),
                 "container_peer_overlay_sync_populates_ipv4_hosted_ingress_route_map");
    suite.expect(hostedIngressValue4.machine_fragment == hostedIngress4.machineFragment,
                 "container_peer_overlay_sync_preserves_ipv4_hosted_ingress_machine_fragment");

    switchboard_overlay_hosted_ingress_route6 hostedIngressValue6 = {};
    switchboard_overlay_prefix6_key hostedIngressKey6 = switchboardMakeOverlayPrefix6Key(hostedIngress6.prefix);
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_host6"_ctv,
                                         hostedIngressKey6,
                                         hostedIngressValue6),
                 "container_peer_overlay_sync_populates_ipv6_hosted_ingress_route_map");
    suite.expect(hostedIngressValue6.machine_fragment == hostedIngress6.machineFragment,
                 "container_peer_overlay_sync_preserves_ipv6_hosted_ingress_machine_fragment");

    switchboard_overlay_ingress_peer6_key restartStalePeer6 = {};
    parseIPv6Bytes("2001:db8::de", restartStalePeer6.source);
    parseIPv6Bytes("2001:db8::ad", restartStalePeer6.destination);
    peerPresent = 1;
    suite.expect(updateProgramMapElement(ingressProgram, "ovl_peer6"_ctv, restartStalePeer6, peerPresent),
                 "container_peer_overlay_sync_seeds_actual_stale_peer_outside_mirror");
    neuron.forgetIngressOverlayMirrorsForTest();
    neuron.syncOverlayRoutingProgramsForTest();
    suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, restartStalePeer6, peerPresent) == false &&
                     lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, retainedPeer6, peerPresent),
                 "container_peer_overlay_sync_reconciles_actual_map_after_mirror_restart");

    {
      // A successor process inherits the live maps with an empty config and
      // untrusted mirrors. Until the master configures it, setup-time syncs
      // must leave every inherited route and peer authorization in place.
      OverlayTestNeuron successor = {};
      successor.tcx_ingress_program = &ingressProgram;
      successor.syncOverlayRoutingProgramsForTest();
      switchboard_overlay_machine_route inheritedRoute = {};
      suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer4"_ctv, peer4, peerPresent) &&
                       lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, retainedPeer6, peerPresent) &&
                       lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, stalePeer6, peerPresent) &&
                       lookupProgramMapElement(ingressProgram, "ovl_mach_full"_ctv,
                                               switchboardMakeOverlayMachineRouteKey(route2.machineFragment),
                                               inheritedRoute),
                   "container_peer_overlay_sync_successor_keeps_inherited_maps_until_master_config");
      successor.tcx_ingress_program = nullptr;
    }

    {
      // A promoted master resets the Switchboard on its first sync and sends
      // the overlay config only once every machine is accounted for.
      ScopedRuntimeSyncRing ring = {};
      String reset = {};
      Message::appendEcho(reset, static_cast<uint16_t>(NeuronTopic::resetSwitchboardState));
      neuron.neuronHandler(reinterpret_cast<Message *>(reset.data()));
      const auto machineRouteKey = switchboardMakeOverlayMachineRouteKey(route2.machineFragment);
      switchboard_overlay_machine_route keptRoute = {};
      suite.expect(lookupProgramMapElement(peerProgram, "ovl_mach_full"_ctv, machineRouteKey, keptRoute) &&
                       lookupProgramMapElement(ingressProgram, "ovl_mach_full"_ctv, machineRouteKey, keptRoute) &&
                       lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, retainedPeer6, peerPresent),
                   "container_peer_overlay_sync_keeps_routes_across_switchboard_reset");
      neuron.dropSwitchboardForTest();
    }

    SwitchboardOverlayRoutingConfig retained = config;
    retained.machineRoutes.clear();
    retained.machineRoutes.push_back(route1);
    retained.machineRoutes.push_back(route2);
    neuron.seedOverlayRoutingConfigForTest(retained);
    neuron.syncOverlayRoutingProgramsForTest();
    peerPresent = 0;
    suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, retainedPeer6, peerPresent) && peerPresent == 1,
                 "container_peer_overlay_sync_retains_current_peer_pair");
    suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, stalePeer6, peerPresent) == false,
                 "container_peer_overlay_sync_removes_stale_peer_pair");

    SwitchboardOverlayRoutingConfig disabled = {};
    neuron.seedOverlayRoutingConfigForTest(disabled);
    neuron.syncOverlayRoutingProgramsForTest();

    overlayConfig = {};
    peerProgram.getArrayElement("ovl_config"_ctv, 0, overlayConfig);
    suite.expect(overlayConfig.container_network_enabled == 0, "container_peer_overlay_sync_clears_overlay_enabled");

    present = 0;
    suite.expect(lookupProgramMapElement(peerProgram, "ovl_pfx4"_ctv, desiredPrefixes4[0], present) == false, "container_peer_overlay_sync_removes_ipv4_prefix_map_entries");
    present = 0;
    suite.expect(lookupProgramMapElement(peerProgram, "ovl_pfx6"_ctv, desiredPrefixes6[0], present) == false, "container_peer_overlay_sync_removes_ipv6_prefix_map_entries");
    routeValue = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_mach_full"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(route2.machineFragment),
                                         routeValue) == false,
                 "container_peer_overlay_sync_removes_full_route_map_entries");
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_mach_low8"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(route1.machineFragment & 0xFFu),
                                         routeValue) == false,
                 "container_peer_overlay_sync_removes_low8_route_map_entries");
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_site_rts_v2"_ctv,
                                         switchboardMakeOverlayMachineRouteKey(siteRoute.machineFragment),
                                         siteRoutes) == false,
                 "container_peer_overlay_sync_removes_datacenter_v2_route_candidates");
    hostedIngressValue4 = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_host4"_ctv,
                                         hostedIngressKey4,
                                         hostedIngressValue4) == false,
                 "container_peer_overlay_sync_removes_ipv4_hosted_ingress_route_map_entries");
    hostedIngressValue6 = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "ovl_host6"_ctv,
                                         hostedIngressKey6,
                                         hostedIngressValue6) == false,
                 "container_peer_overlay_sync_removes_ipv6_hosted_ingress_route_map_entries");
    suite.expect(lookupProgramMapElement(ingressProgram, "ovl_peer4"_ctv, peer4, peerPresent) == false &&
                     lookupProgramMapElement(ingressProgram, "ovl_peer6"_ctv, retainedPeer6, peerPresent) == false,
                 "container_peer_overlay_sync_removes_disabled_peer_pairs");
  }

  neuron.tcx_ingress_program = nullptr;
  ingressProgram.close();
  peerProgram.close();
  container.peer_program = nullptr;
  neuron.unregisterContainerForTest(container.plan.uuid);
  thisNeuron = previousNeuron;
}

static void testContainerPeerRuntimeSyncPopulatesAndClearsWormholeEgressBindings(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);
  String primaryObjectPath = {};
  primaryObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  primaryObjectPath.append("/container.ingress.router.ebpf.o"_ctv);
  String hostIngressObjectPath = {};
  hostIngressObjectPath.assign(PRODIGY_TEST_BINARY_DIR);
  hostIngressObjectPath.append("/host.ingress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  BPFProgram primaryProgram = {};
  BPFProgram hostIngressProgram = {};
  bool peerLoaded = suite.require(peerProgram.load(objectPath, "ct_egress"_ctv),
                                  "container_peer_runtime_sync_loads_egress_router");
  bool primaryLoaded = suite.require(primaryProgram.load(primaryObjectPath, "ct_ingress"_ctv),
                                     "container_peer_runtime_sync_loads_ingress_router");
  bool hostIngressLoaded = suite.require(hostIngressProgram.load(hostIngressObjectPath, "host_ingress"_ctv),
                                         "container_peer_runtime_sync_loads_host_ingress_router");
  if (peerLoaded && primaryLoaded && hostIngressLoaded)
  {
    SwitchboardWormholeEgressBindingEntry stale = {};
    stale.key = makeWormholeEgressKey(0xca, 0x01020305u, 9443, IPPROTO_UDP);
    suite.require(switchboardBuildWormholeEgressBinding(IPAddress("2001:db8:100::dead", true),
                                                        9443,
                                                        IPPROTO_UDP,
                                                        1,
                                                        stale.binding),
                  "container_peer_runtime_sync_builds_stale_binding");

    Vector<SwitchboardWormholeEgressBindingEntry> staleBindings = {};
    staleBindings.push_back(stale);
    switchboardSyncWormholeEgressBindingsForProgram(&peerProgram, staleBindings, 0, "unit-stale-seed");

    switchboard_wormhole_egress_binding loadedBinding = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "wh_egress"_ctv,
                                         stale.key,
                                         loadedBinding),
                 "container_peer_runtime_sync_seeds_stale_binding");

    SwitchboardWormholeEgressBindingEntry desired = {};
    desired.key = makeWormholeEgressKey(0xca, 0x01020304u, 8443, IPPROTO_UDP);
    suite.require(switchboardBuildWormholeEgressBinding(IPAddress("2001:db8:100::a", true),
                                                        443,
                                                        IPPROTO_UDP,
                                                        2,
                                                        desired.binding),
                  "container_peer_runtime_sync_builds_desired_binding");

    Vector<SwitchboardWormholeEgressBindingEntry> desiredBindings = {};
    desiredBindings.push_back(desired);
    switchboardSyncWormholeEgressBindingsForProgram(&peerProgram, desiredBindings, 0, "unit-runtime-sync");

    loadedBinding = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "wh_egress"_ctv,
                                         stale.key,
                                         loadedBinding) == false,
                 "container_peer_runtime_sync_removes_stale_binding");

    loadedBinding = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "wh_egress"_ctv,
                                         desired.key,
                                         loadedBinding),
                 "container_peer_runtime_sync_populates_desired_binding");
    const uint8_t *desiredBytes = reinterpret_cast<const uint8_t *>(&desired.key);
    suite.expect(sizeof(switchboard_wormhole_egress_key) == 10, "container_peer_runtime_sync_egress_key_has_expected_padded_size");
    suite.expect(desiredBytes[5] == 0 && desiredBytes[9] == 0,
                 "container_peer_runtime_sync_zeroes_wormhole_egress_key_padding");
    suite.expect(loadedBinding.is_ipv6 == 1, "container_peer_runtime_sync_preserves_ipv6_flag");
    suite.expect(loadedBinding.proto == IPPROTO_UDP, "container_peer_runtime_sync_preserves_protocol");
    suite.expect(ntohs(loadedBinding.port) == 443, "container_peer_runtime_sync_preserves_external_port");
    suite.expect(std::memcmp(loadedBinding.addr6, desired.binding.addr6, sizeof(loadedBinding.addr6)) == 0,
                 "container_peer_runtime_sync_preserves_external_address");

    Vector<SwitchboardWormholeEgressBindingEntry> noBindings = {};
    switchboardSyncWormholeEgressBindingsForProgram(&peerProgram, noBindings, 0, "unit-clear-sync");

    loadedBinding = {};
    suite.expect(lookupProgramMapElement(peerProgram,
                                         "wh_egress"_ctv,
                                         desired.key,
                                         loadedBinding) == false,
                 "container_peer_runtime_sync_clears_removed_bindings");

    SwitchboardWormholeEgress4BindingEntry desired4 = {};
    desired4.key = makeWormholeEgress4Key("198.18.0.1", 8443, IPPROTO_UDP);
    suite.require(switchboardBuildWormholeEgressBinding(IPAddress("198.18.0.1", false),
                                                        443,
                                                        IPPROTO_UDP,
                                                        3,
                                                        desired4.binding),
                  "container_peer_runtime_sync_builds_desired_ipv4_binding");
    Vector<SwitchboardWormholeEgress4BindingEntry> desiredBindings4 = {};
    desiredBindings4.push_back(desired4);
    switchboardSyncWormholeEgress4BindingsForProgram(&primaryProgram,
                                                     desiredBindings4,
                                                     0,
                                                     "unit-container-ingress-sync");
    loadedBinding = {};
    suite.expect(lookupProgramMapElement(primaryProgram, "wh_egress4"_ctv, desired4.key, loadedBinding) &&
                     loadedBinding.addr4 == desired4.binding.addr4 && loadedBinding.port == desired4.binding.port,
                 "container_peer_runtime_sync_populates_ipv4_ingress_binding");
    switchboardSyncWormholeEgressBindingsForProgram(&hostIngressProgram,
                                                    desiredBindings,
                                                    0,
                                                    "unit-host-ingress-seed");
    switchboardSyncWormholeEgress4BindingsForProgram(&hostIngressProgram,
                                                     desiredBindings4,
                                                     0,
                                                     "unit-host-ingress-seed");
    loadedBinding = {};
    suite.expect(lookupProgramMapElement(hostIngressProgram, "wh_egress"_ctv, desired.key, loadedBinding) &&
                     loadedBinding.is_ipv6 == desired.binding.is_ipv6 && loadedBinding.port == desired.binding.port,
                 "container_peer_runtime_sync_seeds_ipv6_host_ingress_binding");
    loadedBinding = {};
    suite.expect(lookupProgramMapElement(hostIngressProgram, "wh_egress4"_ctv, desired4.key, loadedBinding) &&
                     loadedBinding.addr4 == desired4.binding.addr4 && loadedBinding.port == desired4.binding.port,
                 "container_peer_runtime_sync_seeds_ipv4_host_ingress_binding");
    desiredBindings4.clear();
    switchboardSyncWormholeEgress4BindingsForProgram(&primaryProgram,
                                                     desiredBindings4,
                                                     0,
                                                     "unit-container-ingress-clear");

    {
      ScopedRuntimeSyncRing runtimeRing = {};
      EthDevice hostIngressEth = {};
      Switchboard hostIngressSwitchboard(hostIngressEth);
      hostIngressSwitchboard.setHostIngressRouter(&hostIngressProgram);
      const bool hostIngressBindingsCleared = runtimeRing.runUntil([&] {
        loadedBinding = {};
        const bool ipv6BindingCleared = lookupProgramMapElement(hostIngressProgram, "wh_egress"_ctv, desired.key, loadedBinding) == false;
        loadedBinding = {};
        const bool ipv4BindingCleared = lookupProgramMapElement(hostIngressProgram, "wh_egress4"_ctv, desired4.key, loadedBinding) == false;
        return ipv6BindingCleared && ipv4BindingCleared;
      });
      suite.expect(hostIngressBindingsCleared,
                   "container_peer_runtime_sync_production_replay_converges_after_router_installation");
      suite.expect(lookupProgramMapElement(primaryProgram, "wh_egress4"_ctv, desired4.key, loadedBinding) == false,
                   "container_peer_runtime_sync_removes_ipv4_ingress_binding");
      suite.expect(lookupProgramMapElement(hostIngressProgram, "wh_egress"_ctv, desired.key, loadedBinding) == false,
                   "container_peer_runtime_sync_production_replay_removes_ipv6_host_ingress_binding");
      suite.expect(lookupProgramMapElement(hostIngressProgram, "wh_egress4"_ctv, desired4.key, loadedBinding) == false,
                   "container_peer_runtime_sync_production_replay_removes_ipv4_host_ingress_binding");
    }
  }

  hostIngressProgram.close();
  primaryProgram.close();
  peerProgram.close();
}

static void testContainerNetworkPolicySeparatesWormholePrivateAndPublicBudgets(TestSuite& suite)
{
  OverlayTestNeuron neuron = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &neuron;
  neuron.eth.mtu = 9040;
  neuron.configuredInterContainerMTU = 9000;

  Container container = {};
  container.plan.uuid = 0x9000;
  container.plan.wormholes.push_back(Wormhole {});

  container_network_policy policy = {};
  String failure = {};
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure),
               "container_network_policy_accepts_9000_private_mtu_for_wormhole_on_9040_underlay");
  suite.expect(policy.interContainerMTU == switchboardPacketBudgetRemoteInnerMTU(neuron.eth.mtu, false) &&
                   policy.interContainerMTU == 9000u && failure.size() == 0,
               "container_network_policy_keeps_private_wormhole_traffic_at_exact_9000_budget");
  suite.expect(switchboardPacketBudgetExternalIngressUnderlayMTUValid(neuron.eth.mtu) &&
                   switchboardPacketBudgetExternalIngressRequiredUnderlayMTU() == 1500u &&
                   WORMHOLE_PUBLIC_INGRESS_L3_MTU == 1448u,
               "container_network_policy_keeps_public_wormhole_admission_at_1448_on_1500_underlay");

  neuron.configuredInterContainerMTU = 9001;
  policy = {};
  failure.clear();
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure) == false,
               "container_network_policy_rejects_private_mtu_above_9000_underlay_budget");
  suite.expect(failure.equals("inter-container mtu 9001 exceeds safe underlay budget 9000 for container 36864"_ctv),
               "container_network_policy_reports_private_wormhole_budget_rejection");

  thisNeuron = previousNeuron;
}

static void testContainerNetworkPolicyKeepsPrivateAndPublicStandardUnderlayBudgetsDistinct(TestSuite& suite)
{
  OverlayTestNeuron neuron = {};
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &neuron;
  neuron.eth.mtu = 1500;

  Container container = {};
  container.plan.uuid = 0x1500;
  container.plan.wormholes.push_back(Wormhole {});

  container_network_policy policy = {};
  String failure = {};
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure),
               "container_network_policy_accepts_wormhole_on_standard_underlay");
  suite.expect(policy.interContainerMTU == switchboardPacketBudgetRemoteInnerMTU(neuron.eth.mtu, false) &&
                   policy.interContainerMTU == 1460u,
               "container_network_policy_preserves_private_standard_underlay_inner_budget");
  suite.expect(failure.size() == 0,
               "container_network_policy_standard_underlay_wormhole_keeps_failure_empty");
  suite.expect(switchboardPacketBudgetExternalIngressUnderlayMTUValid(neuron.eth.mtu) &&
                   switchboardPacketBudgetExternalIngressUnderlayMTUValid(neuron.eth.mtu - 1u) == false &&
                   switchboardPacketBudgetExternalIngressRequiredUnderlayMTU() == 1500u &&
                   WORMHOLE_PUBLIC_INGRESS_L3_MTU == 1448u,
               "container_network_policy_admits_public_wormhole_only_at_1500_underlay_with_1448_l3_cap");

  neuron.configuredInterContainerMTU = 1460;
  policy = {};
  failure.clear();
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure),
               "container_network_policy_accepts_exact_wormhole_standard_underlay_budget");
  suite.expect(policy.interContainerMTU == 1460u,
               "container_network_policy_preserves_exact_wormhole_standard_underlay_budget");

  // Siblings are reached over a private device with a smaller MTU. Public
  // admission still follows the public device.
  neuron.privateOverlayMTUForTest = 1450;
  policy = {};
  failure.clear();
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure) && failure.empty() && policy.interContainerMTU == 1410u,
               "container_network_policy_fits_private_traffic_to_the_private_underlay_device");
  neuron.privateOverlayMTUForTest = 9000;
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure) && policy.interContainerMTU == 1460u,
               "container_network_policy_keeps_the_primary_budget_under_a_larger_private_mtu");
  neuron.privateOverlayMTUForTest = 0;

  neuron.configuredInterContainerMTU = 1461;
  policy = {};
  failure.clear();
  suite.expect(container.buildContainerNetworkPolicy(policy, &failure) == false,
               "container_network_policy_rejects_wormhole_budget_above_standard_underlay");
  suite.expect(failure.equals("inter-container mtu 1461 exceeds safe underlay budget 1460 for container 5376"_ctv),
               "container_network_policy_reports_wormhole_standard_underlay_budget_rejection");

  thisNeuron = previousNeuron;
}

static void testContainerPeerEgressRouterLoadsAfterWormholeSourceRewrite(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  suite.expect(peerProgram.load(objectPath, "ct_egress"_ctv),
               "container_peer_egress_router_loads_after_wormhole_source_rewrite");
  peerProgram.close();
}

static void testContainerPeerEgressRouterDropsPacketsOverConfiguredMTU(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  suite.expect(peerProgram.load(objectPath, "ct_egress"_ctv),
               "container_peer_egress_router_drop_over_mtu_loads_program");

  if (peerProgram.prog_fd >= 0)
  {
    container_network_policy networkPolicy = {};
    networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
    networkPolicy.interContainerMTU = 1280u;
    peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    Vector<uint8_t> payload = {};
    payload.resize(1300u);
    for (uint32_t index = 0; index < payload.size(); index += 1)
    {
      payload[index] = static_cast<uint8_t>((index * 17u + 5u) & 0xffu);
    }

    Vector<uint8_t> frame = makeIPv6UDPFrameWithPayload(
        "fdf8:d94c:7c33:e26e:ca4b:f501:f454:a6ee",
        "fdf8:d94c:7c33:e26e:ca4b:f501:e160:7c7b",
        8443,
        47'156,
        payload,
        true);
    Vector<uint8_t> output = {};
    output.resize(frame.size());

    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );

    int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
    suite.expect(runResult == 0, "container_peer_egress_router_drop_over_mtu_test_run_succeeds");
    suite.expect(opts.retval == NETKIT_DROP,
                 "container_peer_egress_router_drop_over_mtu_returns_drop");

  }

  peerProgram.close();
}

static void testContainerPeerEgressRouterDropsRetiredNetworkMode(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  suite.expect(peerProgram.load(objectPath, "ct_egress"_ctv),
               "container_peer_egress_router_retired_mode_loads_program");

  if (peerProgram.prog_fd >= 0)
  {
    // Mode 2 was the retired destination allowlist. A policy that still
    // carries it must fail closed rather than fall through to another mode.
    container_network_policy networkPolicy = {};
    networkPolicy.mode = CONTAINER_NETWORK_RESERVED_2;
    networkPolicy.interContainerMTU = 9000;
    networkPolicy.requiresPublic4 = 1;
    networkPolicy.requiresPublic6 = 1;
    peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    __u32 nicIfidx = 77;
    peerProgram.setArrayElement("ct_dev_map"_ctv, 0, nicIfidx);

    mac localMAC = {};
    localMAC.mac[5] = 0x0a;
    peerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

    mac gatewayMAC = {};
    gatewayMAC.mac[5] = 0x01;
    peerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

    suite.expect(bindFixtureWhiteholeSource(peerProgram, "198.51.100.10", false, IPPROTO_UDP, 49'152) &&
                     bindFixtureWhiteholeSource(peerProgram, "fd00::2", true, IPPROTO_UDP, 49'152),
                 "container_peer_egress_router_retired_mode_binds_exact_sources");

    Vector<uint8_t> payload = {};
    payload.resize(16);
    auto runFrame = [&](const Vector<uint8_t>& frame, const char *name) -> int {
      Vector<uint8_t> output = {};
      output.resize(frame.size() + 64u);
      LIBBPF_OPTS(bpf_test_run_opts, opts,
                  .data_in = const_cast<uint8_t *>(frame.data()),
                  .data_out = output.data(),
                  .data_size_in = static_cast<__u32>(frame.size()),
                  .data_size_out = static_cast<__u32>(output.size()),
                  .repeat = 1, );
      int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
      suite.expect(runResult == 0, name);
      return runResult == 0 ? int(opts.retval) : -1;
    };

    suite.expect(runFrame(makeIPv4L4FrameWithPayload("198.51.100.10", "93.184.216.34", IPPROTO_UDP, 49'152, 443, payload),
                          "container_peer_egress_router_retired_mode_ipv4_runs") == NETKIT_DROP,
                 "container_peer_egress_router_retired_mode_ipv4_drops");
    suite.expect(runFrame(makeIPv6L4FrameWithPayload("fd00::2", "2606:4700:4700::100", IPPROTO_UDP, 49'152, 8443, payload, true),
                          "container_peer_egress_router_retired_mode_ipv6_runs") == NETKIT_DROP,
                 "container_peer_egress_router_retired_mode_ipv6_drops");
  }

  peerProgram.close();
}

static void testContainerPeerEgressRouterPassesRemoteOverlayThroughHost(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  BPFProgram netkitIngressProgram = {};
  suite.expect(peerProgram.load(objectPath, "ct_egress"_ctv),
               "container_peer_egress_router_remote_overlay_loads_program");
  suite.expect(netkitIngressProgram.load(objectPath, "ct_link_ingress"_ctv),
               "container_peer_egress_router_direct_overlay_handoff_loads_program");

  if (peerProgram.prog_fd >= 0)
  {
    container_network_policy networkPolicy = {};
    networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
    networkPolicy.interContainerMTU = 9000;
    networkPolicy.containerFragment = 0xee;
    peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    local_container_subnet6 localSubnet = {};
    localSubnet.dpfx = 0x01;
    localSubnet.mpfx[0] = 0xf4;
    localSubnet.mpfx[1] = 0x54;
    localSubnet.mpfx[2] = 0xa6;
    peerProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

    switchboard_overlay_config overlayConfig = {};
    overlayConfig.container_network_enabled = 1;
    peerProgram.setArrayElement("ovl_config"_ctv, 0, overlayConfig);

    switchboard_overlay_machine_route route = {};
    route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
    // Keep the historical routed-ULA path as a separate regression: it must
    // pass through the host stack and never acquire the direct-LL handoff.
    route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
    const uint8_t peerMAC[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x0b};
    parseIPv6Bytes("fd00:10::a", route.source6);
    parseIPv6Bytes("fd00:10::b", route.next_hop6);
    switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(switchboardMakeOverlayMachineIdentity(1, 0xe1607cu));
    suite.expect(updateProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey, route),
                 "container_peer_egress_router_remote_overlay_sets_route");

    mac localMAC = {};
    localMAC.mac[5] = 0x0a;
    peerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

    mac gatewayMAC = {};
    gatewayMAC.mac[5] = 0x01;
    peerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

    Vector<uint8_t> payload = {};
    payload.resize(9000u - sizeof(struct ipv6hdr) - sizeof(struct udphdr));
    for (uint32_t index = 0; index < payload.size(); index += 1)
    {
      payload[index] = static_cast<uint8_t>((index * 29u + 7u) & 0xffu);
    }
    Vector<uint8_t> frame = makeIPv6UDPFrameWithPayload(
        "fdf8:d94c:7c33:e26e:ca4b:f501:f454:a6ee",
        "fdf8:d94c:7c33:e26e:ca4b:f501:e160:7c7b",
        8443,
        47'156,
        payload,
        true);
    Vector<uint8_t> output = {};
    output.resize(frame.size() + sizeof(struct ipv6hdr) + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );

    suite.expect(bpf_prog_test_run_opts(peerProgram.prog_fd, &opts) == 0 && opts.retval == NETKIT_PASS,
                 "container_peer_egress_router_routed_ula_preserves_host_stack_pass");
    suite.expect(frame.size() - sizeof(struct ethhdr) == 9000u,
                 "container_peer_egress_router_private_overlay_allows_exact_9000_l3_mtu");
    route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
    std::memcpy(route.next_hop_mac, peerMAC, sizeof(peerMAC));
    parseIPv6Bytes("fe80::a", route.source6);
    parseIPv6Bytes("fe80::b", route.next_hop6);
    suite.expect(updateProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey, route),
                 "container_peer_egress_router_direct_link_local_replaces_routed_ula_route");
    opts.data_size_out = static_cast<__u32>(output.size());

    int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
    suite.expect(runResult == 0, "container_peer_egress_router_remote_overlay_test_run_succeeds");
    suite.expect(opts.retval == NETKIT_PASS,
                 "container_peer_egress_router_remote_overlay_passes_to_host");
    suite.expect(opts.data_size_out == frame.size() + sizeof(struct ipv6hdr),
                 "container_peer_egress_router_remote_overlay_adds_outer_ipv6_header");

    if (runResult == 0 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr))
    {
      uint8_t expectedSource[16] = {};
      uint8_t expectedDestination[16] = {};
      parseIPv6Bytes("fe80::a", expectedSource);
      parseIPv6Bytes("fe80::b", expectedDestination);
      const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
      suite.expect(outer6->nexthdr == IPPROTO_IPV6 &&
                       std::memcmp(outer6->saddr.s6_addr, expectedSource, sizeof(expectedSource)) == 0 &&
                       std::memcmp(outer6->daddr.s6_addr, expectedDestination, sizeof(expectedDestination)) == 0,
                   "container_peer_egress_router_remote_overlay_preserves_outer_route");
    }
    suite.expect(opts.retval == NETKIT_PASS && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct ipv6hdr),
                 "container_peer_egress_router_direct_overlay_reaches_host_netkit_handoff");
    if (netkitIngressProgram.prog_fd >= 0)
    {
      switchboard_overlay_egress_device6_key egressKey = {};
      parseIPv6Bytes("fe80::a", egressKey.source);
      switchboard_overlay_egress_device6_value egress = {};
      egress.ifindex = 7;
      const uint8_t sourceMAC[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0xaa};
      std::memcpy(egress.source_mac, sourceMAC, sizeof(sourceMAC));
      suite.expect(updateProgramMapElement(netkitIngressProgram, "ovl_egdev6"_ctv, egressKey, egress) &&
                       updateProgramMapElement(netkitIngressProgram, "ovl_mach_full"_ctv, routeKey, route),
                   "container_peer_egress_router_direct_overlay_installs_exact_physical_egress");
      Vector<uint8_t> handoffOutput = {};
      handoffOutput.resize(output.size());
      struct __sk_buff context = {};
      context.mark = SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK;
      LIBBPF_OPTS(bpf_test_run_opts, handoff,
                  .data_in = output.data(), .data_out = handoffOutput.data(),
                  .data_size_in = opts.data_size_out, .data_size_out = static_cast<__u32>(handoffOutput.size()),
                  .ctx_in = &context, .ctx_size_in = sizeof(context), .repeat = 1, );
      suite.expect(bpf_prog_test_run_opts(netkitIngressProgram.prog_fd, &handoff) == 0 && handoff.retval == TC_ACT_REDIRECT,
                   "container_peer_egress_router_direct_handoff_redirects_exact_physical_egress");
      suite.expect(std::memcmp(reinterpret_cast<const ethhdr *>(handoffOutput.data())->h_source,
                               sourceMAC, sizeof(sourceMAC)) == 0 &&
                       std::memcmp(reinterpret_cast<const ethhdr *>(handoffOutput.data())->h_dest,
                                   peerMAC, sizeof(peerMAC)) == 0,
                   "container_peer_egress_router_direct_handoff_preserves_peer_mac_and_sets_own_mac");
      auto foreignRoute = route;
      foreignRoute.next_hop_mac[ETH_ALEN - 1] ^= 1;
      suite.expect(updateProgramMapElement(netkitIngressProgram, "ovl_mach_full"_ctv, routeKey, foreignRoute),
                   "container_peer_egress_router_direct_handoff_installs_foreign_peer_mac_route");
      struct __sk_buff replayContext = {};
      replayContext.mark = SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK;
      handoff.ctx_in = &replayContext;
      handoff.data_in = output.data();
      handoff.data_size_in = opts.data_size_out;
      suite.expect(bpf_prog_test_run_opts(netkitIngressProgram.prog_fd, &handoff) == 0 && handoff.retval == TC_ACT_SHOT,
                   "container_peer_egress_router_direct_handoff_rejects_mark_with_foreign_peer_mac");
    }
    suite.expect(deleteProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey),
                 "remote_container_withdraw_exact_route");
    opts.data_size_out = static_cast<__u32>(output.size());
    suite.expect(!bpf_prog_test_run_opts(peerProgram.prog_fd, &opts) && opts.retval == NETKIT_DROP,
                 "remote_container_missing_machine_and_site_drops_before_encapsulation");
    overlayConfig.container_network_enabled = 0;
    peerProgram.setArrayElement("ovl_config"_ctv, 0, overlayConfig);
    opts.data_size_out = static_cast<__u32>(output.size());
    suite.expect(!bpf_prog_test_run_opts(peerProgram.prog_fd, &opts) && opts.retval == NETKIT_DROP,
                 "remote_container_without_initial_overlay_snapshot_drops_before_encapsulation");
  }

  peerProgram.close();
  netkitIngressProgram.close();
}

static void testWormholeEgressBindingReconcilePreservesDesiredKeysDuringStaleRemoval(TestSuite& suite)
{
  SwitchboardWormholeEgressBindingEntry desired = {};
  desired.key = makeWormholeEgressKey(0xca, 0x01020304u, 8443, IPPROTO_UDP);
  suite.require(switchboardBuildWormholeEgressBinding(IPAddress("2001:db8:100::a", true),
                                                      443,
                                                      IPPROTO_UDP,
                                                      4,
                                                      desired.binding),
                "wormhole_egress_reconcile_builds_desired_binding");

  SwitchboardWormholeEgressBindingEntry stale = {};
  stale.key = makeWormholeEgressKey(0xca, 0x01020305u, 9443, IPPROTO_UDP);
  suite.require(switchboardBuildWormholeEgressBinding(IPAddress("2001:db8:100::b", true),
                                                      9443,
                                                      IPPROTO_UDP,
                                                      5,
                                                      stale.binding),
                "wormhole_egress_reconcile_builds_stale_binding");

  Vector<switchboard_wormhole_egress_key> existingKeys = {};
  existingKeys.push_back(desired.key);
  existingKeys.push_back(stale.key);

  Vector<SwitchboardWormholeEgressBindingEntry> desiredBindings = {};
  desiredBindings.push_back(desired);

  struct ReconcileOp {
    bool isUpsert = false;
    switchboard_wormhole_egress_key key = {};
  };

  Vector<ReconcileOp> ops = {};
  switchboardReconcileWormholeEgressBindings(existingKeys, desiredBindings, [&](const SwitchboardWormholeEgressBindingEntry& entry) -> void {
    ReconcileOp op = {};
    op.isUpsert = true;
    op.key = entry.key;
    ops.push_back(op);
  },
                                             [&](const switchboard_wormhole_egress_key& key) -> void {
                                               ReconcileOp op = {};
                                               op.isUpsert = false;
                                               op.key = key;
                                               ops.push_back(op);
                                             });

  suite.expect(ops.size() == 2, "wormhole_egress_reconcile_emits_expected_op_count");
  suite.expect(ops.size() > 0 && ops[0].isUpsert, "wormhole_egress_reconcile_upserts_before_removals");
  suite.expect(ops.size() > 0 && switchboardWormholeEgressKeysEqual(ops[0].key, desired.key),
               "wormhole_egress_reconcile_first_upsert_targets_desired_key");
  suite.expect(ops.size() > 1 && ops[1].isUpsert == false, "wormhole_egress_reconcile_emits_stale_delete");
  suite.expect(ops.size() > 1 && switchboardWormholeEgressKeysEqual(ops[1].key, stale.key),
               "wormhole_egress_reconcile_only_deletes_stale_key");
}

static void testWormholeRewriteLayoutResolvesEthernetAndL3Frames(TestSuite& suite)
{
  const char *sourceIPv6 = "fdf8:d94c:7c33:e26e:ca4b:f501:343c:ea35";
  const char *destIPv6 = "fdf8:d94c:7c33:e26e:ca4b:f501:1cf5:e5c1";
  switchboard_wormhole_egress_key expected = makeWormholeEgressKey(0x01, 0x35343ceau, 8443, IPPROTO_UDP);

  Vector<uint8_t> ethernetFrame = makeIPv6UDPFrame(sourceIPv6, destIPv6, 8443, 55'538, true);
  switchboard_ipv6_skb_layout ethernetLayout = {};
  suite.require(switchboardResolveIPv6SKBLayout(ethernetFrame.data(),
                                                ethernetFrame.data() + ethernetFrame.size(),
                                                bpf_htons(ETH_P_IPV6),
                                                &ethernetLayout),
                "wormhole_rewrite_layout_resolves_ethernet_ipv6_frame");
  suite.expect(ethernetLayout.l3Offset == sizeof(struct ethhdr), "wormhole_rewrite_layout_ethernet_l3_offset");
  suite.expect(ethernetLayout.sourcePortOffset == sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + __builtin_offsetof(struct udphdr, source),
               "wormhole_rewrite_layout_ethernet_source_port_offset");
  switchboard_wormhole_egress_key ethernetKey = makeLookupKeyFromFrame(ethernetFrame, bpf_htons(ETH_P_IPV6));
  suite.expect(wormholeEgressKeysEqual(ethernetKey, expected), "wormhole_rewrite_layout_ethernet_lookup_key_matches_binding");

  Vector<uint8_t> l3Frame = makeIPv6UDPFrame(sourceIPv6, destIPv6, 8443, 55'538, false);
  switchboard_ipv6_skb_layout l3Layout = {};
  suite.require(switchboardResolveIPv6SKBLayout(l3Frame.data(),
                                                l3Frame.data() + l3Frame.size(),
                                                bpf_htons(ETH_P_IPV6),
                                                &l3Layout),
                "wormhole_rewrite_layout_resolves_l3_ipv6_frame");
  suite.expect(l3Layout.l3Offset == 0, "wormhole_rewrite_layout_l3_offset_zero");
  suite.expect(l3Layout.sourcePortOffset == sizeof(struct ipv6hdr) + __builtin_offsetof(struct udphdr, source),
               "wormhole_rewrite_layout_l3_source_port_offset");
  switchboard_wormhole_egress_key l3Key = makeLookupKeyFromFrame(l3Frame, bpf_htons(ETH_P_IPV6));
  suite.expect(wormholeEgressKeysEqual(l3Key, expected), "wormhole_rewrite_layout_l3_lookup_key_matches_binding");
}

static void testContainerPeerEgressRouterRewritesCrossMachineWormholeReplyForOverlay(TestSuite& suite)
{
  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  suite.expect(peerProgram.load(objectPath, "ct_egress"_ctv),
               "container_peer_egress_router_cross_machine_wormhole_reply_loads_program");

  if (peerProgram.prog_fd >= 0)
  {
    container_network_policy networkPolicy = {};
    networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
    networkPolicy.containerFragment = 0xee;
    peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    local_container_subnet6 localSubnet = {};
    localSubnet.dpfx = 0x01;
    localSubnet.mpfx[0] = 0xf4;
    localSubnet.mpfx[1] = 0x54;
    localSubnet.mpfx[2] = 0xa6;
    peerProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

    __u32 nicIfidx = 77;
    peerProgram.setArrayElement("ct_dev_map"_ctv, 0, nicIfidx);

    mac localMAC = {};
    localMAC.mac[0] = 0x02;
    localMAC.mac[1] = 0x42;
    localMAC.mac[2] = 0xac;
    localMAC.mac[3] = 0x11;
    localMAC.mac[4] = 0x00;
    localMAC.mac[5] = 0x03;
    peerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

    mac gatewayMAC = {};
    gatewayMAC.mac[0] = 0x02;
    gatewayMAC.mac[1] = 0x42;
    gatewayMAC.mac[2] = 0xac;
    gatewayMAC.mac[3] = 0x11;
    gatewayMAC.mac[4] = 0x00;
    gatewayMAC.mac[5] = 0x01;
    peerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

    switchboard_overlay_config overlayConfig = {};
    overlayConfig.container_network_enabled = 1;
    peerProgram.setArrayElement("ovl_config"_ctv, 0, overlayConfig);

    switchboard_overlay_machine_route route = {};
    route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
    route.use_gateway_mac = 1;
    parseIPv6Bytes("fd00:10::c", route.source6);
    parseIPv6Bytes("fd00:10::a", route.next_hop6);
    switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(
        switchboardMakeOverlayMachineIdentity(1, 0xe1607cu));
    suite.expect(updateProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey, route),
                 "container_peer_egress_router_cross_machine_wormhole_reply_sets_overlay_route");

    switchboard_wormhole_egress_key bindingKey = makeWormholeEgressKey(0x01, 0xeef454a6u, 8443, IPPROTO_UDP);
    switchboard_wormhole_egress_binding binding = {};
    parseIPv6Bytes("2001:db8:100::c", reinterpret_cast<uint8_t *>(binding.addr6));
    binding.port = htons(443);
    binding.proto = IPPROTO_UDP;
    binding.is_ipv6 = 1;
    binding.owner_generation = 1;
    suite.expect(updateProgramMapElement(peerProgram, "wh_egress"_ctv, bindingKey, binding),
                 "container_peer_egress_router_cross_machine_wormhole_reply_sets_binding");

    Vector<uint8_t> payload = {};
    payload.resize(WORMHOLE_PUBLIC_INGRESS_L3_MTU - sizeof(struct ipv6hdr) - sizeof(struct udphdr));
    for (uint32_t index = 0; index < payload.size(); index += 1)
    {
      payload[index] = static_cast<uint8_t>((index * 41u + 23u) & 0xffu);
    }

    Vector<uint8_t> frame = makeIPv6UDPFrameWithPayload(
        "fdf8:d94c:7c33:e26e:ca4b:f501:f454:a6ee",
        "fdf8:d94c:7c33:e26e:ca4b:f501:e160:7c7b",
        8443,
        47'156,
        payload,
        true);
    Vector<uint8_t> missingStateOutput = {};
    missingStateOutput.resize(frame.size());
    LIBBPF_OPTS(bpf_test_run_opts, missingStateOpts,
                .data_in = frame.data(),
                .data_out = missingStateOutput.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(missingStateOutput.size()),
                .repeat = 1, );
    suite.expect(bpf_prog_test_run_opts(peerProgram.prog_fd, &missingStateOpts) == 0,
                 "container_peer_egress_router_cross_machine_wormhole_reply_missing_state_test_run_succeeds");
    suite.expect(missingStateOpts.retval == NETKIT_DROP,
                 "container_peer_egress_router_cross_machine_wormhole_reply_missing_state_fails_closed");

    const struct ipv6hdr *reply6 = reinterpret_cast<const struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
    const struct udphdr *replyUDP = reinterpret_cast<const struct udphdr *>(reply6 + 1);
    flow_key replyKey = {};
    std::memcpy(replyKey.srcv6, reply6->saddr.s6_addr32, sizeof(replyKey.srcv6));
    std::memcpy(replyKey.dstv6, reply6->daddr.s6_addr32, sizeof(replyKey.dstv6));
    replyKey.port16[0] = replyUDP->source;
    replyKey.port16[1] = replyUDP->dest;
    replyKey.proto = IPPROTO_UDP;
    switchboard_wormhole_flow flow = {};
    flow.binding = binding;
    flow.container[0] = localSubnet.dpfx;
    std::memcpy(flow.container + 1, localSubnet.mpfx, sizeof(localSubnet.mpfx));
    flow.container[4] = networkPolicy.containerFragment;
    flow.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
    flow.phase = SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN;
    flow.expiresAtNs = UINT64_MAX;
    switchboard_wormhole_flow_key ownerKey = switchboardWormholeFlowMapKey(&replyKey, binding.owner_generation);
    suite.expect(updateProgramMapElement(peerProgram, "wh_pending"_ctv, ownerKey, flow),
                 "container_peer_egress_router_cross_machine_wormhole_reply_sets_exact_reverse_flow");

    Vector<uint8_t> output = {};
    output.resize(frame.size() + sizeof(struct ipv6hdr) + 64u);

    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );

    int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
    suite.expect(runResult == 0, "container_peer_egress_router_cross_machine_wormhole_reply_test_run_succeeds");
    suite.expect(opts.retval == NETKIT_PASS,
                 "container_peer_egress_router_cross_machine_wormhole_reply_at_public_l3_cap_passes_to_host");
    suite.expect(frame.size() - sizeof(struct ethhdr) == WORMHOLE_PUBLIC_INGRESS_L3_MTU,
                 "container_peer_egress_router_cross_machine_wormhole_reply_has_exact_public_l3_cap");
    suite.expect(opts.data_size_out == frame.size() + sizeof(struct ipv6hdr),
                 "container_peer_egress_router_cross_machine_wormhole_reply_adds_outer_ipv6_header");

    if (runResult == 0 && opts.data_size_out >= (sizeof(struct ethhdr) + (2u * sizeof(struct ipv6hdr)) + sizeof(struct udphdr)))
    {
      const uint8_t expectedGatewayMAC[6] = {0x02, 0x42, 0xac, 0x11, 0x00, 0x01};
      const uint8_t expectedLocalMAC[6] = {0x02, 0x42, 0xac, 0x11, 0x00, 0x03};
      uint8_t expectedOuterSrc[16] = {};
      uint8_t expectedOuterDst[16] = {};
      uint8_t expectedInnerSrc[16] = {};
      uint8_t expectedInnerDst[16] = {};
      parseIPv6Bytes("fd00:10::c", expectedOuterSrc);
      parseIPv6Bytes("fd00:10::a", expectedOuterDst);
      parseIPv6Bytes("2001:db8:100::c", expectedInnerSrc);
      parseIPv6Bytes("fdf8:d94c:7c33:e26e:ca4b:f501:e160:7c7b", expectedInnerDst);

      const struct ethhdr *eth = reinterpret_cast<const struct ethhdr *>(output.data());
      suite.expect(eth->h_proto == bpf_htons(ETH_P_IPV6),
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_ipv6_ethertype");
      suite.expect(std::memcmp(eth->h_source, expectedLocalMAC, sizeof(expectedLocalMAC)) == 0,
                   "container_peer_egress_router_cross_machine_wormhole_reply_sets_source_mac");
      suite.expect(std::memcmp(eth->h_dest, expectedGatewayMAC, sizeof(expectedGatewayMAC)) == 0,
                   "container_peer_egress_router_cross_machine_wormhole_reply_sets_gateway_mac");

      const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
      suite.expect(outer6->nexthdr == IPPROTO_IPV6,
                   "container_peer_egress_router_cross_machine_wormhole_reply_wraps_inner_ipv6");
      suite.expect(std::memcmp(outer6->saddr.s6_addr, expectedOuterSrc, sizeof(expectedOuterSrc)) == 0,
                   "container_peer_egress_router_cross_machine_wormhole_reply_sets_outer_source");
      suite.expect(std::memcmp(outer6->daddr.s6_addr, expectedOuterDst, sizeof(expectedOuterDst)) == 0,
                   "container_peer_egress_router_cross_machine_wormhole_reply_sets_outer_destination");

      const struct ipv6hdr *inner6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
      bool innerProtocolMatches = (inner6->nexthdr == IPPROTO_UDP);
      bool innerSourceNonZero = false;
      for (size_t index = 0; index < sizeof(expectedInnerSrc); index += 1)
      {
        if (inner6->saddr.s6_addr[index] != 0)
        {
          innerSourceNonZero = true;
          break;
        }
      }
      bool innerDestinationMatches = (std::memcmp(inner6->daddr.s6_addr, expectedInnerDst, sizeof(expectedInnerDst)) == 0);
      const struct udphdr *udph = reinterpret_cast<const struct udphdr *>(inner6 + 1);
      __u16 expectedChecksum = checksumIPv6Transport(
          inner6->saddr.s6_addr,
          inner6->daddr.s6_addr,
          IPPROTO_UDP,
          udph,
          ntohs(udph->len),
          __builtin_offsetof(struct udphdr, check));
      bool checksumMatches = (udph->check == expectedChecksum);

      if (!innerProtocolMatches || !innerSourceNonZero || !innerDestinationMatches || !checksumMatches)
      {
        char innerSourceText[INET6_ADDRSTRLEN] = {};
        char innerDestText[INET6_ADDRSTRLEN] = {};
        char expectedDestText[INET6_ADDRSTRLEN] = {};
        (void)inet_ntop(AF_INET6, inner6->saddr.s6_addr, innerSourceText, sizeof(innerSourceText));
        (void)inet_ntop(AF_INET6, inner6->daddr.s6_addr, innerDestText, sizeof(innerDestText));
        (void)inet_ntop(AF_INET6, expectedInnerDst, expectedDestText, sizeof(expectedDestText));
        std::fprintf(stderr,
                     "container_peer_egress_router_cross_machine_wormhole_reply debug retval=%u output=%u expected_output=%zu inner nexthdr=%u src=%s dst=%s expected_dst=%s udp_check=%u expected_check=%u\n",
                     opts.retval,
                     opts.data_size_out,
                     frame.size() + sizeof(struct ipv6hdr),
                     unsigned(inner6->nexthdr),
                     innerSourceText,
                     innerDestText,
                     expectedDestText,
                     unsigned(ntohs(udph->check)),
                     unsigned(ntohs(expectedChecksum)));
      }

      suite.expect(innerProtocolMatches,
                   "container_peer_egress_router_cross_machine_wormhole_reply_keeps_udp_inner_protocol");
      suite.expect(innerSourceNonZero,
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_nonzero_inner_source_address");
      suite.expect(innerDestinationMatches,
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_inner_destination_address");
      suite.expect(ntohs(udph->source) != 0,
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_nonzero_inner_source_port");
      suite.expect(ntohs(udph->dest) == 47'156,
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_inner_destination_port");
      suite.expect(ntohs(udph->len) == (sizeof(struct udphdr) + payload.size()),
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_udp_length");
      suite.expect(std::memcmp(reinterpret_cast<const uint8_t *>(udph + 1), payload.data(), payload.size()) == 0,
                   "container_peer_egress_router_cross_machine_wormhole_reply_preserves_payload");
      suite.expect(checksumMatches,
                   "container_peer_egress_router_cross_machine_wormhole_reply_recomputes_udp_checksum");
    }

    Vector<uint8_t> oversizedPayload = payload;
    oversizedPayload.push_back(0x7fu);
    Vector<uint8_t> oversizedFrame = makeIPv6UDPFrameWithPayload(
        "fdf8:d94c:7c33:e26e:ca4b:f501:f454:a6ee",
        "fdf8:d94c:7c33:e26e:ca4b:f501:e160:7c7b",
        8443,
        47'156,
        oversizedPayload,
        true);
    Vector<uint8_t> oversizedOutput = {};
    oversizedOutput.resize(oversizedFrame.size() + sizeof(struct ipv6hdr) + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, oversizedOpts,
                .data_in = oversizedFrame.data(),
                .data_out = oversizedOutput.data(),
                .data_size_in = static_cast<__u32>(oversizedFrame.size()),
                .data_size_out = static_cast<__u32>(oversizedOutput.size()),
                .repeat = 1, );
    suite.expect(bpf_prog_test_run_opts(peerProgram.prog_fd, &oversizedOpts) == 0,
                 "container_peer_egress_router_cross_machine_wormhole_reply_over_public_l3_cap_test_run_succeeds");
    suite.expect(oversizedFrame.size() - sizeof(struct ethhdr) == WORMHOLE_PUBLIC_INGRESS_L3_MTU + 1u &&
                     oversizedOpts.retval == NETKIT_DROP,
                 "container_peer_egress_router_cross_machine_wormhole_reply_over_public_l3_cap_drops");

    peerProgram.close();
  }
}

static void testContainerPeerEgressRouterEncapsulatesHostedIngress(TestSuite& suite, bool ipv6, uint8_t proto)
{
  const char *label = ipv6
                          ? (proto == IPPROTO_TCP ? "container_peer_egress_router_hosted_ingress_ipv6_tcp" : "container_peer_egress_router_hosted_ingress_ipv6_udp")
                          : (proto == IPPROTO_TCP ? "container_peer_egress_router_hosted_ingress_ipv4_tcp" : "container_peer_egress_router_hosted_ingress_ipv4_udp");
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  expectNamed(peerProgram.load(objectPath, "ct_egress"_ctv), "loads_program");

  if (peerProgram.prog_fd >= 0)
  {
    container_network_policy networkPolicy = {};
    networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
    networkPolicy.requiresPublic4 = 1;
    networkPolicy.interContainerMTU = 9000;
    peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

    __u32 nicIfidx = 77;
    peerProgram.setArrayElement("ct_dev_map"_ctv, 0, nicIfidx);

    mac localMAC = {};
    localMAC.mac[0] = 0x02;
    localMAC.mac[1] = 0x42;
    localMAC.mac[2] = 0xac;
    localMAC.mac[3] = 0x11;
    localMAC.mac[4] = 0x00;
    localMAC.mac[5] = 0x0a;
    peerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

    mac gatewayMAC = {};
    gatewayMAC.mac[0] = 0x02;
    gatewayMAC.mac[1] = 0x42;
    gatewayMAC.mac[2] = 0xac;
    gatewayMAC.mac[3] = 0x11;
    gatewayMAC.mac[4] = 0x00;
    gatewayMAC.mac[5] = 0x01;
    peerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

    const uint32_t machineFragment = switchboardMakeOverlayMachineIdentity(1, 0x000002u);
    if (ipv6)
    {
      switchboard_overlay_hosted_ingress_route6 hosted = {};
      hosted.machine_fragment = machineFragment;
      switchboard_overlay_prefix6_key hostedKey = switchboardMakeOverlayPrefix6Key(makePrefix("2001:db8::1/128"));
      expectNamed(updateProgramMapElement(peerProgram, "ovl_host6"_ctv, hostedKey, hosted),
                  "sets_hosted_route");
    }
    else
    {
      switchboard_overlay_hosted_ingress_route4 hosted = {};
      hosted.machine_fragment = machineFragment;
      switchboard_overlay_prefix4_key hostedKey = switchboardMakeOverlayPrefix4Key(makePrefix("198.18.0.1/32"));
      expectNamed(updateProgramMapElement(peerProgram, "ovl_host4"_ctv, hostedKey, hosted),
                  "sets_hosted_route");
    }

    switchboard_overlay_machine_route route = {};
    route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
    route.use_gateway_mac = 1;
    parseIPv6Bytes("fd00:10::a", route.source6);
    parseIPv6Bytes("fd00:10::b", route.next_hop6);
    switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(machineFragment);
    expectNamed(updateProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey, route),
                "sets_machine_route");

    Vector<uint8_t> payload = {};
    payload.resize(32);
    for (uint32_t index = 0; index < payload.size(); index += 1)
    {
      payload[index] = static_cast<uint8_t>((index * 17u + 9u) & 0xffu);
    }

    const char *source = ipv6 ? "2001:db8::77" : "198.18.0.77";
    expectNamed(bindFixtureWhiteholeSource(peerProgram, source, ipv6, proto, 49'152), "binds_exact_source");
    Vector<uint8_t> frame = ipv6
                                ? makeIPv6L4FrameWithPayload(source, "2001:db8::1", proto, 49'152, 443, payload, true)
                                : makeIPv4L4FrameWithPayload(source, "198.18.0.1", proto, 49'152, 443, payload);
    Vector<uint8_t> output = {};
    output.resize(frame.size() + sizeof(struct ipv6hdr) + 64u);

    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );

    int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
    expectNamed(runResult == 0, "test_run_succeeds");
    expectNamed(opts.retval == NETKIT_PASS, "passes_to_host");
    expectNamed(opts.data_size_out == frame.size() + sizeof(struct ipv6hdr), "adds_outer_ipv6_header");

    const size_t innerHeaderSize = ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
    const size_t transportHeaderSize = (proto == IPPROTO_TCP) ? sizeof(struct tcphdr) : sizeof(struct udphdr);
    if (runResult == 0 && opts.data_size_out >= (sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + innerHeaderSize + transportHeaderSize))
    {
      const uint8_t expectedGatewayMAC[6] = {0x02, 0x42, 0xac, 0x11, 0x00, 0x01};
      const uint8_t expectedLocalMAC[6] = {0x02, 0x42, 0xac, 0x11, 0x00, 0x0a};
      uint8_t expectedOuterSrc[16] = {};
      uint8_t expectedOuterDst[16] = {};
      parseIPv6Bytes("fd00:10::a", expectedOuterSrc);
      parseIPv6Bytes("fd00:10::b", expectedOuterDst);

      const struct ethhdr *eth = reinterpret_cast<const struct ethhdr *>(output.data());
      expectNamed(eth->h_proto == bpf_htons(ETH_P_IPV6), "sets_ipv6_ethertype");
      expectNamed(std::memcmp(eth->h_source, expectedLocalMAC, sizeof(expectedLocalMAC)) == 0,
                  "sets_source_mac");
      expectNamed(std::memcmp(eth->h_dest, expectedGatewayMAC, sizeof(expectedGatewayMAC)) == 0,
                  "sets_gateway_mac");

      const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
      expectNamed(outer6->nexthdr == (ipv6 ? IPPROTO_IPV6 : IPPROTO_IPIP), "sets_outer_next_header");
      expectNamed(std::memcmp(outer6->saddr.s6_addr, expectedOuterSrc, sizeof(expectedOuterSrc)) == 0,
                  "sets_outer_source");
      expectNamed(std::memcmp(outer6->daddr.s6_addr, expectedOuterDst, sizeof(expectedOuterDst)) == 0,
                  "sets_outer_destination");

      const uint8_t *transportPayload = nullptr;
      if (ipv6)
      {
        uint8_t expectedSource[16] = {};
        uint8_t expectedDestination[16] = {};
        parseIPv6Bytes("2001:db8::77", expectedSource);
        parseIPv6Bytes("2001:db8::1", expectedDestination);

        const struct ipv6hdr *inner6 = reinterpret_cast<const struct ipv6hdr *>(outer6 + 1);
        expectNamed(inner6->nexthdr == proto, "preserves_inner_protocol");
        expectNamed(std::memcmp(inner6->saddr.s6_addr, expectedSource, sizeof(expectedSource)) == 0,
                    "preserves_inner_source");
        expectNamed(std::memcmp(inner6->daddr.s6_addr, expectedDestination, sizeof(expectedDestination)) == 0,
                    "preserves_inner_destination");

        if (proto == IPPROTO_TCP)
        {
          const struct tcphdr *tcph = reinterpret_cast<const struct tcphdr *>(inner6 + 1);
          expectNamed(ntohs(tcph->source) == 49'152, "preserves_inner_source_port");
          expectNamed(ntohs(tcph->dest) == 443, "preserves_inner_destination_port");
          transportPayload = reinterpret_cast<const uint8_t *>(tcph + 1);
        }
        else
        {
          const struct udphdr *udph = reinterpret_cast<const struct udphdr *>(inner6 + 1);
          expectNamed(ntohs(udph->source) == 49'152, "preserves_inner_source_port");
          expectNamed(ntohs(udph->dest) == 443, "preserves_inner_destination_port");
          transportPayload = reinterpret_cast<const uint8_t *>(udph + 1);
        }
      }
      else
      {
        const struct iphdr *inner4 = reinterpret_cast<const struct iphdr *>(outer6 + 1);
        expectNamed(inner4->protocol == proto, "preserves_inner_protocol");
        expectNamed(inner4->saddr == parseIPv4Address("198.18.0.77").s_addr, "preserves_inner_source");
        expectNamed(inner4->daddr == parseIPv4Address("198.18.0.1").s_addr, "preserves_inner_destination");

        if (proto == IPPROTO_TCP)
        {
          const struct tcphdr *tcph = reinterpret_cast<const struct tcphdr *>(inner4 + 1);
          expectNamed(ntohs(tcph->source) == 49'152, "preserves_inner_source_port");
          expectNamed(ntohs(tcph->dest) == 443, "preserves_inner_destination_port");
          transportPayload = reinterpret_cast<const uint8_t *>(tcph + 1);
        }
        else
        {
          const struct udphdr *udph = reinterpret_cast<const struct udphdr *>(inner4 + 1);
          expectNamed(ntohs(udph->source) == 49'152, "preserves_inner_source_port");
          expectNamed(ntohs(udph->dest) == 443, "preserves_inner_destination_port");
          transportPayload = reinterpret_cast<const uint8_t *>(udph + 1);
        }
      }

      expectNamed(transportPayload != nullptr && std::memcmp(transportPayload, payload.data(), payload.size()) == 0,
                  "preserves_payload");
    }

    // Between link-local addresses the same envelope crosses the netkit pair
    // with the owning machine's name and leaves by the private device.
    BPFProgram linkProgram = {};
    expectNamed(linkProgram.load(objectPath, "ct_link_ingress"_ctv), "loads_host_netkit_hook");
    if (linkProgram.prog_fd >= 0)
    {
      const uint8_t siblingMAC[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x0b};
      const uint8_t privateMAC[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0xaa};
      route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
      std::memcpy(route.next_hop_mac, siblingMAC, sizeof(siblingMAC));
      parseIPv6Bytes("fe80::a", route.source6);
      parseIPv6Bytes("fe80::b", route.next_hop6);
      switchboard_overlay_egress_device6_key egressKey = {};
      std::memcpy(egressKey.source, route.source6, sizeof(egressKey.source));
      switchboard_overlay_egress_device6_value egress = {};
      egress.ifindex = 7;
      std::memcpy(egress.source_mac, privateMAC, sizeof(privateMAC));
      expectNamed(updateProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey, route) &&
                      updateProgramMapElement(linkProgram, "ovl_mach_full"_ctv, routeKey, route) &&
                      updateProgramMapElement(linkProgram, "ovl_egdev6"_ctv, egressKey, egress),
                  "sets_link_local_route");
      struct __sk_buff handoff = {};
      opts.ctx_out = &handoff;
      opts.ctx_size_out = sizeof(handoff);
      opts.data_size_out = static_cast<__u32>(output.size());
      expectNamed(bpf_prog_test_run_opts(peerProgram.prog_fd, &opts) == 0 && opts.retval == NETKIT_PASS &&
                      handoff.mark == SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK && handoff.priority == machineFragment,
                  "names_the_owning_machine_to_the_host_end");
      auto sendWith = [&](uint32_t priority, Vector<uint8_t>& sent) -> uint32_t {
        sent.resize(output.size());
        struct __sk_buff context = {};
        context.mark = SWITCHBOARD_OVERLAY_DIRECT_EGRESS_SKB_MARK;
        context.priority = priority;
        LIBBPF_OPTS(bpf_test_run_opts, linkOpts,
                    .data_in = output.data(), .data_out = sent.data(),
                    .data_size_in = opts.data_size_out, .data_size_out = static_cast<__u32>(sent.size()),
                    .ctx_in = &context, .ctx_size_in = sizeof(context), .repeat = 1, );
        return bpf_prog_test_run_opts(linkProgram.prog_fd, &linkOpts) == 0 ? linkOpts.retval : UINT32_MAX;
      };
      Vector<uint8_t> sent = {};
      expectNamed(sendWith(handoff.priority, sent) == TC_ACT_REDIRECT &&
                      std::memcmp(reinterpret_cast<const ethhdr *>(sent.data())->h_source, privateMAC, sizeof(privateMAC)) == 0 &&
                      std::memcmp(reinterpret_cast<const ethhdr *>(sent.data())->h_dest, siblingMAC, sizeof(siblingMAC)) == 0,
                  "leaves_by_the_private_device");
      expectNamed(sendWith(0, sent) == TC_ACT_SHOT && sendWith(handoff.priority ^ 1u, sent) == TC_ACT_SHOT,
                  "refuses_an_envelope_without_its_machines_name");
      linkProgram.close();
    }

    peerProgram.close();
  }
}

static void testContainerPeerEgressRouterRewritesIPv4WormholeSource(TestSuite& suite, uint8_t proto)
{
  const char *label = proto == IPPROTO_TCP
                          ? "container_peer_egress_router_ipv4_wormhole_source_tcp"
                          : "container_peer_egress_router_ipv4_wormhole_source_udp";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  expectNamed(peerProgram.load(objectPath, "ct_egress"_ctv), "loads_program");
  if (peerProgram.prog_fd < 0)
  {
    return;
  }

  container_network_policy networkPolicy = {};
  networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  networkPolicy.requiresPublic4 = 1;
  networkPolicy.containerFragment = 0x4e;
  networkPolicy.interContainerMTU = 9000;
  peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);
  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0x16;
  localSubnet.mpfx[1] = 0x25;
  localSubnet.mpfx[2] = 0x5b;
  peerProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  __u32 nicIfidx = 77;
  peerProgram.setArrayElement("ct_dev_map"_ctv, 0, nicIfidx);

  mac localMAC = {};
  localMAC.mac[0] = 0x02;
  localMAC.mac[1] = 0x42;
  localMAC.mac[2] = 0xac;
  localMAC.mac[3] = 0x11;
  localMAC.mac[4] = 0x00;
  localMAC.mac[5] = 0x0a;
  peerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

  mac gatewayMAC = {};
  gatewayMAC.mac[0] = 0x02;
  gatewayMAC.mac[1] = 0x42;
  gatewayMAC.mac[2] = 0xac;
  gatewayMAC.mac[3] = 0x11;
  gatewayMAC.mac[4] = 0x00;
  gatewayMAC.mac[5] = 0x01;
  peerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  switchboard_wormhole_egress4_key bindingKey = makeWormholeEgress4Key("198.18.0.1", 8443, proto);
  switchboard_wormhole_egress_binding binding = {};
  binding.addr4 = parseIPv4Address("198.18.0.1").s_addr;
  binding.port = htons(443);
  binding.proto = proto;
  binding.is_ipv6 = 0;
  binding.owner_generation = 1;
  switchboard_wormhole_egress_key containerBindingKey = {};
  containerBindingKey.container[0] = localSubnet.dpfx;
  std::memcpy(containerBindingKey.container + 1, localSubnet.mpfx, sizeof(localSubnet.mpfx));
  containerBindingKey.container[4] = networkPolicy.containerFragment;
  containerBindingKey.ipv4 = 1;
  containerBindingKey.port = htons(8443);
  containerBindingKey.proto = proto;
  expectNamed(updateProgramMapElement(peerProgram, "wh_egress4"_ctv, bindingKey, binding) &&
                  updateProgramMapElement(peerProgram, "wh_egress"_ctv, containerBindingKey, binding),
              "sets_ipv4_container_authenticated_binding");
  flow_key replyKey = {};
  replyKey.src = bindingKey.addr;
  replyKey.dst = parseIPv4Address("10.0.0.1").s_addr;
  replyKey.port16[0] = bindingKey.port;
  replyKey.port16[1] = htons(49'152);
  replyKey.proto = proto;
  switchboard_wormhole_flow owner = {};
  owner.binding = binding;
  owner.container[0] = localSubnet.dpfx;
  std::memcpy(owner.container + 1, localSubnet.mpfx, sizeof(localSubnet.mpfx));
  owner.container[4] = networkPolicy.containerFragment;
  owner.disposition = SWITCHBOARD_WORMHOLE_FLOW_PUBLIC;
  owner.phase = proto == IPPROTO_TCP ? SWITCHBOARD_WORMHOLE_FLOW_ESTABLISHED : SWITCHBOARD_WORMHOLE_FLOW_REVERSE_SEEN;
  owner.expiresAtNs = UINT64_MAX;
  switchboard_wormhole_flow_key ownerKey = switchboardWormholeFlowMapKey(&replyKey, binding.owner_generation);
  bool ownerInstalled = proto == IPPROTO_TCP
                            ? updateProgramMapElement(peerProgram, "wh_flows"_ctv, ownerKey, owner)
                            : updateProgramMapElement(peerProgram, "wh_pending"_ctv, ownerKey, owner);
  expectNamed(ownerInstalled,
              "sets_exact_ipv4_reverse_owner");

  Vector<uint8_t> payload = {};
  payload.resize(32);
  for (uint32_t index = 0; index < payload.size(); index += 1)
  {
    payload[index] = static_cast<uint8_t>((index * 19u + 3u) & 0xffu);
  }

  Vector<uint8_t> frame = makeIPv4L4FrameWithPayload(
      "198.18.0.1",
      "10.0.0.1",
      proto,
      8443,
      49'152,
      payload);
  Vector<uint8_t> output = {};
  output.resize(frame.size() + 64u);

  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == NETKIT_PASS, "passes_to_host");
  expectNamed(opts.data_size_out == frame.size(), "keeps_packet_size");

  if (runResult == 0 && opts.data_size_out >= sizeof(struct ethhdr) + sizeof(struct iphdr))
  {
    const struct ethhdr *eth = reinterpret_cast<const struct ethhdr *>(output.data());
    const struct iphdr *ip4 = reinterpret_cast<const struct iphdr *>(eth + 1);
    expectNamed(eth->h_proto == bpf_htons(ETH_P_IP), "keeps_ipv4_ethertype");
    expectNamed(ip4->saddr == parseIPv4Address("198.18.0.1").s_addr, "keeps_external_source_address");
    expectNamed(ip4->daddr == parseIPv4Address("10.0.0.1").s_addr, "keeps_client_destination_address");

    const uint8_t *transportPayload = nullptr;
    if (proto == IPPROTO_TCP)
    {
      const struct tcphdr *tcph = reinterpret_cast<const struct tcphdr *>(ip4 + 1);
      expectNamed(ntohs(tcph->source) == 443, "rewrites_source_port");
      expectNamed(ntohs(tcph->dest) == 49'152, "keeps_destination_port");
      transportPayload = reinterpret_cast<const uint8_t *>(tcph + 1);
    }
    else
    {
      const struct udphdr *udph = reinterpret_cast<const struct udphdr *>(ip4 + 1);
      expectNamed(ntohs(udph->source) == 443, "rewrites_source_port");
      expectNamed(ntohs(udph->dest) == 49'152, "keeps_destination_port");
      transportPayload = reinterpret_cast<const uint8_t *>(udph + 1);
    }

    expectNamed(transportPayload != nullptr && std::memcmp(transportPayload, payload.data(), payload.size()) == 0,
                "preserves_payload");
  }

  peerProgram.close();
}

static void testContainerPeerEgressRouterRoutesIPv6QuicHighSlotPortal(TestSuite& suite)
{
  const char *label = "container_peer_egress_router_ipv6_quic_high_slot_portal";
  auto expectNamed = [&](bool condition, const char *suffix) -> void {
    char name[256] = {};
    std::snprintf(name, sizeof(name), "%s_%s", label, suffix);
    suite.expect(condition, name);
  };

  String objectPath = {};
  objectPath.assign(PRODIGY_TEST_BINARY_DIR);
  objectPath.append("/container.egress.router.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  expectNamed(peerProgram.load(objectPath, "ct_egress"_ctv), "loads_program");
  if (peerProgram.prog_fd < 0)
  {
    return;
  }

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[0] = 0xfb;
  localSubnet.mpfx[1] = 0xde;
  localSubnet.mpfx[2] = 0xab;
  peerProgram.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  container_network_policy networkPolicy = {};
  networkPolicy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  networkPolicy.interContainerMTU = 9000u;
  networkPolicy.containerFragment = 0x7e;
  peerProgram.setArrayElement("ct_net_policy"_ctv, 0, networkPolicy);

  __u32 nicIfidx = 77;
  peerProgram.setArrayElement("ct_dev_map"_ctv, 0, nicIfidx);

  mac localMAC = {};
  localMAC.mac[0] = 0x02;
  localMAC.mac[1] = 0x42;
  localMAC.mac[2] = 0xac;
  localMAC.mac[3] = 0x11;
  localMAC.mac[4] = 0x00;
  localMAC.mac[5] = 0x0a;
  peerProgram.setArrayElement("mac_map"_ctv, 0, localMAC);

  mac gatewayMAC = {};
  gatewayMAC.mac[0] = 0x02;
  gatewayMAC.mac[1] = 0x42;
  gatewayMAC.mac[2] = 0xac;
  gatewayMAC.mac[3] = 0x11;
  gatewayMAC.mac[4] = 0x00;
  gatewayMAC.mac[5] = 0x01;
  peerProgram.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);

  switchboard_overlay_config overlayConfig = {};
  overlayConfig.container_network_enabled = 1;
  peerProgram.setArrayElement("ovl_config"_ctv, 0, overlayConfig);

  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = 1;
  parseIPv6Bytes("fd00:10::c", route.source6);
  parseIPv6Bytes("fd00:10::d", route.next_hop6);
  switchboard_overlay_machine_route_key routeKey = switchboardMakeOverlayMachineRouteKey(
      switchboardMakeOverlayMachineIdentity(1, 0xad8c51u));
  expectNamed(updateProgramMapElement(peerProgram, "ovl_mach_full"_ctv, routeKey, route),
              "sets_remote_app_overlay_route");

  uint8_t appContainerID[5] = {0x01, 0xad, 0x8c, 0x51, 0xb9};
  uint8_t external6[16] = {};
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::1", external6);

  uint8_t key[16] = {
      0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
      0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01};
  ProdigyQuicCidEncryptor encryptor = {};
  expectNamed(encryptor.setKey(key), "encryptor_accepts_key");

  struct sockaddr_in6 cidDestination = {};
  cidDestination.sin6_family = AF_INET6;
  cidDestination.sin6_port = htons(443);
  std::memcpy(cidDestination.sin6_addr.s6_addr, external6, sizeof(cidDestination.sin6_addr.s6_addr));

  uint32_t nonceCursor = 11;
  ProdigyQuicCID cid = prodigyGenerateQuicCID(encryptor,
                                              appContainerID,
                                              &nonceCursor,
                                              reinterpret_cast<const struct sockaddr *>(&cidDestination));
  expectNamed(cid.id_len == QUIC_CID_LEN, "generates_ipv6_cid");

  portal_definition portal = {};
  std::memcpy(portal.addr6, external6, sizeof(portal.addr6));
  portal.port = htons(443);
  portal.proto = IPPROTO_UDP;

  portal_meta meta = {};
  meta.flags = F_QUIC_PORTAL;
  meta.slot = 1020u;
  expectNamed(updateProgramMapElement(peerProgram, "ext_portals"_ctv, portal, meta),
              "installs_high_slot_quic_portal");

  switchboard_wormhole_target_key targetKey = {};
  targetKey.slot = meta.slot;
  std::memcpy(targetKey.container, appContainerID, sizeof(targetKey.container));
  uint16_t targetPort = htons(8443);
  expectNamed(updateProgramMapElement(peerProgram, "wh_targets"_ctv, targetKey, targetPort),
              "installs_target_container_port");

  struct
  {
    uint32_t rk[44];
  } aesState = {};
  expectNamed(prodigyBuildQuicCidDecryptRoundKeys(key, aesState.rk),
              "builds_decrypt_state");

  uint32_t decryptIndex = quicCidPortalDecryptMapIndex(meta.slot, quicCidEncryptedKeyIndex(cid.id));
  expectNamed(updateProgramMapElement(peerProgram, "quic_cid_dec"_ctv, decryptIndex, aesState),
              "installs_high_slot_decrypt_state");

  Vector<uint8_t> frame = makeIPv6QuicLongHeaderFrame(
      "fdf8:d94c:7c33:e26e:ca4b:f501:fbde:ab7e",
      "2602:fac0:0:12ab:34cd::1",
      41'252,
      443,
      QUIC_V1_HANDSHAKE,
      cid,
      true);
  Vector<uint8_t> output = {};
  output.resize(frame.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header) + 64u);

  LIBBPF_OPTS(bpf_test_run_opts, opts,
              .data_in = frame.data(),
              .data_out = output.data(),
              .data_size_in = static_cast<__u32>(frame.size()),
              .data_size_out = static_cast<__u32>(output.size()),
              .repeat = 1, );

  int runResult = bpf_prog_test_run_opts(peerProgram.prog_fd, &opts);
  expectNamed(runResult == 0, "test_run_succeeds");
  expectNamed(opts.retval == NETKIT_PASS, "passes_to_host");
  expectNamed(opts.data_size_out == frame.size() + sizeof(struct ipv6hdr) + sizeof(struct switchboard_wormhole_overlay_header), "adds_outer_ipv6_and_provenance_headers");

  if (runResult == 0 && opts.data_size_out >= (sizeof(struct ethhdr) + (2u * sizeof(struct ipv6hdr)) + sizeof(struct switchboard_wormhole_overlay_header) + sizeof(struct udphdr) + sizeof(struct quic_long_header)))
  {
    const uint8_t expectedGatewayMAC[6] = {0x02, 0x42, 0xac, 0x11, 0x00, 0x01};
    const uint8_t expectedLocalMAC[6] = {0x02, 0x42, 0xac, 0x11, 0x00, 0x0a};
    uint8_t expectedOuterSrc[16] = {};
    uint8_t expectedOuterDst[16] = {};
    uint8_t expectedInnerSrc[16] = {};
    uint8_t expectedInnerDst[16] = {};
    parseIPv6Bytes("fd00:10::c", expectedOuterSrc);
    parseIPv6Bytes("fd00:10::d", expectedOuterDst);
    parseIPv6Bytes("fdf8:d94c:7c33:e26e:ca4b:f501:fbde:ab7e", expectedInnerSrc);
    parseIPv6Bytes("2602:fac0:0:12ab:34cd::1", expectedInnerDst);

    const struct ethhdr *eth = reinterpret_cast<const struct ethhdr *>(output.data());
    expectNamed(eth->h_proto == bpf_htons(ETH_P_IPV6), "sets_outer_ethertype");
    expectNamed(std::memcmp(eth->h_source, expectedLocalMAC, sizeof(expectedLocalMAC)) == 0,
                "sets_source_mac");
    expectNamed(std::memcmp(eth->h_dest, expectedGatewayMAC, sizeof(expectedGatewayMAC)) == 0,
                "sets_gateway_mac");

    const struct ipv6hdr *outer6 = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
    expectNamed(outer6->nexthdr == IPPROTO_GRE, "wraps_inner_ipv6_with_keyed_gre");
    expectNamed(std::memcmp(outer6->saddr.s6_addr, expectedOuterSrc, sizeof(expectedOuterSrc)) == 0,
                "sets_outer_source");
    expectNamed(std::memcmp(outer6->daddr.s6_addr, expectedOuterDst, sizeof(expectedOuterDst)) == 0,
                "sets_outer_destination");

    const struct switchboard_wormhole_overlay_header *provenance = reinterpret_cast<const struct switchboard_wormhole_overlay_header *>(outer6 + 1);
    expectNamed(switchboardWormholeOverlayHeaderValid(provenance), "writes_valid_provenance_header");
    expectNamed(provenance->reserved == 0, "omits_host_local_portal_slot");
    expectNamed(std::memcmp(provenance->container, appContainerID, sizeof(appContainerID)) == 0,
                "preserves_quic_selected_container");
    const struct ipv6hdr *inner6 = reinterpret_cast<const struct ipv6hdr *>(provenance + 1);
    const struct udphdr *udph = reinterpret_cast<const struct udphdr *>(inner6 + 1);
    const struct quic_long_header *quic = reinterpret_cast<const struct quic_long_header *>(udph + 1);
    __u16 expectedChecksum = checksumIPv6Transport(
        inner6->saddr.s6_addr,
        inner6->daddr.s6_addr,
        IPPROTO_UDP,
        udph,
        ntohs(udph->len),
        __builtin_offsetof(struct udphdr, check));

    expectNamed(inner6->nexthdr == IPPROTO_UDP, "keeps_udp_inner_protocol");
    expectNamed(std::memcmp(inner6->saddr.s6_addr, expectedInnerSrc, sizeof(expectedInnerSrc)) == 0,
                "preserves_probe_source");
    expectNamed(std::memcmp(inner6->daddr.s6_addr, expectedInnerDst, sizeof(expectedInnerDst)) == 0,
                "preserves_external_destination_until_target_host");
    expectNamed(ntohs(udph->source) == 41'252, "preserves_source_port");
    expectNamed(ntohs(udph->dest) == 443, "preserves_external_port_until_target_host");
    expectNamed(udph->check == expectedChecksum, "recomputes_udp_checksum");
    expectNamed((quic->flags & QUIC_V1_PACKET_TYPE_MASK) == QUIC_V1_HANDSHAKE,
                "preserves_handshake_packet_type");
    expectNamed(quic->conn_id_lens == QUIC_CID_LEN && std::memcmp(quic->dst_cid, cid.id, cid.id_len) == 0,
                "preserves_routing_cid_payload");
  }

  peerProgram.close();
}

static void testDeclaredNetworkIdleTCPFlowReauthorization(TestSuite& suite)
{
  String egressPath = {};
  egressPath.assign(PRODIGY_TEST_BINARY_DIR);
  egressPath.append("/container.egress.router.declared.ebpf.o"_ctv);
  String ingressPath = {};
  ingressPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressPath.append("/container.ingress.router.declared.ebpf.o"_ctv);

  BPFProgram egress = {};
  BPFProgram ingress = {};
  const bool loaded =
      suite.require(egress.load(egressPath, "ct_egress"_ctv),
                    "declared_idle_flow_loads_egress_router") &&
      suite.require(ingress.load(ingressPath, "ct_ingress"_ctv),
                    "declared_idle_flow_loads_ingress_router");
  if (loaded == false)
  {
    ingress.close();
    egress.close();
    return;
  }

  container_network_policy egressPolicy = {};
  egressPolicy.mode = CONTAINER_NETWORK_DECLARED_ONLY;
  egressPolicy.interContainerMTU = 9000;
  egressPolicy.containerFragment = 0x01;
  container_network_policy ingressPolicy = egressPolicy;
  ingressPolicy.containerFragment = 0x02;
  egress.setArrayElement("ct_net_policy"_ctv, 0, egressPolicy);
  ingress.setArrayElement("ct_net_policy"_ctv, 0, ingressPolicy);

  local_container_subnet6 localSubnet = {};
  localSubnet.dpfx = 0x01;
  localSubnet.mpfx[2] = 0x0a;
  egress.setArrayElement("lc_subnet"_ctv, 0, localSubnet);
  ingress.setArrayElement("lc_subnet"_ctv, 0, localSubnet);

  constexpr const char *sourceAddress = "fdf8:d94c:7c33:e26e:ca4b:f501:0:a01";
  constexpr const char *targetAddress = "fdf8:d94c:7c33:e26e:ca4b:f501:0:a02";
  constexpr uint16_t sourcePort = 57716;
  constexpr uint16_t targetPort = 43105;

  container_service_peer subscription = {};
  parseIPv6Bytes(targetAddress, subscription.address);
  subscription.port = htons(targetPort);
  container_service_peer advertisement = {};
  parseIPv6Bytes(sourceAddress, advertisement.address);
  advertisement.port = htons(targetPort);
  const __u8 present = 1;
  suite.require(updateProgramMapElement(egress, "ct_sub_targets"_ctv, subscription, present) &&
                    updateProgramMapElement(ingress, "ct_adv_sources"_ctv, advertisement, present),
                "declared_idle_flow_seeds_current_pairing");

  flow_key forward = {};
  parseIPv6Bytes(sourceAddress, reinterpret_cast<uint8_t *>(forward.srcv6));
  parseIPv6Bytes(targetAddress, reinterpret_cast<uint8_t *>(forward.dstv6));
  forward.port16[0] = htons(sourcePort);
  forward.port16[1] = htons(targetPort);
  forward.proto = IPPROTO_TCP;
  flow_key reverse = {};
  std::memcpy(reverse.srcv6, forward.dstv6, sizeof(reverse.srcv6));
  std::memcpy(reverse.dstv6, forward.srcv6, sizeof(reverse.dstv6));
  reverse.port16[0] = forward.port16[1];
  reverse.port16[1] = forward.port16[0];
  reverse.proto = forward.proto;
  const container_tcp_flow expired = {.expiresAtNs = 1};
  suite.require(updateProgramMapElement(egress, "ct_tcp_flows"_ctv, forward, expired) &&
                    updateProgramMapElement(ingress, "ct_tcp_flows"_ctv, reverse, expired),
                "declared_idle_flow_seeds_expired_bidirectional_state");

  Vector<uint8_t> payload = {};
  payload.push_back(0x5a);
  Vector<uint8_t> frame = makeIPv6L4FrameWithPayload(
      sourceAddress, targetAddress, IPPROTO_TCP, sourcePort, targetPort, payload, true);
  struct ipv6hdr *ip6h = reinterpret_cast<struct ipv6hdr *>(frame.data() + sizeof(struct ethhdr));
  struct tcphdr *tcp = reinterpret_cast<struct tcphdr *>(ip6h + 1);
  tcp->syn = 0;
  tcp->ack = 1;
  tcp->check = 0;
  tcp->check = checksumIPv6Transport(
      ip6h->saddr.s6_addr, ip6h->daddr.s6_addr, IPPROTO_TCP, tcp,
      sizeof(struct tcphdr) + payload.size(), __builtin_offsetof(struct tcphdr, check));

  auto run = [&](BPFProgram& program, const char *name) -> int {
    Vector<uint8_t> output = {};
    output.resize(frame.size() + 64u);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );
    const int result = bpf_prog_test_run_opts(program.prog_fd, &opts);
    suite.expect(result == 0, name);
    return result == 0 ? int(opts.retval) : -1;
  };

  suite.expect(run(egress, "declared_idle_flow_egress_reauthorization_runs") == NETKIT_PASS,
               "declared_idle_flow_egress_reauthorizes_current_pairing");
  suite.expect(run(ingress, "declared_idle_flow_ingress_reauthorization_runs") == NETKIT_PASS,
               "declared_idle_flow_ingress_reauthorizes_current_pairing");
  container_tcp_flow refreshed = {};
  suite.expect(lookupProgramMapElement(egress, "ct_tcp_flows"_ctv, forward, refreshed) &&
                   refreshed.expiresAtNs > expired.expiresAtNs,
               "declared_idle_flow_egress_refreshes_expiry");
  suite.expect(lookupProgramMapElement(ingress, "ct_tcp_flows"_ctv, reverse, refreshed) &&
                   refreshed.expiresAtNs > expired.expiresAtNs,
               "declared_idle_flow_ingress_refreshes_expiry");

  suite.require(deleteProgramMapElement(egress, "ct_sub_targets"_ctv, subscription) &&
                    deleteProgramMapElement(ingress, "ct_adv_sources"_ctv, advertisement) &&
                    updateProgramMapElement(egress, "ct_tcp_flows"_ctv, forward, expired) &&
                    updateProgramMapElement(ingress, "ct_tcp_flows"_ctv, reverse, expired),
                "declared_idle_flow_revokes_pairing_and_reexpires_state");
  suite.expect(run(egress, "declared_idle_flow_revoked_egress_runs") == NETKIT_DROP,
               "declared_idle_flow_revoked_egress_fails_closed");
  suite.expect(run(ingress, "declared_idle_flow_revoked_ingress_runs") == NETKIT_DROP,
               "declared_idle_flow_revoked_ingress_fails_closed");

  ingress.close();
  egress.close();
}

// Every new control stream starts with a Switchboard reset. It leaves the
// private overlay's links attached, and a pairing whose peer is reached through
// them waits for as long as the overlay is not ready.
static void testSwitchboardResetKeepsPrivateOverlayReady(TestSuite& suite)
{
  ScopedRuntimeSyncRing ring = {};
  OverlayTestNeuron neuron;
  auto *previousNeuron = thisNeuron;
  thisNeuron = &neuron;
  neuron.attachPrivateOverlayForTest(77);
  String reset = {};
  Message::appendEcho(reset, static_cast<uint16_t>(NeuronTopic::resetSwitchboardState));
  neuron.neuronHandler(reinterpret_cast<Message *>(reset.data()));
  suite.expect(neuron.readyPrivateOverlayInterfaceIndex() == 77,
               "switchboard_reset_keeps_private_overlay_ready");
  neuron.dropSwitchboardForTest();
  thisNeuron = previousNeuron;
}

static void testPairingForwardingTables(TestSuite& suite)
{
  OverlayTestNeuron neuron;
  auto *previousNeuron = thisNeuron;
  thisNeuron = &neuron;
  neuron.lcsubnet6.dpfx = 1;
  neuron.lcsubnet6.mpfx[2] = 1;
  Container container = {};
  container.plan.uuid = 41;
  container.plan.fragment = 1;
  container.plan.networkAccess = ContainerNetworkAccess::declaredOnly;
  SwitchboardOverlayRoutingConfig config = {};
  config.containerNetworkViaOverlay = true;
  neuron.seedOverlayRoutingConfigForTest(config);

  BPFProgram egress = {};
  String path(PRODIGY_TEST_BINARY_DIR);
  path.append("/container.egress.router.declared.ebpf.o"_ctv);
  if (!suite.require(egress.load(path, "ct_egress"_ctv), "pairing_table_load_declared_egress")) {
    thisNeuron = previousNeuron; return;
  }
  container.peer_program = &egress;
  const auto address = [](const char *text) {
    uint128_t value = 0; parseIPv6Bytes(text, reinterpret_cast<uint8_t *>(&value)); return value;
  };
  const uint128_t sameSite = address("fdf8:d94c:7c33:e26e:ca4b:f501:0:b01");
  const uint128_t remote = address("fdf8:d94c:7c33:e26e:ca4b:f502:0:c01");
  const auto exact = switchboardMakeOverlayMachineRouteKey(switchboardMakeOverlayMachineIdentity(1, 11));
  const auto site = switchboardMakeOverlayMachineRouteKey(switchboardMakeOverlayDatacenterRouteKey(2));
  constexpr uint64_t service = 0x7182, otherService = 0x7183;
  const SubscriptionPairing localPair(1, sameSite, service, 43000);
  const SubscriptionPairing first(2, remote, service, 43000), second(3, remote, otherService, 43001);
  container.plan.applySubscriptionPairing(localPair, true);
  container.plan.applySubscriptionPairing(first, true);
  container.plan.applySubscriptionPairing(second, true);
  suite.expect(!container.pairingForwardingReady(sameSite) && !container.pairingForwardingReady(remote),
               "pairing_table_missing_machine_and_site_keep_pairing_pending");

  SwitchboardOverlayMachineRoute machine = {};
  machine.machineFragment = exact.fragment; machine.sourceAddress = IPAddress("fd00:1::1", true);
  machine.nextHop = IPAddress("fd00:1::b", true); machine.useGatewayMAC = true;
  SwitchboardOverlayMachineRoute gateway = {};
  gateway.machineFragment = site.fragment; gateway.sourceAddress = IPAddress("2001:db8:1::1", true);
  gateway.nextHop = IPAddress("2001:db8:2::1", true); gateway.useGatewayMAC = true;
  config.machineRoutes = {machine, gateway}; neuron.seedOverlayRoutingConfigForTest(config);
  suite.expect(container.pairingForwardingReady(sameSite) && container.pairingForwardingReady(remote),
               "pairing_table_accepts_installed_machine_and_site");
  switchboard_overlay_machine_route actual = {};
  switchboard_overlay_site_route_set sites = {};
  suite.expect(lookupProgramMapElement(egress, "ovl_mach_full"_ctv, exact, actual) &&
               !std::memcmp(actual.next_hop6, machine.nextHop.v6, 16) &&
               lookupProgramMapElement(egress, "ovl_site_rts_v2"_ctv, site, sites) && sites.count == 1 &&
               !std::memcmp(sites.candidates[0].next_hop6, gateway.nextHop.v6, 16),
               "pairing_table_selects_expected_underlay_and_remote_gateway");
  suite.expect(deleteProgramMapElement(egress, "ovl_site_rts_v2"_ctv, site) &&
               container.pairingForwardingReady(remote) &&
               lookupProgramMapElement(egress, "ovl_site_rts_v2"_ctv, site, sites),
               "pairing_replay_repairs_missing_entry_in_same_loaded_map");
  container.plan.applySubscriptionPairing(first, false);
  suite.expect(container.syncPeerOverlayRoutingProgram() &&
               lookupProgramMapElement(egress, "ovl_site_rts_v2"_ctv, site, sites),
               "pairing_table_retains_site_for_second_consumer");
  container.plan.applySubscriptionPairing(second, false);
  suite.expect(container.syncPeerOverlayRoutingProgram() &&
               !lookupProgramMapElement(egress, "ovl_site_rts_v2"_ctv, site, sites) &&
               lookupProgramMapElement(egress, "ovl_mach_full"_ctv, exact, actual),
               "pairing_table_retires_site_preserves_unrelated_machine");
  container.plan.applySubscriptionPairing(localPair, false);
  suite.expect(container.syncPeerOverlayRoutingProgram() &&
               !lookupProgramMapElement(egress, "ovl_mach_full"_ctv, exact, actual),
               "pairing_table_retires_machine_after_final_consumer");
  container.peer_program = nullptr;
  thisNeuron = previousNeuron;
  egress.close();
}

// A declaredOnly container may dial, from its whitehole, a public address this
// cluster serves on a machine it is not paired with. Its egress encapsulates
// that packet to the serving machine, so it needs that machine's route.
static void testDeclaredWhiteholeReachesOwnWormholeMachine(TestSuite& suite)
{
  ScopedRuntimeSyncRing ring;
  OverlayTestNeuron neuron;
  auto *previousNeuron = thisNeuron;
  thisNeuron = &neuron;
  neuron.lcsubnet6.dpfx = 1;
  neuron.lcsubnet6.mpfx[2] = 1;

  // Not an interface: every program here is loaded and none is attached.
  const uint32_t ifindex = 0x60000000u | uint32_t(::getpid());
  String directory(PRODIGY_TEST_BINARY_DIR);
  const auto load = [&](BPFProgram& program, const char *object, StringType auto&& name, bool shared) {
    String path = directory;
    path.append('/');
    path.append(object);
    bool reused = true;
    return program.load(path, name, [&](struct bpf_object *opened, Vector<int>& innerMapFDs) {
      if (shared) reused = switchboardReusePinnedHostAffinity(opened, ifindex, innerMapFDs);
    }) && reused;
  };
  BPFProgram egress = {}, plainEgress = {}, balancer = {}, hostIngress = {}, hostEgress = {};
  String affinityPin = {};
  switchboardHostAffinityPinPath(affinityPin, ifindex);
  const bool loaded = load(egress, "container.egress.router.declared.ebpf.o", "ct_egress"_ctv, false) &&
      load(plainEgress, "container.egress.router.declared.ebpf.o", "ct_egress"_ctv, false) &&
      load(hostIngress, "host.ingress.router.ebpf.o", "host_ingress"_ctv, false) &&
      switchboardPinHostAffinity(&hostIngress, ifindex) &&
      load(hostEgress, "host.egress.router.ebpf.o", "host_egress"_ctv, true) &&
      load(balancer, "balancer.ebpf.o", "bal_ingress"_ctv, true);
  if (!suite.require(loaded, "whitehole_wormhole_route_loads_programs"))
  {
    (void)::unlink(affinityPin.c_str());
    thisNeuron = previousNeuron;
    return;
  }

  Container client = {}, plain = {};
  client.plan.uuid = 51;
  client.plan.fragment = 2;
  client.plan.networkAccess = ContainerNetworkAccess::declaredOnly;
  client.peer_program = &egress;
  plain.plan = client.plan;
  plain.plan.uuid = 52;
  plain.plan.fragment = 3;
  plain.peer_program = &plainEgress;
  Whitehole whitehole = {};
  whitehole.hasAddress = true;
  whitehole.address = IPAddress("2602:fac0:0:12ab:34cd::b", true);
  whitehole.sourcePort = 49152;
  whitehole.bindingNonce = 1;
  client.plan.whiteholes.push_back(whitehole);
  neuron.registerContainerForTest(&client);
  neuron.registerContainerForTest(&plain);

  // Machines 11 and 12 can serve the wormhole; 13 never does.
  SwitchboardOverlayRoutingConfig config = {};
  config.containerNetworkViaOverlay = true;
  const char *underlay[] = {"fd00:1::b", "fd00:1::c", "fd00:1::d"};
  for (uint32_t index = 0; index < 3; ++index)
  {
    SwitchboardOverlayMachineRoute route = {};
    route.machineFragment = switchboardMakeOverlayMachineIdentity(1, 11 + index);
    route.sourceAddress = IPAddress("fd00:1::1", true);
    route.nextHop = IPAddress(underlay[index], true);
    route.useGatewayMAC = true;
    config.machineRoutes.push_back(route);
  }
  neuron.seedOverlayRoutingConfigForTest(config);

  const auto routed = [](BPFProgram& program, uint32_t machine) {
    switchboard_overlay_machine_route route = {};
    return lookupProgramMapElement(program, "ovl_mach_full"_ctv,
        switchboardMakeOverlayMachineRouteKey(switchboardMakeOverlayMachineIdentity(1, machine)), route);
  };
  const auto routes = [&](bool first, bool second) {
    return routed(egress, 11) == first && routed(egress, 12) == second && !routed(egress, 13) &&
           !routed(plainEgress, 11) && !routed(plainEgress, 12) && !routed(plainEgress, 13);
  };

  Vector<IPPrefix> prefixes = {};
  prefixes.push_back(makePrefix("2602:fac0:0:12ab:34cd::3/128"));
  neuron.serveWormholesForTest(ifindex, balancer, hostIngress, hostEgress, prefixes);
  Wormhole wormhole = {};
  wormhole.externalAddress = IPAddress("2602:fac0:0:12ab:34cd::3", true);
  wormhole.externalPort = 443;
  wormhole.containerPort = 8443;
  wormhole.layer4 = IPPROTO_TCP;
  Vector<Wormhole> wormholes = {};
  wormholes.push_back(wormhole);
  // Container fragments 1 and 2 on machine 11, and 1 on machine 12.
  constexpr uint32_t onFirst = 0x0100000bu, alsoOnFirst = 0x0200000bu, onSecond = 0x0100000cu;

  suite.expect(client.syncPeerOverlayRoutingProgram() && plain.syncPeerOverlayRoutingProgram() && routes(false, false),
               "whitehole_wormhole_route_absent_without_a_wormhole");
  // The boundary router attaches with the first wormhole, after the master
  // configured the prefixes: their announcement is decided again then.
  const uint32_t publications = neuron.prefixPublicationsForTest;
  neuron.openWormholesForTest(onFirst, wormholes);
  suite.expect(neuron.prefixPublicationsForTest > publications, "opening_a_wormhole_reconsiders_announced_prefixes");
  suite.expect(routes(true, false), "whitehole_wormhole_route_follows_open_on_an_unpaired_machine");

  // Send through the container's own egress program.
  container_network_policy policy = {};
  policy.mode = CONTAINER_NETWORK_DECLARED_ONLY;
  policy.interContainerMTU = 9000;
  policy.containerFragment = 2;
  switchboard_overlay_config overlay = {};
  overlay.container_network_enabled = 1;
  mac localMAC = {}, gatewayMAC = {};
  localMAC.mac[5] = 0x0a;
  gatewayMAC.mac[5] = 0x01;
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  egress.setArrayElement("lc_subnet"_ctv, 0, neuron.lcsubnet6);
  egress.setArrayElement("ovl_config"_ctv, 0, overlay);
  egress.setArrayElement("mac_map"_ctv, 0, localMAC);
  egress.setArrayElement("gw_mac_map"_ctv, 0, gatewayMAC);
  portal_definition portal = {};
  parseIPv6Bytes("2602:fac0:0:12ab:34cd::3", reinterpret_cast<uint8_t *>(portal.addr6));
  portal.port = htons(443);
  portal.proto = IPPROTO_TCP;
  portal_meta meta = {};
  meta.slot = 61;
  container_id serving = {};
  serving.hasID = true;
  constexpr uint8_t servingID[] = {1, 0, 0, 11, 1};
  std::memcpy(serving.value, servingID, sizeof(servingID));
  switchboard_wormhole_target_key target = {};
  target.slot = meta.slot;
  std::memcpy(target.container, servingID, sizeof(servingID));
  const __be16 targetPort = htons(8443);
  const int ringFD = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(container_id), RING_SIZE, nullptr);
  bool selected = ringFD >= 0;
  for (uint32_t index = 0; selected && index < RING_SIZE; ++index)
    selected = bpf_map_update_elem(ringFD, &index, &serving, BPF_ANY) == 0;
  egress.openMap("cid_rings"_ctv, [&](int fd) {
    selected = selected && fd >= 0 && bpf_map_update_elem(fd, &meta.slot, &ringFD, BPF_ANY) == 0;
  });
  if (ringFD >= 0) ::close(ringFD);
  suite.expect(selected && updateProgramMapElement(egress, "ext_portals"_ctv, portal, meta) &&
                   updateProgramMapElement(egress, "wh_targets"_ctv, target, targetPort) &&
                   bindFixtureWhiteholeSource(egress, "2602:fac0:0:12ab:34cd::b", true, IPPROTO_TCP, whitehole.sourcePort),
               "whitehole_wormhole_route_packet_fixture_selects_the_serving_container");

  Vector<uint8_t> output = {};
  uint32_t outputSize = 0;
  const auto send = [&](const char *source, uint16_t sourcePort, const char *destination, uint16_t port) -> uint32_t {
    Vector<uint8_t> payload = {};
    payload.resize(32);
    Vector<uint8_t> frame = makeIPv6L4FrameWithPayload(source, destination, IPPROTO_TCP, sourcePort, port, payload, true);
    output.resize(frame.size() + 128u);
    LIBBPF_OPTS(bpf_test_run_opts, opts,
                .data_in = frame.data(),
                .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()),
                .repeat = 1, );
    if (bpf_prog_test_run_opts(egress.prog_fd, &opts) != 0) return UINT32_MAX;
    outputSize = opts.data_size_out;
    return opts.retval;
  };
  const char *publicSource = "2602:fac0:0:12ab:34cd::b", *publicTarget = "2602:fac0:0:12ab:34cd::3";
  const char *ownAddress = "fdf8:d94c:7c33:e26e:ca4b:f501:0:102", *privateTarget = "fdf8:d94c:7c33:e26e:ca4b:f501:0:b01";
  uint8_t serverUnderlay[16] = {};
  parseIPv6Bytes(underlay[0], serverUnderlay);
  const uint32_t verdict = send(publicSource, whitehole.sourcePort, publicTarget, 443);
  const auto *outer = reinterpret_cast<const struct ipv6hdr *>(output.data() + sizeof(struct ethhdr));
  suite.expect(verdict == NETKIT_PASS && outputSize > sizeof(struct ethhdr) + 2 * sizeof(struct ipv6hdr) &&
                   std::memcmp(outer->daddr.s6_addr, serverUnderlay, sizeof(serverUnderlay)) == 0,
               "whitehole_wormhole_route_carries_the_packet_to_the_serving_machine");

  // The route is not permission: the machine's private addresses stay closed.
  suite.expect(send(ownAddress, 50000, privateTarget, 8443) == NETKIT_DROP &&
                   send(publicSource, whitehole.sourcePort, privateTarget, 8443) == NETKIT_DROP,
               "whitehole_wormhole_route_keeps_unpaired_private_addresses_closed");
  policy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);
  suite.expect(send(ownAddress, 50000, privateTarget, 8443) == NETKIT_PASS,
               "whitehole_wormhole_route_private_drop_is_the_declared_policy");
  policy.mode = CONTAINER_NETWORK_DECLARED_ONLY;
  egress.setArrayElement("ct_net_policy"_ctv, 0, policy);

  neuron.openWormholesForTest(alsoOnFirst, wormholes);
  neuron.openWormholesForTest(onSecond, wormholes);
  suite.expect(routes(true, true), "whitehole_wormhole_route_covers_every_serving_machine");
  neuron.closeWormholesForTest(onFirst);
  suite.expect(routes(true, true), "whitehole_wormhole_route_stays_while_the_machine_serves_another");
  neuron.closeWormholesForTest(alsoOnFirst);
  suite.expect(routes(false, true), "whitehole_wormhole_route_follows_the_wormhole_to_its_new_machine");

  // A pairing on the same machine is a separate consumer of the one route.
  uint128_t paired = 0;
  parseIPv6Bytes("fdf8:d94c:7c33:e26e:ca4b:f501:0:c01", reinterpret_cast<uint8_t *>(&paired));
  const SubscriptionPairing pairing(1, paired, 0x7182, 43000);
  client.plan.applySubscriptionPairing(pairing, true);
  neuron.closeWormholesForTest(onSecond);
  suite.expect(routes(false, true), "whitehole_wormhole_route_close_keeps_the_paired_machine");
  client.plan.applySubscriptionPairing(pairing, false);
  suite.expect(client.syncPeerOverlayRoutingProgram() && routes(false, false),
               "whitehole_wormhole_route_retires_after_the_last_consumer");

  suite.expect(ring.runUntil([&] { return neuron.quiesceWormholesForTest(); }),
               "whitehole_wormhole_route_drains_before_teardown");
  neuron.stopServingWormholesForTest();

  // The next process finds the target row still serving in the program and
  // knows no wormhole yet. The route stays until the master accounts for it.
  suite.expect(client.syncPeerOverlayRoutingProgram() && routes(true, false),
               "whitehole_wormhole_route_survives_a_restart_while_the_adopted_row_serves");
  neuron.closeWormholesForTest(onFirst);
  suite.expect(routes(false, false), "whitehole_wormhole_route_retires_once_the_adopted_wormhole_closes");
  neuron.dropSwitchboardForTest();
  neuron.unregisterContainerForTest(51);
  neuron.unregisterContainerForTest(52);
  client.peer_program = plain.peer_program = nullptr;
  thisNeuron = previousNeuron;
  (void)::unlink(affinityPin.c_str());
  for (BPFProgram *program : {&egress, &plainEgress, &balancer, &hostIngress, &hostEgress}) program->close();
}

static void testDeclaredNetworkSharedPairingReferences(TestSuite& suite)
{
  constexpr uint64_t firstService = 0x7182;
  constexpr uint64_t secondService = 0x7183;
  constexpr uint16_t port = 43105;
  constexpr uint128_t endpoint = uint128_t(0xfdf8d94c7c33e26eULL) << 64 | 0xca4bf50100000cf3ULL;

  ContainerPlan plan = {};
  plan.networkAccess = ContainerNetworkAccess::declaredOnly;
  plan.fragment = 1;
  for (const uint64_t service : {firstService, secondService})
  {
    plan.subscriptions.insert_or_assign(
        service, Subscription(service, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any));
    plan.advertisements.insert_or_assign(
        service, Advertisement(service, ContainerState::scheduled, ContainerState::destroying, port));
  }

  const SubscriptionPairing firstSubscription(0x101, endpoint, firstService, port);
  const SubscriptionPairing secondSubscription(0x102, endpoint, secondService, port);
  const AdvertisementPairing firstAdvertisement(0x201, endpoint, firstService);
  const AdvertisementPairing secondAdvertisement(0x202, endpoint, secondService);
  suite.require(plan.applySubscriptionPairing(firstSubscription, true) &&
                    plan.applyAdvertisementPairing(firstAdvertisement, true) &&
                    declaredNetworkPairingsValid(plan),
                "declared_shared_pairing_plan_accepts_first_operator_tuple");
  suite.expect(declaredNetworkReferencesEndpoint(plan, endpoint, port, false) &&
                   declaredNetworkReferencesEndpoint(plan, endpoint, port, true),
               "declared_shared_pairing_plan_references_first_tuple_in_both_directions");

  suite.require(plan.applySubscriptionPairing(secondSubscription, true) &&
                    plan.applyAdvertisementPairing(secondAdvertisement, true) &&
                    declaredNetworkPairingsValid(plan),
                "declared_shared_pairing_plan_accepts_second_operator_tuple");
  suite.expect(declaredNetworkReferencesEndpoint(plan, endpoint, port, false) &&
                   declaredNetworkReferencesEndpoint(plan, endpoint, port, true),
               "declared_shared_pairing_plan_keeps_shared_tuple_after_second_service");

  suite.require(plan.applySubscriptionPairing(firstSubscription, false) &&
                    plan.applyAdvertisementPairing(firstAdvertisement, false),
                "declared_shared_pairing_plan_removes_first_service");
  suite.expect(declaredNetworkReferencesEndpoint(plan, endpoint, port, false) &&
                   declaredNetworkReferencesEndpoint(plan, endpoint, port, true),
               "declared_shared_pairing_plan_retains_shared_tuple_for_second_service");

  suite.require(plan.applySubscriptionPairing(secondSubscription, false) &&
                    plan.applyAdvertisementPairing(secondAdvertisement, false),
                "declared_shared_pairing_plan_removes_last_service");
  suite.expect(!declaredNetworkReferencesEndpoint(plan, endpoint, port, false) &&
                   !declaredNetworkReferencesEndpoint(plan, endpoint, port, true),
               "declared_shared_pairing_plan_removes_unreferenced_tuple_in_both_directions");
}

static void testDeclaredNetworkPairingRevocationPreservesUnrelatedFlows(TestSuite& suite)
{
  String egressPath = {};
  egressPath.assign(PRODIGY_TEST_BINARY_DIR);
  egressPath.append("/container.egress.router.declared.ebpf.o"_ctv);
  String ingressPath = {};
  ingressPath.assign(PRODIGY_TEST_BINARY_DIR);
  ingressPath.append("/container.ingress.router.declared.ebpf.o"_ctv);

  BPFProgram peerProgram = {};
  BPFProgram primaryProgram = {};
  const bool programsLoaded =
      suite.require(peerProgram.load(egressPath, "ct_egress"_ctv),
                    "declared_pairing_revocation_loads_declared_egress_router") &&
      suite.require(primaryProgram.load(ingressPath, "ct_ingress"_ctv),
                    "declared_pairing_revocation_loads_declared_ingress_router");
  if (!programsLoaded)
  {
    primaryProgram.close();
    peerProgram.close();
    return;
  }

  Container container = {};
  container.peer_program = &peerProgram;
  container.primary_program = &primaryProgram;
  container.plan.networkAccess = ContainerNetworkAccess::declaredOnly;
  container.plan.fragment = 1;
  uint128_t revokedPeer = 0;
  uint128_t retainedPeer = 0;
  parseIPv6Bytes("fdf8:d94c:7c33:e26e:ca4b:f501:0:cf3", reinterpret_cast<uint8_t *>(&revokedPeer));
  parseIPv6Bytes("fdf8:d94c:7c33:e26e:ca4b:f501:0:bd7", reinterpret_cast<uint8_t *>(&retainedPeer));

  constexpr uint64_t firstService = 0x7182;
  constexpr uint64_t secondService = 0x7183;
  constexpr uint16_t sharedPort = 43105;
  for (const uint64_t service : {firstService, secondService})
  {
    container.plan.subscriptions.insert_or_assign(
        service, Subscription(service, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any));
    container.plan.advertisements.insert_or_assign(
        service, Advertisement(service, ContainerState::scheduled, ContainerState::destroying, sharedPort));
  }
  const SubscriptionPairing firstSubscription(0x101, revokedPeer, firstService, sharedPort);
  const SubscriptionPairing secondSubscription(0x102, revokedPeer, secondService, sharedPort);
  const AdvertisementPairing firstAdvertisement(0x201, revokedPeer, firstService);
  const AdvertisementPairing secondAdvertisement(0x202, revokedPeer, secondService);
  container_service_peer sharedTuple = {};
  std::memcpy(sharedTuple.address, &revokedPeer, sizeof(sharedTuple.address));
  sharedTuple.port = htons(sharedPort);
  __u8 installed = 0;

  suite.require(container.plan.applySubscriptionPairing(firstSubscription, true) &&
                    container.plan.applyAdvertisementPairing(firstAdvertisement, true) &&
                    container.syncDeclaredNetworkPairingPolicy(false, revokedPeer, sharedPort, false) &&
                    container.syncDeclaredNetworkPairingPolicy(false, revokedPeer, sharedPort, true),
                "declared_pairing_sync_installs_first_shared_tuple");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_sub_targets"_ctv, sharedTuple, installed) && installed == 1 &&
                   lookupProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, sharedTuple, installed) && installed == 1,
               "declared_pairing_sync_installs_first_shared_tuple_in_both_maps");

  suite.require(container.plan.applySubscriptionPairing(secondSubscription, true) &&
                    container.plan.applyAdvertisementPairing(secondAdvertisement, true) &&
                    container.syncDeclaredNetworkPairingPolicy(false, revokedPeer, sharedPort, false) &&
                    container.syncDeclaredNetworkPairingPolicy(false, revokedPeer, sharedPort, true),
                "declared_pairing_sync_adds_second_shared_service");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_sub_targets"_ctv, sharedTuple, installed) && installed == 1 &&
                   lookupProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, sharedTuple, installed) && installed == 1,
               "declared_pairing_sync_preserves_shared_tuple_after_second_service");

  suite.require(container.plan.applySubscriptionPairing(firstSubscription, false) &&
                    container.plan.applyAdvertisementPairing(firstAdvertisement, false) &&
                    container.syncDeclaredNetworkPairingPolicy(true, revokedPeer, sharedPort, false) &&
                    container.syncDeclaredNetworkPairingPolicy(true, revokedPeer, sharedPort, true),
                "declared_pairing_sync_removes_first_shared_service");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_sub_targets"_ctv, sharedTuple, installed) && installed == 1 &&
                   lookupProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, sharedTuple, installed) && installed == 1,
               "declared_pairing_sync_retains_tuple_while_second_service_remains");

  suite.require(container.plan.applySubscriptionPairing(secondSubscription, false) &&
                    container.plan.applyAdvertisementPairing(secondAdvertisement, false) &&
                    container.syncDeclaredNetworkPairingPolicy(true, revokedPeer, sharedPort, false) &&
                    container.syncDeclaredNetworkPairingPolicy(true, revokedPeer, sharedPort, true),
                "declared_pairing_sync_removes_last_shared_service");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_sub_targets"_ctv, sharedTuple, installed) == false &&
                   lookupProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, sharedTuple, installed) == false,
               "declared_pairing_sync_removes_tuple_after_last_service");

  auto makeFlow = [](uint128_t peer, uint16_t sourcePort, uint16_t destinationPort) -> flow_key {
    flow_key flow = {};
    std::memcpy(flow.dstv6, &peer, sizeof(peer));
    flow.port16[0] = htons(sourcePort);
    flow.port16[1] = htons(destinationPort);
    flow.proto = IPPROTO_TCP;
    return flow;
  };

  const flow_key revokedAdvertisement = makeFlow(revokedPeer, 43105, 37376);
  const flow_key retainedAdvertisementPeer = makeFlow(retainedPeer, 43105, 37377);
  const flow_key retainedAdvertisementService = makeFlow(revokedPeer, 43106, 37378);
  const flow_key revokedSubscription = makeFlow(revokedPeer, 37379, 43107);
  const container_tcp_flow state = {.expiresAtNs = UINT64_MAX};
  suite.require(updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, revokedAdvertisement, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, retainedAdvertisementPeer, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, retainedAdvertisementService, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, revokedSubscription, state),
                "declared_pairing_revocation_seeds_independent_flows");

  suite.expect(container.revokeAuthorizedTCPFlows(revokedPeer, 43105, true),
               "declared_pairing_revocation_removes_advertisement_tuple");
  container_tcp_flow loaded = {};
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, revokedAdvertisement, loaded) == false,
               "declared_pairing_revocation_drops_removed_advertisement_flow");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, retainedAdvertisementPeer, loaded),
               "declared_pairing_revocation_preserves_other_peer");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, retainedAdvertisementService, loaded),
               "declared_pairing_revocation_preserves_other_service");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, revokedSubscription, loaded),
               "declared_pairing_revocation_preserves_opposite_direction");

  suite.expect(container.revokeAuthorizedTCPFlows(revokedPeer, 43107, false),
               "declared_pairing_revocation_removes_subscription_tuple");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, revokedSubscription, loaded) == false,
               "declared_pairing_revocation_drops_removed_subscription_flow");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, retainedAdvertisementPeer, loaded) &&
                   lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, retainedAdvertisementService, loaded),
               "declared_pairing_revocation_keeps_unrelated_flows_after_both_roles");

  // A Neuron restart restores the plan of a container that kept running. Its
  // live connections stay authorized, and only those of a pairing that was
  // removed meanwhile end.
  constexpr uint16_t subscribedPort = 43107;
  const SubscriptionPairing keptSubscription(0x301, retainedPeer, firstService, subscribedPort);
  const AdvertisementPairing keptAdvertisement(0x302, retainedPeer, firstService);
  suite.require(container.plan.applySubscriptionPairing(keptSubscription, true) &&
                    container.plan.applyAdvertisementPairing(keptAdvertisement, true) &&
                    declaredNetworkPairingsValid(container.plan),
                "declared_restore_plan_keeps_one_peer");
  container_service_peer goneTarget = sharedTuple;
  goneTarget.port = htons(subscribedPort);
  container_service_peer keptTarget = {}, keptSource = {};
  std::memcpy(keptTarget.address, &retainedPeer, sizeof(keptTarget.address));
  keptSource = keptTarget;
  keptTarget.port = htons(subscribedPort);
  keptSource.port = htons(sharedPort);
  const __u8 present = 1;
  const flow_key served = makeFlow(retainedPeer, sharedPort, 37380);
  const flow_key consumed = makeFlow(retainedPeer, 37381, subscribedPort);
  const flow_key undeclared = makeFlow(retainedPeer, 37382, 43999);
  const flow_key goneServed = makeFlow(revokedPeer, sharedPort, 37383);
  const flow_key goneConsumed = makeFlow(revokedPeer, 37384, subscribedPort);
  suite.require(updateProgramMapElement(peerProgram, "ct_sub_targets"_ctv, goneTarget, present) &&
                    updateProgramMapElement(peerProgram, "ct_sub_targets"_ctv, keptTarget, present) &&
                    updateProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, sharedTuple, present) &&
                    updateProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, keptSource, present) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, served, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, consumed, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, undeclared, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, goneServed, state) &&
                    updateProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, goneConsumed, state),
                "declared_restore_seeds_the_maps_of_the_previous_neuron");
  suite.expect(container.syncDeclaredNetworkPolicy(true), "declared_restore_syncs_retained_policy");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, served, loaded) &&
                   lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, consumed, loaded),
               "declared_restore_keeps_flows_of_pairings_that_still_exist");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, goneServed, loaded) == false &&
                   lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, goneConsumed, loaded) == false &&
                   lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, undeclared, loaded) == false,
               "declared_restore_drops_flows_without_a_pairing");
  suite.expect(lookupProgramMapElement(peerProgram, "ct_sub_targets"_ctv, keptTarget, installed) &&
                   lookupProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, keptSource, installed) &&
                   lookupProgramMapElement(peerProgram, "ct_sub_targets"_ctv, goneTarget, installed) == false &&
                   lookupProgramMapElement(primaryProgram, "ct_adv_sources"_ctv, sharedTuple, installed) == false,
               "declared_restore_drops_pairings_removed_meanwhile");
  suite.expect(container.syncDeclaredNetworkPolicy() &&
                   lookupProgramMapElement(peerProgram, "ct_tcp_flows"_ctv, served, loaded) == false,
               "declared_new_container_starts_without_authorized_flows");

  container.primary_program = nullptr;
  container.peer_program = nullptr;
  primaryProgram.close();
  peerProgram.close();
}

static void testPrivateSessionExactFlowLease(TestSuite& suite)
{
  String egressPath(PRODIGY_TEST_BINARY_DIR), ingressPath(PRODIGY_TEST_BINARY_DIR);
  egressPath.append("/container.egress.router.ebpf.o"_ctv);
  ingressPath.append("/container.ingress.router.ebpf.o"_ctv);
  BPFProgram egress = {}, ingress = {};
  if (!suite.require(egress.load(egressPath, "ct_egress"_ctv), "private_session_load_egress") ||
      !suite.require(ingress.load(ingressPath, "ct_ingress"_ctv), "private_session_load_ingress")) return;
  local_container_subnet6 sourceSubnet = {}, targetSubnet = {};
  sourceSubnet.dpfx = 1; sourceSubnet.mpfx[2] = 10;
  targetSubnet.dpfx = 2; targetSubnet.mpfx[2] = 11;
  egress.setArrayElement("lc_subnet"_ctv, 0, sourceSubnet);
  ingress.setArrayElement("lc_subnet"_ctv, 0, targetSubnet);
  switchboard_overlay_config config = {};
  config.container_network_enabled = 1;
  egress.setArrayElement("ovl_config"_ctv, 0, config);
  switchboard_overlay_site_route_set routes = {};
  routes.version = SWITCHBOARD_OVERLAY_SITE_ROUTE_SET_VERSION;
  routes.count = 1;
  routes.candidates[0].family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  parseIPv6Bytes("2001:db8:1::a", routes.candidates[0].source6);
  parseIPv6Bytes("2001:db8:2::b", routes.candidates[0].next_hop6);
  routes.candidates[0].use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_GATEWAY_MAC;
  suite.require(updateProgramMapElement(egress, "ovl_site_rts_v2"_ctv,
              switchboardMakeOverlayMachineRouteKey(switchboardMakeOverlayDatacenterRouteKey(2)), routes),
                "private_session_flow_uses_authorized_site_enclosure");
  constexpr const char *sourceIP = "fdf8:d94c:7c33:e26e:ca4b:f501:0:a01";
  constexpr const char *targetIP = "fdf8:d94c:7c33:e26e:ca4b:f502:0:b02";
  flow_key forward = {}, reverse = {};
  parseIPv6Bytes(sourceIP, reinterpret_cast<uint8_t *>(forward.srcv6));
  parseIPv6Bytes(targetIP, reinterpret_cast<uint8_t *>(forward.dstv6));
  forward.port16[0] = htons(58001); forward.port16[1] = htons(43105); forward.proto = IPPROTO_TCP;
  std::memcpy(reverse.srcv6, forward.dstv6, 16); std::memcpy(reverse.dstv6, forward.srcv6, 16);
  reverse.port16[0] = forward.port16[1]; reverse.port16[1] = forward.port16[0]; reverse.proto = IPPROTO_TCP;
  auto run = [&](BPFProgram& program, uint16_t port, bool syn, bool reset = false) {
    Vector<uint8_t> payload = {}, output = {};
    Vector<uint8_t> frame = makeIPv6L4FrameWithPayload(sourceIP, targetIP, IPPROTO_TCP,
                                                     port, 43105, payload, true);
    auto *ip = reinterpret_cast<ipv6hdr *>(frame.data() + sizeof(ethhdr));
    auto *tcp = reinterpret_cast<tcphdr *>(ip + 1);
    tcp->syn = syn; tcp->ack = !syn; tcp->rst = reset; tcp->check = 0;
    tcp->check = checksumIPv6Transport(ip->saddr.s6_addr, ip->daddr.s6_addr, IPPROTO_TCP,
                                      tcp, sizeof(tcphdr), __builtin_offsetof(tcphdr, check));
    output.resize(frame.size() + 64);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = frame.data(), .data_out = output.data(),
                .data_size_in = static_cast<__u32>(frame.size()),
                .data_size_out = static_cast<__u32>(output.size()), .repeat = 1, );
    const int result = bpf_prog_test_run_opts(program.prog_fd, &opts);
    suite.expect(result == 0, "private_session_packet_run");
    return result == 0 ? int(opts.retval) : -1;
  };
  for (uint8_t mode : {uint8_t(CONTAINER_NETWORK_UNRESTRICTED), uint8_t(CONTAINER_NETWORK_DECLARED_ONLY)}) {
    container_network_policy source = {}, destination = {};
    source.mode = destination.mode = mode;
    source.interContainerMTU = destination.interContainerMTU = 9000;
    source.containerFragment = 1; destination.containerFragment = 2;
    egress.setArrayElement("ct_net_policy"_ctv, 0, source);
    ingress.setArrayElement("ct_net_policy"_ctv, 0, destination);
    (void)deleteProgramMapElement(egress, "ct_tcp_flows"_ctv, forward);
    (void)deleteProgramMapElement(ingress, "ct_tcp_flows"_ctv, reverse);
    suite.expect(run(egress, 58001, true) == NETKIT_DROP &&
                 run(ingress, 58001, true) == NETKIT_DROP, "private_session_ungranted_syn_rejected");
    container_tcp_authorization grant = {};
    grant.authorizationExpiresAtNs = UINT64_MAX;
    grant.authorizationHi = 11; grant.authorizationLo = 22;
    suite.require(updateProgramMapElement(egress, "ct_tcp_grants"_ctv, forward, grant) &&
                  updateProgramMapElement(ingress, "ct_tcp_grants"_ctv, reverse, grant),
                  "private_session_exact_grants_installed");
    suite.expect(run(egress, 58001, true) == NETKIT_PASS &&
                 run(ingress, 58001, true) == NETKIT_PASS, "private_session_exact_syn_allowed");
    source.isolationOwnerLo = destination.isolationOwnerLo = 42;
    source.isolationDeadlineNs = destination.isolationDeadlineNs = UINT64_MAX;
    egress.setArrayElement("ct_net_policy"_ctv, 0, source);
    ingress.setArrayElement("ct_net_policy"_ctv, 0, destination);
    suite.expect(run(egress, 58001, true) == NETKIT_DROP && run(ingress, 58001, true) == NETKIT_DROP,
                 "writer_isolation_blocks_both_packet_directions");
    source.isolationDeadlineNs = destination.isolationDeadlineNs = 1;
    egress.setArrayElement("ct_net_policy"_ctv, 0, source);
    ingress.setArrayElement("ct_net_policy"_ctv, 0, destination);
    suite.expect(run(egress, 58001, true) == NETKIT_PASS && run(ingress, 58001, true) == NETKIT_PASS,
                 "writer_isolation_kernel_expiry_restores_previous_policy");
    source.isolationDeadlineNs = destination.isolationDeadlineNs = 0;
    source.isolationOwnerLo = destination.isolationOwnerLo = 0;
    egress.setArrayElement("ct_net_policy"_ctv, 0, source);
    ingress.setArrayElement("ct_net_policy"_ctv, 0, destination);
    suite.expect(run(egress, 58002, true) == NETKIT_DROP &&
                 run(ingress, 58002, true) == NETKIT_DROP, "private_session_other_source_port_rejected");
    suite.expect(run(egress, 58001, false) == NETKIT_PASS &&
                 run(ingress, 58001, false) == NETKIT_PASS, "private_session_established_flow_allowed");
    suite.expect(run(egress, 58001, false, true) == NETKIT_PASS &&
                 run(ingress, 58001, false, true) == NETKIT_PASS, "private_session_reset_allowed");
    suite.expect(run(egress, 58001, true) == NETKIT_PASS &&
                 run(ingress, 58001, true) == NETKIT_PASS, "private_session_reset_preserves_lease");
    suite.require(deleteProgramMapElement(egress, "ct_tcp_flows"_ctv, forward) &&
                  deleteProgramMapElement(ingress, "ct_tcp_flows"_ctv, reverse),
                  "private_session_learned_cache_evicted");
    suite.expect(run(egress, 58001, true) == NETKIT_PASS &&
                 run(ingress, 58001, true) == NETKIT_PASS, "private_session_cache_eviction_preserves_lease");
    container_tcp_flow idle = {}; idle.expiresAtNs = UINT64_MAX;
    suite.require(updateProgramMapElement(egress, "ct_tcp_flows"_ctv, forward, idle) &&
                  updateProgramMapElement(ingress, "ct_tcp_flows"_ctv, reverse, idle),
                  "private_session_long_idle_cache_installed");
    // A long idle-flow deadline must never outlive the authenticated lease.
    grant.authorizationExpiresAtNs = 1;
    suite.require(updateProgramMapElement(egress, "ct_tcp_grants"_ctv, forward, grant) &&
                  updateProgramMapElement(ingress, "ct_tcp_grants"_ctv, reverse, grant),
                  "private_session_lease_expired_independently");
    suite.expect(run(egress, 58001, false) == NETKIT_DROP &&
                 run(ingress, 58001, false) == NETKIT_DROP, "private_session_expiry_rejects_established_flow");
    grant.authorizationExpiresAtNs = UINT64_MAX;
    suite.require(updateProgramMapElement(egress, "ct_tcp_grants"_ctv, forward, grant) &&
                  updateProgramMapElement(ingress, "ct_tcp_grants"_ctv, reverse, grant),
                  "private_session_exact_lease_renewed");
    suite.expect(run(egress, 58001, false) == NETKIT_PASS &&
                 run(ingress, 58001, false) == NETKIT_PASS, "private_session_renewed_flow_allowed");
    suite.require(deleteProgramMapElement(egress, "ct_tcp_grants"_ctv, forward) &&
                  deleteProgramMapElement(ingress, "ct_tcp_grants"_ctv, reverse),
                  "private_session_exact_grants_revoked");
    suite.expect(run(egress, 58001, false) == NETKIT_DROP &&
                 run(ingress, 58001, false) == NETKIT_DROP, "private_session_revoked_flow_cannot_relearn");
  }
  ingress.close(); egress.close();
}

static void testOverlayEgressDevicesKeepRoutesBesideAnUnresolvedOne(TestSuite& suite)
{
  struct Interface {
    const char *name;
    uint32_t index;
    uint8_t mac;
    const char *address;
  };
  const Interface links[] = {{"wan0", 2, 0xa1, "2001:db8:1::a"}, {"vpc0", 3, 0xa2, "fe80::a"},
                             {"dup0", 4, 0xa3, "fe80::d"}, {"dup1", 5, 0xa4, "fe80::d"}};
  ifaddrs list[std::size(links) * 2] = {};
  sockaddr_ll hardware[std::size(links)] = {};
  sockaddr_in6 addresses[std::size(links)] = {};
  for (size_t index = 0; index < std::size(links); index += 1)
  {
    const Interface& link = links[index];
    hardware[index].sll_family = AF_PACKET;
    hardware[index].sll_ifindex = int(link.index);
    hardware[index].sll_halen = ETH_ALEN;
    hardware[index].sll_addr[0] = 0x02;
    hardware[index].sll_addr[5] = link.mac;
    addresses[index].sin6_family = AF_INET6;
    parseIPv6Bytes(link.address, addresses[index].sin6_addr.s6_addr);
    ifaddrs *hardwareEntry = &list[index * 2], *addressEntry = hardwareEntry + 1;
    hardwareEntry->ifa_name = addressEntry->ifa_name = const_cast<char *>(link.name);
    hardwareEntry->ifa_addr = reinterpret_cast<sockaddr *>(&hardware[index]);
    addressEntry->ifa_addr = reinterpret_cast<sockaddr *>(&addresses[index]);
    hardwareEntry->ifa_next = addressEntry;
    addressEntry->ifa_next = index + 1 < std::size(links) ? addressEntry + 1 : nullptr;
  }

  auto route = [](uint32_t machine, const char *source, const char *nextHop) {
    SwitchboardOverlayMachineRoute value = {};
    value.machineFragment = switchboardMakeOverlayMachineIdentity(1, machine);
    value.sourceAddress = IPAddress(source, true);
    value.nextHop = IPAddress(nextHop, true);
    value.nextHopMAC = "02:00:00:00:00:bb"_ctv;
    return value;
  };
  auto deviceOf = [](const Vector<ProdigyOverlayEgressDeviceRow>& rows, const char *source) -> uint32_t {
    uint8_t address[16] = {};
    parseIPv6Bytes(source, address);
    for (const auto& [key, device] : rows)
      if (std::memcmp(key.source, address, sizeof(address)) == 0) return device.ifindex;
    return 0;
  };

  auto readMTU = [](const char *name) -> uint32_t { return std::strcmp(name, "vpc0") == 0 ? 1450 : 1500; };

  SwitchboardOverlayRoutingConfig config = {};
  config.machineRoutes.push_back(route(2, "2001:db8:1::a", "2001:db8:1::b"));
  config.machineRoutes.push_back(route(3, "2001:db8:9::9", "2001:db8:9::b"));
  config.machineRoutes.push_back(route(4, "fe80::a", "fe80::b"));
  ProdigyOverlayEgressDevices devices = prodigyPlanOverlayEgressDevices(config, list, readMTU);
  suite.expect(devices.complete && devices.rows.size() == 2,
               "overlay_egress_devices_leave_out_only_the_unresolved_route");
  suite.expect(deviceOf(devices.rows, "2001:db8:1::a") == 2 && deviceOf(devices.rows, "fe80::a") == 3,
               "overlay_egress_devices_name_the_interface_holding_each_source");
  suite.expect(devices.rows.size() == 2 && devices.rows[1].second.source_mac[0] == 0x02 &&
                   devices.rows[1].second.source_mac[5] == 0xa2,
               "overlay_egress_devices_carry_the_interface_mac");
  suite.expect(devices.mtus.size() == 2 && devices.mtus[0] == std::pair<uint32_t, uint32_t>(2, 1500) &&
                   devices.mtus[1] == std::pair<uint32_t, uint32_t>(3, 1450),
               "overlay_egress_devices_carry_each_interface_mtu");

  config.machineRoutes.push_back(route(5, "fe80::d", "fe80::e"));
  devices = prodigyPlanOverlayEgressDevices(config, list, readMTU);
  suite.expect(devices.complete == false && devices.rows.size() == 2 && deviceOf(devices.rows, "fe80::a") == 3 &&
                   deviceOf(devices.rows, "fe80::d") == 0,
               "overlay_egress_devices_report_an_ambiguous_link_local_source_and_keep_the_rest");

  sockaddr_in private4 = {};
  private4.sin_family = AF_INET;
  inet_pton(AF_INET, "10.0.0.10", &private4.sin_addr);
  ifaddrs private4Entry = {};
  private4Entry.ifa_name = const_cast<char *>("vpc0");
  private4Entry.ifa_addr = reinterpret_cast<sockaddr *>(&private4);
  private4Entry.ifa_next = list;
  config.machineRoutes.clear();
  config.machineRoutes.push_back(route(6, "2001:db8:1::a", "2001:db8:1::b"));
  config.machineRoutes[0].sourceAddress = IPAddress("10.0.0.10", false);
  config.machineRoutes[0].nextHop = IPAddress("10.0.0.11", false);
  devices = prodigyPlanOverlayEgressDevices(config, &private4Entry, readMTU);
  suite.expect(devices.rows.size() == 1 && deviceOf(devices.rows, "::ffff:10.0.0.10") == 3,
               "overlay_egress_devices_map_an_ipv4_source");
}

static void testGatewayMACQueryReadsOnlyTheGatewaysAnswer(TestSuite& suite)
{
  using Query = SwitchboardGatewayMACQuery;
  const uint8_t own[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x0a}, first[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x01},
                second[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x02}, none[ETH_ALEN] = {};
  const uint32_t own4 = htonl(0x0a00000a), gateway4 = htonl(0x0a000001), other4 = htonl(0x0a000002);
  const Query::Frame asked = Query::request(own, own4, gateway4);
  suite.expect(asked.destination[0] == 0xff && asked.operation == htons(1) && asked.sender4 == own4 && asked.target4 == gateway4 &&
                   std::memcmp(asked.source, own, ETH_ALEN) == 0 && std::memcmp(asked.senderMAC, own, ETH_ALEN) == 0,
               "gateway_mac_query_asks_every_neighbour_for_the_gateway");

  auto answer = [&](uint32_t sender4, const uint8_t (&mac)[ETH_ALEN]) {
    Query::Frame frame = Query::request(mac, sender4, own4);
    frame.operation = htons(2);
    return frame;
  };
  // What a gateway query holds after these frames: the MAC, or nothing.
  auto read = [&](std::initializer_list<Query::Frame> frames, const uint8_t (&current)[ETH_ALEN], uint8_t (&mac)[ETH_ALEN]) {
    int pair[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) != 0) return false;
    for (const Query::Frame& frame : frames) (void)::send(pair[1], &frame, sizeof(frame), 0);
    (void)::send(pair[1], "short", 5, 0);
    Query query(pair[0]);
    const bool found = query.answered(gateway4, current, mac);
    ::close(pair[1]);
    return found;
  };
  uint8_t mac[ETH_ALEN] = {};
  const uint8_t group[ETH_ALEN] = {0x01, 0, 0x5e, 0, 0, 0x01};
  suite.expect(read({asked, answer(other4, second), answer(gateway4, none), answer(gateway4, group)}, first, mac) == false &&
                   std::memcmp(mac, none, ETH_ALEN) == 0,
               "gateway_mac_query_ignores_requests_other_senders_and_unusable_macs");
  suite.expect(read({answer(other4, first), answer(gateway4, second)}, first, mac) && std::memcmp(mac, second, ETH_ALEN) == 0,
               "gateway_mac_query_reads_a_replaced_gateway");
  suite.expect(read({answer(gateway4, second), answer(gateway4, first)}, first, mac) && std::memcmp(mac, first, ETH_ALEN) == 0,
               "gateway_mac_query_keeps_the_mac_that_still_answers");
}

static void testGatewayMACChangeReachesEveryProgram(TestSuite& suite)
{
  String directory = {};
  directory.assign(PRODIGY_TEST_BINARY_DIR);
  String ingressPath = directory, egressPath = directory;
  ingressPath.append("/host.ingress.router.ebpf.o"_ctv);
  egressPath.append("/container.egress.router.ebpf.o"_ctv);
  BPFProgram ingress = {}, peer = {};
  if (suite.require(ingress.load(ingressPath, "host_ingress"_ctv) && peer.load(egressPath, "ct_egress"_ctv),
                    "gateway_mac_change_loads_programs"))
  {
    OverlayTestNeuron neuron = {};
    Container container = {};
    container.plan.uuid = 0x6A7E;
    container.peer_program = &peer;
    neuron.tcx_ingress_program = &ingress;
    neuron.containers.insert_or_assign(container.plan.uuid, &container);
    auto copiesAre = [&](const uint8_t (&expected)[ETH_ALEN]) {
      mac atHost = {}, atContainer = {};
      ingress.getArrayElement("gw_mac_map"_ctv, 0, atHost);
      peer.getArrayElement("gw_mac_map"_ctv, 0, atContainer);
      return std::memcmp(atHost.mac, expected, ETH_ALEN) == 0 && std::memcmp(atContainer.mac, expected, ETH_ALEN) == 0;
    };
    const uint8_t first[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x01}, second[ETH_ALEN] = {0x02, 0, 0, 0, 0, 0x02}, none[ETH_ALEN] = {};
    neuron.adoptGatewayMAC(first);
    suite.expect(copiesAre(first), "gateway_mac_reaches_host_and_container_programs");
    neuron.adoptGatewayMAC(second);
    suite.expect(copiesAre(second) && std::memcmp(neuron.eth.gateway_mac, second, ETH_ALEN) == 0,
                 "gateway_mac_change_reaches_host_and_container_programs");
    switchboardSyncGatewayMAC(&ingress, none);
    switchboardSyncGatewayMAC(&peer, none);
    suite.expect(copiesAre(second), "gateway_mac_unresolved_keeps_the_copies_in_use");
    neuron.containers.erase(container.plan.uuid);
    neuron.tcx_ingress_program = nullptr;
    container.peer_program = nullptr;
  }
  ingress.close();
  peer.close();
}

// Two machines can have one underlay address, such as a replacement that
// took a lost machine's address. The peer is recorded once, so removing one
// of the machines does not remove the peer.
static void testOverlayIngressPeersSharedByTwoMachines(TestSuite& suite)
{
  SwitchboardOverlayRoutingConfig config = {};
  config.containerNetworkViaOverlay = true;
  for (const uint32_t fragment : {0x01010011u, 0x01010012u})
  {
    SwitchboardOverlayMachineRoute route = {};
    route.machineFragment = fragment;
    route.useGatewayMAC = true;
    route.nextHop = IPAddress("2001:db8::45", true);
    route.sourceAddress = IPAddress("2001:db8::11", true);
    config.machineRoutes.push_back(route);
    route.nextHop = IPAddress("10.0.0.45", false);
    route.sourceAddress = IPAddress("10.0.0.11", false);
    config.machineRoutes.push_back(route);
  }
  ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer4_key> peers4 = {};
  ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer6_key> peers6 = {};
  (void)prodigySyncOverlayIngressPeers(nullptr, config, peers4, peers6);
  suite.expect(peers4.keys.size() == 1 && peers6.keys.size() == 1,
               "overlay_ingress_peers_shared_by_two_machines_are_recorded_once");
}

static void testAdoptedHostIngressOverlaySync(TestSuite& suite)
{
  const char *parentNet = std::getenv("PRODIGY_PACKET_PARENT_NETNS");
  char currentNet[128] = {};
  const ssize_t currentNetLength = ::readlink("/proc/self/ns/net", currentNet, sizeof(currentNet) - 1);
  struct stat currentMount = {}, initMount = {}, currentNetStat = {}, initNetStat = {};
  const unsigned int loopback = if_nametoindex("lo");
  if (!suite.require(parentNet && *parentNet && currentNetLength > 0 &&
                         std::strcmp(parentNet, currentNet) != 0 &&
                         ::stat("/proc/self/ns/net", &currentNetStat) == 0 &&
                         ::stat("/proc/1/ns/net", &initNetStat) == 0 &&
                         (currentNetStat.st_dev != initNetStat.st_dev || currentNetStat.st_ino != initNetStat.st_ino) &&
                         ::stat("/proc/self/ns/mnt", &currentMount) == 0 &&
                         ::stat("/proc/1/ns/mnt", &initMount) == 0 &&
                         (currentMount.st_dev != initMount.st_dev || currentMount.st_ino != initMount.st_ino) &&
                         loopback != 0,
                     "adopted_ingress_requires_private_test_namespace")) return;
  String path = {};
  path.assign(PRODIGY_TEST_BINARY_DIR);
  path.append("/host.ingress.router.ebpf.o"_ctv);
  BPFProgram loaded = {}, adopted = {};
  if (!suite.require(loaded.loadAttach(BPF_TCX_INGRESS, int(loopback), path, "host_ingress"_ctv),
                     "adopted_ingress_attaches_production_program_to_private_loopback")) return;
  struct bpf_prog_info info = {};
  uint32_t infoLength = sizeof(info);
  const int infoResult = bpf_prog_get_info_by_fd(loaded.prog_fd, &info, &infoLength);
  const int infoError = errno;
  const bool reopened = infoResult == 0 && info.id != 0 &&
      adopted.loadPreattached(BPF_TCX_INGRESS, int(loopback), info.id, path);
  if (!reopened)
    std::fprintf(stderr, "adopted ingress reopen failed info_result=%d info_errno=%d id=%u name=%s maps=%u reopen_errno=%d path=%s\n",
                 infoResult, infoError, info.id, info.name, info.nr_map_ids, errno, path.c_str());
  if (!suite.require(reopened, "adopted_ingress_recovers_program_map_view")) return;
  suite.expect(!programHasMap(adopted, "ovl_mach_low8"_ctv) && !programHasMap(adopted, "ovl_config"_ctv),
               "adopted_ingress_omits_unreferenced_legacy_maps");
  suite.expect(programHasMap(adopted, "ovl_pfx4"_ctv) && programHasMap(adopted, "ovl_pfx6"_ctv) &&
                   programHasMap(adopted, "ovl_mach_full"_ctv) && programHasMap(adopted, "ovl_site_rts_v2"_ctv) &&
                   programHasMap(adopted, "ovl_host4"_ctv) && programHasMap(adopted, "ovl_host6"_ctv) &&
                   programHasMap(adopted, "ovl_peer4"_ctv) && programHasMap(adopted, "ovl_peer6"_ctv),
               "adopted_ingress_retains_required_routing_and_peer_maps");

  SwitchboardOverlayRoutingConfig config = {};
  config.containerNetworkViaOverlay = true;
  config.overlaySubnets.push_back(makePrefix("2001:db8:100::/96"));
  SwitchboardOverlayMachineRoute route = {};
  route.machineFragment = switchboardMakeOverlayDatacenterRouteKey(2);
  route.nextHop = IPAddress("2001:db8::45", true);
  route.sourceAddress = IPAddress("2001:db8::11", true);
  route.useGatewayMAC = true;
  config.machineRoutes.push_back(route);

  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix4_key> p4 = {};
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix6_key> p6 = {};
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> full = {}, low = {};
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set> sites = {};
  ProdigyOverlayValueMirror<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4> host4 = {};
  ProdigyOverlayValueMirror<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6> host6 = {};
  ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer4_key> peers4 = {};
  ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer6_key> peers6 = {};
  suite.expect(!prodigySyncOverlayEgressRoutingProgram(&adopted, config, p4, p6, full, low, sites, host4, host6, false),
               "adopted_ingress_generic_role_fails_without_low8_map");
  const bool converged = prodigySyncOverlayEgressRoutingProgram(&adopted, config, p4, p6, full, low, sites, host4, host6, true) &&
      prodigySyncOverlayIngressPeers(&adopted, config, peers4, peers6);
  switchboard_overlay_site_route_set site = {};
  suite.expect(converged && lookupProgramMapElement(adopted, "ovl_site_rts_v2"_ctv,
                   switchboardMakeOverlayMachineRouteKey(route.machineFragment), site),
               "adopted_ingress_sync_converges_and_installs_site_route");

  // A replacement machine took the address of a lost one that is still
  // listed: its envelopes stay accepted once the lost machine is removed.
  switchboard_overlay_ingress_peer6_key peer = {};
  std::memcpy(peer.source, route.nextHop.v6, sizeof(peer.source));
  std::memcpy(peer.destination, route.sourceAddress.v6, sizeof(peer.destination));
  __u8 present = 0;
  route.machineFragment = switchboardMakeOverlayDatacenterRouteKey(3);
  config.machineRoutes.push_back(route);
  const bool shared = prodigySyncOverlayIngressPeers(&adopted, config, peers4, peers6) &&
      lookupProgramMapElement(adopted, "ovl_peer6"_ctv, peer, present);
  config.machineRoutes.pop_back();
  suite.expect(shared && prodigySyncOverlayIngressPeers(&adopted, config, peers4, peers6) &&
                   lookupProgramMapElement(adopted, "ovl_peer6"_ctv, peer, present),
               "adopted_ingress_keeps_a_peer_address_two_machines_shared");

  String wrongPath = {};
  wrongPath.assign(PRODIGY_TEST_BINARY_DIR);
  wrongPath.append("/container.ingress.router.ebpf.o"_ctv);
  BPFProgram wrong = {};
  if (suite.require(wrong.load(wrongPath, "ct_ingress"_ctv),
                    "adopted_ingress_negative_loads_non_host_program")) {
    suite.expect(!programHasMap(wrong, "ovl_site_rts_v2"_ctv) &&
                     !prodigySyncOverlayEgressRoutingProgram(&wrong, config, p4, p6, full, low, sites, host4, host6, true),
                 "adopted_ingress_missing_required_site_map_fails_sync");
  }
}


// Drives a debug Switchboard attach diagnostic without loading BPF, so the
// host-root check in main() covers the debug log path on every host.
static void testDebugSwitchboardDiagnosticsStayInProcessLog(TestSuite& suite)
{
  // Switchboard's routing reconciliation queues io_uring work, so it needs a live ring.
  ScopedRuntimeSyncRing ring;
  EthDevice eth = {};
  Switchboard switchboard(eth);
  struct local_container_subnet6 subnet = {};
  subnet.dpfx = 1;
  subnet.mpfx[1] = 18;
  subnet.mpfx[2] = 52;
  switchboard.setLocalContainerSubnet(subnet);
  suite.expect(true, "debug_switchboard_emits_local_container_subnet_diagnostic");
}

static int runOverlaySyncUnit(void)
{
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "container-router-bpf-path") == 0)
  {
    TestSuite suite = {};
    testContainerRouterBPFPathsResolveAlongsideExecutable(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "declared-network-shared-pairing-plan") == 0)
  {
    TestSuite suite = {};
    testDeclaredNetworkSharedPairingReferences(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  TestSuite suite = {};
  testDeclaredNetworkSharedPairingReferences(suite);
  testOverlayEgressDevicesKeepRoutesBesideAnUnresolvedOne(suite);
  testOverlayIngressPeersSharedByTwoMachines(suite);
  testGatewayMACQueryReadsOnlyTheGatewaysAnswer(suite);
  testDebugSwitchboardDiagnosticsStayInProcessLog(suite);
  if (const char *allow = std::getenv("PRODIGY_DEV_ALLOW_BPF_ATTACH"); allow == nullptr || std::strcmp(allow, "1") != 0)
  {
    std::fprintf(stderr, "SKIP: container overlay sync unit loads BPF programs; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an authorized isolated VM\n");
    return suite.failed == 0 ? 77 : EXIT_FAILURE;
  }

  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "adopted-host-ingress-overlay") == 0)
  {
    testAdoptedHostIngressOverlaySync(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "whitehole-wormhole-route") == 0)
  {
    testDeclaredWhiteholeReachesOwnWormholeMachine(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  testDeclaredWhiteholeReachesOwnWormholeMachine(suite);
  testGatewayMACChangeReachesEveryProgram(suite);
  testSwitchboardResetKeepsPrivateOverlayReady(suite);
  testPairingForwardingTables(suite);
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "pairing-forwarding-tables") == 0) {
    testContainerPeerEgressRouterPassesRemoteOverlayThroughHost(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "private-session-flow") == 0)
  {
    testPrivateSessionExactFlowLease(suite);
    testDeclaredNetworkIdleTCPFlowReauthorization(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY");
      only != nullptr && std::strcmp(only, "container-peer-runtime-sync") == 0)
  {
    testContainerPeerRuntimeSyncPopulatesAndClearsWormholeEgressBindings(suite);
    return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

  testContainerRouterBPFPathsResolveAlongsideExecutable(suite);
  if (std::getenv("PRODIGY_PACKET_PARENT_NETNS") != nullptr)
    testAdoptedHostIngressOverlaySync(suite);
  testContainerPeerOverlayRoutingSyncPopulatesMapsAndRemovesStaleEntries(suite);
  testContainerPeerRuntimeSyncPopulatesAndClearsWormholeEgressBindings(suite);
  testContainerNetworkPolicySeparatesWormholePrivateAndPublicBudgets(suite);
  testContainerNetworkPolicyKeepsPrivateAndPublicStandardUnderlayBudgetsDistinct(suite);
  testContainerPeerEgressRouterLoadsAfterWormholeSourceRewrite(suite);
  testContainerPeerEgressRouterDropsPacketsOverConfiguredMTU(suite);
  testContainerPeerEgressRouterDropsRetiredNetworkMode(suite);
  testContainerPeerEgressRouterPassesRemoteOverlayThroughHost(suite);
  testWormholeEgressBindingReconcilePreservesDesiredKeysDuringStaleRemoval(suite);
  testWormholeRewriteLayoutResolvesEthernetAndL3Frames(suite);
  testContainerPeerEgressRouterRewritesCrossMachineWormholeReplyForOverlay(suite);
  testContainerPeerEgressRouterEncapsulatesHostedIngress(suite, false, IPPROTO_UDP);
  testContainerPeerEgressRouterEncapsulatesHostedIngress(suite, false, IPPROTO_TCP);
  testContainerPeerEgressRouterEncapsulatesHostedIngress(suite, true, IPPROTO_UDP);
  testContainerPeerEgressRouterEncapsulatesHostedIngress(suite, true, IPPROTO_TCP);
  testContainerPeerEgressRouterRewritesIPv4WormholeSource(suite, IPPROTO_UDP);
  testContainerPeerEgressRouterRewritesIPv4WormholeSource(suite, IPPROTO_TCP);
  testContainerPeerEgressRouterRoutesIPv6QuicHighSlotPortal(suite);
  testDeclaredNetworkIdleTCPFlowReauthorization(suite);
  testDeclaredNetworkPairingRevocationPreservesUnrelatedFlows(suite);

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

// This unit compiles Switchboard with PRODIGY_DEBUG=1 and runs on the host
// filesystem inside private namespaces. Debug diagnostics belong in the
// process log; a test must never create or grow a file at the host root.
int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {
        "adopted-host-ingress-overlay",
        "container-peer-runtime-sync",
        "container-router-bpf-path",
        "declared-network-shared-pairing-plan",
        "pairing-forwarding-tables",
        "private-session-flow",
        "whitehole-wormhole-route"}) == false) return 2;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  constexpr const char *hostRootAttachLog = "/switchboard.attach.log";
  struct stat before = {};
  const bool existedBefore = ::stat(hostRootAttachLog, &before) == 0;
  int status = runOverlaySyncUnit();
  struct stat after = {};
  const bool existsAfter = ::stat(hostRootAttachLog, &after) == 0;
  const bool untouched = existedBefore ?
      (existsAfter && after.st_ino == before.st_ino && after.st_size == before.st_size) :
      existsAfter == false;
  std::fprintf(stderr, "%s: debug_switchboard_leaves_host_root_attach_log_untouched\n", untouched ? "PASS" : "FAIL");
  if (untouched == false && status != EXIT_FAILURE)
  {
    status = EXIT_FAILURE;
  }
  return status;
}
