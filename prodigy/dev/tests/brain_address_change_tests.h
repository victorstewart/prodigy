#pragma once

// Included after the credential unit's Brain, Neuron and Ring fixtures.

static IPAddress fabricAddress(const char *text)
{
  return IPAddress(text, std::strchr(text, ':') != nullptr);
}

class FabricNeuron final : public NeuronBase {
public:
  Vector<ProdigyInterfaceAddress> interfaces;

  void pushContainer(Container *) override {}
  void popContainer(Container *) override {}
  bool ensureHostNetworkingReady(String * = nullptr) override { return true; }
  void downloadContainer(CoroutineStack *, uint64_t) override {}
  bool collectInterfaceAddresses(Vector<ProdigyInterfaceAddress>& addresses) override
  {
    addresses = interfaces;
    return true;
  }
};

// Several Brains in one process, connected by real TCP over loopback. The
// fabric decides which machine holds an address, as a switch would.
class AddressFabric {
public:
  constexpr static uint32_t interfaceIndex = 2;
  static inline const uint128_t clusterUUID = 0x9d99;

  class Node;

  class FabricBrain final : public TestBrain {
  public:
    AddressFabric *fabric = nullptr;
    Node *node = nullptr;
    std::map<BrainView *, uint32_t> severed;
    // Between which addresses each peer was dialed last, and who had the far one.
    class Route {
    public:
      IPAddress from;
      IPAddress to;
      const Node *target = nullptr;
    };
    mutable std::map<const void *, Route> routes;

    void sever(uint128_t peerUUID)
    {
      for (BrainView *peer : brains) if (peerUUID == 0 || peer->uuid == peerUUID) severed[peer] = peer->transportEpoch;
    }

    // Every Brain reads its own machine from the process-wide pointers.
    class Entered {
    public:
      NeuronBase *neuron = thisNeuron;
      BrainBase *brain = thisBrain;
      explicit Entered(const FabricBrain *entered)
      {
        thisNeuron = &entered->node->neuron;
        thisBrain = const_cast<FabricBrain *>(entered);
      }
      ~Entered() { thisNeuron = neuron; thisBrain = brain; }
    };

    void acceptHandler(void *socket, int fslot) override
    {
      Entered entered(this);
      if (fslot >= 0) presentPeer();
      TestBrain::acceptHandler(socket, fslot);
    }
    void connectHandler(void *socket, int result) override
    {
      Entered entered(this);
      // A machine that moved while it was dialed, or while it dialed, never
      // sees the answer. sever() knows only the streams that were up by then.
      const auto route = routes.find(socket);
      if (result >= 0 && route != routes.end() &&
          (node->holds(route->second.from) == false || fabric->nodeAt(route->second.to) != route->second.target)) result = -ETIMEDOUT;
      TestBrain::connectHandler(socket, result);
    }
    void recvHandler(void *socket, int result) override
    {
      Entered entered(this);
      auto *peer = static_cast<BrainView *>(socket);
      const auto cut = severed.find(peer);
      if (result > 0 && cut != severed.end() && brains.contains(peer) && cut->second == peer->transportEpoch)
      {
        // The packets of a machine that left its address reach nobody.
        peer->pendingRecv = false;
        Ring::queueRecv(peer);
        return;
      }
      TestBrain::recvHandler(socket, result);
    }
    void sendHandler(void *socket, int result) override { Entered entered(this); TestBrain::sendHandler(socket, result); }
    void closeHandler(void *socket) override { Entered entered(this); TestBrain::closeHandler(socket); }
    void timeoutHandler(TimeoutPacket *packet, int result) override { Entered entered(this); TestBrain::timeoutHandler(packet, result); }
    void timeoutMultishotHandler(TimeoutPacket *packet, int result) override { Entered entered(this); TestBrain::timeoutMultishotHandler(packet, result); }
    void dispatchTimeout(TimeoutPacket *packet) override { Entered entered(this); TestBrain::dispatchTimeout(packet); }

    bool persistAuthoritativeClusterTopology(const ClusterTopology& topology) override
    {
      servedTopology = topology;
      persistCalls += 1;
      return true;
    }

    // This fabric carries no Neuron streams.
    void armMachineNeuronControl(Machine *machine) override { RingDispatcher::installMultiplexee(&machine->neuron, this); }

    // Where the `dial`-th dial since the machine's Neuron last registered goes.
    ScopedPeerAddress neuronDial(Machine& machine, uint32_t dial)
    {
      Entered entered(this);
      NeuronView *neuron = &machine.neuron;
      neuron->dialsUnanswered = dial;
      if (neuron->fd < 0) neuron->recreateSocket();
      prodigyConfigureMachineNeuronEndpoint(machine, thisNeuron);
      redirectNeuronDial(neuron);
      ScopedPeerAddress target = {};
      (void)prodigySockaddrToIPAddress(neuron->daddr<struct sockaddr>(), target.address);
      if (target.address.is6) target.scope = neuron->daddr<struct sockaddr_in6>()->sin6_scope_id;
      return target;
    }

    void presentPeer(void)
    {
      const auto known = fabric->sourceByPort.find(ntohs(reinterpret_cast<struct sockaddr_in6 *>(&brain_saddr)->sin6_port));
      if (known == fabric->sourceByPort.end()) return;
      const IPAddress& address = known->second;
      std::memset(&brain_saddr, 0, sizeof(brain_saddr));
      if (address.is6)
      {
        auto *peer = reinterpret_cast<struct sockaddr_in6 *>(&brain_saddr);
        peer->sin6_family = AF_INET6;
        std::memcpy(&peer->sin6_addr, address.v6, 16);
        if (prodigyAddressIsLinkLocal6(address)) peer->sin6_scope_id = interfaceIndex;
      }
      else
      {
        auto *peer = reinterpret_cast<struct sockaddr_in *>(&brain_saddr);
        peer->sin_family = AF_INET;
        peer->sin_addr.s_addr = address.v4;
      }
    }

    void setBrainPeerDestination(BrainView *peer, const ScopedPeerAddress& destination) const override
    {
      IPAddress source = {};
      if (peer->saddrLen != 0) (void)prodigySockaddrToIPAddress(peer->saddr<struct sockaddr>(), source);
      else source = node->sourceTowards(destination.address);
      const bool held = node->holds(source);
      peer->saddrLen = 0;
      // Either refuses at once, where a real network answers nothing.
      uint16_t port = 1;
      routes.erase(peer);
      if (held)
      {
        fabric->dials.push_back({node, destination.address, source});
        routes[peer] = {source, destination.address, fabric->nodeAt(destination.address)};
        if (Node *target = fabric->nodeAt(destination.address); target != nullptr && target != node) port = target->port;
      }
      fabric->routeSocket(peer->fd, destination.address.is6 ? AF_INET6 : AF_INET, source);
      peer->setDaddr(fabricAddress(destination.address.is6 ? "::1" : "127.0.0.1"), port);
    }
  };

  class Node {
  public:
    uint128_t uuid = 0;
    FabricNeuron neuron;
    FabricBrain brain;
    NoopBrainIaaS iaas;
    uint16_t port = 0;
    bool attached = true;

    bool holds(const IPAddress& address) const
    {
      return std::any_of(neuron.interfaces.begin(), neuron.interfaces.end(), [&](const auto& entry) { return entry.address.equals(address); });
    }

    IPAddress sourceTowards(const IPAddress& destination) const
    {
      for (const ProdigyInterfaceAddress& entry : neuron.interfaces)
        if (entry.address.is6 == destination.is6 && prodigyCommonAddressPrefixLength(entry.address, destination) >= entry.prefix) return entry.address;
      return {};
    }

    void readdress(std::initializer_list<const char *> addresses)
    {
      Vector<ProdigyInterfaceAddress> held = {};
      for (const char *text : addresses)
      {
        ProdigyInterfaceAddress entry = {};
        entry.interface.assign("eth0"_ctv);
        entry.index = interfaceIndex;
        entry.address = fabricAddress(text);
        entry.prefix = entry.address.is6 ? 64 : 24;
        held.push_back(entry);
      }
      neuron.interfaces = held;
      brain.interfaceAddressesReadMs = 0;
    }

    BrainView *view(uint128_t peer) const { return brain.findBrainViewByUUID(peer); }
    bool linked(uint128_t peer) { return view(peer) != nullptr && brain.brainPeerStreamVerified(view(peer)); }
  };

  class Dial {
  public:
    Node *from;
    IPAddress to;
    IPAddress source;
  };

  ScopedAsyncMothershipRing ring;
  std::map<uint128_t, std::unique_ptr<Node>> nodes;
  std::map<uint16_t, IPAddress> sourceByPort;
  std::vector<Dial> dials;
  ClusterTopology topology;
  ProdigyMasterAuthorityRuntimeState authority;
  uint128_t nextCredential = 0x9e00;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;

  AddressFabric()
  {
    authority.generation = 100;
    auto& root = authority.transportCredentialAuthorityRoot;
    root.authorityEpoch = 71;
    root.keyEpoch = 72;
    root.authorityGeneration = authority.generation;
    for (uint32_t byte = 0; byte < sizeof(root.root); ++byte) root.root[byte] = uint8_t(byte + 1);
    topology.version = 1;
  }

  ~AddressFabric()
  {
    // Nothing may complete into a Brain that is gone.
    Ring::shutdownForExec();
    thisNeuron = previousNeuron;
    thisBrain = previousBrain;
  }

  Node *nodeAt(const IPAddress& address) const
  {
    for (const auto& [uuid, node] : nodes) if (node->attached && node->port != 0 && node->holds(address)) return node.get();
    return nullptr;
  }

  // Binds a socket to a local port that stands for `source`.
  void routeSocket(int fd, int domain, const IPAddress& source)
  {
    struct sockaddr_storage local = {};
    socklen_t length = domain == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    local.ss_family = sa_family_t(domain);
    if (domain == AF_INET6) reinterpret_cast<struct sockaddr_in6 *>(&local)->sin6_addr = in6addr_loopback;
    else reinterpret_cast<struct sockaddr_in *>(&local)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<struct sockaddr *>(&local), length) != 0 ||
        ::getsockname(fd, reinterpret_cast<struct sockaddr *>(&local), &length) != 0) return;
    // The port sits at the same place in both families.
    sourceByPort[ntohs(reinterpret_cast<struct sockaddr_in *>(&local)->sin_port)] = source;
  }

  ProdigyTransportCredentialEnrollment enroll(uint128_t node, ProdigyTransportCredentialNodeRole role)
  {
    ProdigyTransportCredentialEnrollment value = {};
    value.operationUUID = ++nextCredential;
    value.nodeUUID = node;
    value.clusterUUID = clusterUUID;
    value.authorityEpoch = 71;
    value.keyEpoch = 72;
    value.authorityGeneration = authority.generation;
    value.role = role;
    value.state = ProdigyTransportCredentialEnrollmentState::active;
    authority.transportCredentialEnrollments.push_back(value);
    return value;
  }

  Node& place(uint128_t key, uint128_t uuid, std::initializer_list<const char *> addresses)
  {
    auto& node = nodes[key];
    node = std::make_unique<Node>();
    node->uuid = node->neuron.uuid = uuid;
    node->neuron.eth.name.assign("eth0"_ctv);
    node->neuron.eth.ifidx = int(interfaceIndex);
    node->neuron.gateway4 = fabricAddress("10.6.0.1");
    node->brain.fabric = this;
    node->brain.node = node.get();
    node->brain.iaas = &node->iaas;
    node->readdress(addresses);
    return *node;
  }

  // What the machine's Neuron reports about its one NIC.
  static MachineHardwareProfile inventory(const Node& node)
  {
    MachineHardwareProfile hardware = {};
    hardware.inventoryComplete = true;
    hardware.cpu.logicalCores = 4;
    hardware.memory.totalMB = 4096;
    MachineNicHardwareProfile nic = {};
    nic.name.assign("eth0"_ctv);
    nic.up = true;
    hardware.network.nics.push_back(nic);
    hardware.network.nics[0].subnets.push_back({});
    (void)prodigyRefreshInventoryAddresses(hardware, node.neuron.interfaces);
    return hardware;
  }

  Node& add(uint128_t uuid, std::initializer_list<const char *> addresses)
  {
    Node *node = &place(uuid, uuid, addresses);
    enroll(uuid, ProdigyTransportCredentialNodeRole::neuron);
    enroll(uuid, ProdigyTransportCredentialNodeRole::brain);
    ClusterMachine machine = {};
    machine.uuid = uuid;
    machine.isBrain = true;
    machine.source = ClusterMachineSource::created;
    machine.backing = ClusterMachineBacking::owned;
    machine.hardware = inventory(*node);
    for (const ProdigyInterfaceAddress& entry : node->neuron.interfaces)
    {
      if (prodigyAddressIsLinkLocal6(entry.address)) continue;
      ClusterMachinePeerAddress address = {};
      (void)ClusterMachine::renderIPAddressLiteral(entry.address, address.address);
      address.cidr = entry.prefix;
      prodigyAppendUniqueClusterMachinePeerAddress(machine.peerAddresses, address);
    }
    prodigyAssignClusterMachineAddressesFromPeerCandidates(machine.addresses, machine.peerAddresses);
    topology.machines.push_back(machine);
    return *node;
  }

  // Another machine that runs with a member's identity, such as a restored
  // disk image.
  Node& twin(uint128_t uuid, std::initializer_list<const char *> addresses)
  {
    return place(~uuid, uuid, addresses);
  }

  // Starts a Brain the way it starts from its stored topology.
  void boot(Node& node)
  {
    FabricBrain::Entered entered(&node.brain);
    FabricBrain& brain = node.brain;
    brain.boottimens = int64_t(node.uuid);
    brain.brainConfig.clusterUUID = clusterUUID;
    brain.masterAuthorityRuntimeState = authority;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = authority.generation;
    brain.servedTopology = topology;
    brain.brainPeerHeartbeatIntervalMs = 100;
    // Long enough that a test machine with other work on its CPUs doesn't take
    // a live Brain for a dead one.
    brain.brainPeerHeartbeatTimeoutMs = 3000;
    brain.nBrains = uint8_t(topology.machines.size());
    brain.brainSocket.setIPVersion(AF_INET6);
    setsockopt(brain.brainSocket.fd, IPPROTO_IPV6, IPV6_V6ONLY, (const int[]) {0}, sizeof(int));
    brain.brainSocket.setSaddr("::"_ctv, 0);
    brain.brainSocket.bindThenListen();
    struct sockaddr_in6 bound = {};
    socklen_t length = sizeof(bound);
    (void)::getsockname(brain.brainSocket.fd, reinterpret_cast<struct sockaddr *>(&bound), &length);
    node.port = ntohs(bound.sin6_port);
    RingDispatcher::installMultiplexee(&brain.brainSocket, &brain);
    Ring::installFDIntoFixedFileSlot(&brain.brainSocket);
    Ring::queueAccept(&brain.brainSocket, reinterpret_cast<struct sockaddr *>(&brain.brain_saddr), &brain.brain_saddrlen, SOCK_NONBLOCK | SOCK_CLOEXEC);
    brain.brainPeerHeartbeatTicker.flags = uint64_t(BrainTimeoutFlags::brainPeerHeartbeat);
    brain.brainPeerHeartbeatTicker.setTimeoutMs(brain.brainPeerHeartbeatIntervalMs);
    brain.brainPeerHeartbeatTicker.dispatcher = &brain;
    RingDispatcher::installMultiplexee(&brain.brainPeerHeartbeatTicker, &brain);
    Ring::queueTimeout(&brain.brainPeerHeartbeatTicker);
    brain.restoreBrainsFromClusterTopology(topology);
    brain.noteLostLocalPeerAddresses();
    for (BrainView *peer : brain.brains) brain.initializeBrainPeerIfNeeded(peer);
  }

  // The machine's lease ends and it gets another address.
  void move(Node& node, std::initializer_list<const char *> addresses)
  {
    node.readdress(addresses);
    node.brain.sever(0);
    for (auto& [uuid, other] : nodes) if (uuid != node.uuid) other->brain.sever(node.uuid);
  }

  void boot(void) { for (auto& [uuid, node] : nodes) boot(*node); }

  template <typename Ready>
  bool until(Ready&& ready, uint64_t milliseconds = 15'000) { return ring.runUntil(ready, milliseconds); }

  bool meshed(void)
  {
    for (auto& [uuid, node] : nodes)
      for (auto& [other, peer] : nodes) if (uuid != other && node->linked(other) == false) return false;
    return true;
  }

  // Every pair speaks over a stream that is newer than the last move.
  bool rejoined(void)
  {
    for (auto& [uuid, node] : nodes)
      for (auto& [peer, epoch] : node->brain.severed) if (node->brain.brains.contains(peer) && peer->transportEpoch == epoch) return false;
    return meshed();
  }

  // A stream from outside the cluster, whose source the fabric presents.
  int call(Node& target, const char *source)
  {
    const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    routeSocket(fd, AF_INET6, fabricAddress(source));
    struct sockaddr_in6 peer = {};
    peer.sin6_family = AF_INET6;
    peer.sin6_addr = in6addr_loopback;
    peer.sin6_port = htons(target.port);
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&peer), sizeof(peer)) != 0) { ::close(fd); return -1; }
    (void)::fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
  }

  static bool ended(int fd)
  {
    char received[4096];
    ssize_t got = 0;
    do got = ::recv(fd, received, sizeof(received), 0); while (got > 0);
    return got == 0 || (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK);
  }
};

// Three Brains on one network. The lower UUID dials, so C dials nobody while
// it holds its recorded address.
class AddressTrio {
public:
  constexpr static uint128_t A = 0x9d01, B = 0x9d02, C = 0x9d03;
  AddressFabric fabric;
  AddressFabric::Node& a;
  AddressFabric::Node& b;
  AddressFabric::Node& c;

  explicit AddressTrio(bool linkLocal = false)
      : a(linkLocal ? fabric.add(A, {"10.6.0.11", "fe80::11"}) : fabric.add(A, {"10.6.0.11"})),
        b(linkLocal ? fabric.add(B, {"10.6.0.12", "fe80::12"}) : fabric.add(B, {"10.6.0.12"})),
        c(linkLocal ? fabric.add(C, {"10.6.0.13", "fe80::13"}) : fabric.add(C, {"10.6.0.13"}))
  {
  }

  static bool answersFrom(const AddressFabric::Node& at, uint128_t peer, const char *address)
  {
    return at.view(peer)->addressProof.acceptedFrom.address.equals(fabricAddress(address));
  }

  static uint32_t held(const AddressFabric::Node& at)
  {
    uint32_t count = 0;
    for (const auto& peer : at.brain.provisionalBrainPeers) if (Ring::socketIsClosing(peer.get()) == false) count += 1;
    return count;
  }

  uint32_t dials(const AddressFabric::Node& from, const char *to) const
  {
    return uint32_t(std::count_if(fabric.dials.begin(), fabric.dials.end(), [&](const auto& dial) {
      return dial.from == &from && dial.to.equals(fabricAddress(to));
    }));
  }
};

static void testBrainRejoinsFromChangedAddress(TestSuite& suite)
{
  AddressTrio trio;
  auto& [fabric, a, b, c] = trio;
  constexpr auto A = AddressTrio::A, B = AddressTrio::B, C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "address_change_fabric_meshes");
  suite.expect(trio.dials(c, "10.6.0.11") == 0, "brain_at_its_recorded_address_leaves_dialing_to_the_lower_uuid");

  fabric.move(c, {"10.6.0.93"});
  suite.expect(fabric.until([&] {
                 return a.linked(C) && b.linked(C) && trio.answersFrom(a, C, "10.6.0.93") && trio.answersFrom(b, C, "10.6.0.93");
               }), "brain_with_a_changed_address_rejoins_every_member");
  suite.expect(a.linked(B) && a.view(C)->addressProof.proven.address.equals(fabricAddress("10.6.0.93")) && a.brain.provisionalBrainPeers.empty(),
               "changed_address_is_remembered_after_its_proof");

  fabric.move(c, {"10.6.0.13"});
  suite.expect(fabric.until([&] { return fabric.meshed() && c.view(A)->weConnectToIt == false && c.view(B)->weConnectToIt == false; }),
               "brain_back_at_its_recorded_address_stops_dialing");
}

static void testStrangersCannotJoin(TestSuite& suite)
{
  AddressTrio trio;
  auto& [fabric, a, b, c] = trio;
  constexpr auto C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "stranger_fabric_meshes");
  const uint32_t epoch = a.view(C)->transportEpoch;

  // Another subnet, a public address, the router, and an address nobody has.
  for (const char *source : {"10.7.0.50", "203.0.113.9", "10.6.0.1", "fe80::1:2", "fd00:77::5"})
  {
    const int fd = fabric.call(a, source);
    bool wasHeld = false;
    const bool closed = fabric.until([&] { wasHeld = wasHeld || AddressTrio::held(a) != 0; return AddressFabric::ended(fd); }, 3'000);
    suite.expect(closed && wasHeld == false, "stream_from_beyond_the_machine_network_is_refused_at_once");
    ::close(fd);
  }

  const int first = fabric.call(a, "10.6.0.77");
  suite.expect(fabric.until([&] { return AddressTrio::held(a) == 1; }), "neighbour_gets_the_chance_to_prove_itself");
  const int second = fabric.call(a, "10.6.0.77");
  suite.expect(fabric.until([&] { return AddressFabric::ended(first); }) && AddressTrio::held(a) == 1 && AddressFabric::ended(second) == false,
               "one_address_holds_one_stream");
  for (const auto& peer : a.brain.provisionalBrainPeers) peer->acceptedMs -= ProvisionalBrainPeer::deadlineMs;
  suite.expect(fabric.until([&] { return AddressFabric::ended(second) && a.brain.provisionalBrainPeers.empty(); }), "silent_stranger_is_closed_at_the_deadline");

  const int garbage = fabric.call(a, "10.6.0.78");
  char noise[512];
  std::memset(noise, 0x5a, sizeof(noise));
  (void)::send(garbage, noise, sizeof(noise), 0);
  suite.expect(fabric.until([&] { return AddressFabric::ended(garbage) && a.brain.provisionalBrainPeers.empty(); }), "stranger_that_sends_noise_is_closed");
  ::close(first);
  ::close(second);
  ::close(garbage);

  std::vector<int> crowd;
  uint32_t most = 0;
  for (uint32_t index = 0; index < 3 * ProvisionalBrainPeer::limit; ++index)
  {
    String source = {};
    source.snprintf<"10.6.0.{itoa}"_ctv>(100 + index);
    crowd.push_back(fabric.call(a, source.c_str()));
    (void)fabric.until([&] { most = std::max(most, AddressTrio::held(a)); return false; }, 30);
  }
  suite.expect(most == ProvisionalBrainPeer::limit && AddressFabric::ended(crowd.front()) && AddressFabric::ended(crowd.back()) == false,
               "crowd_of_strangers_holds_a_bounded_number_of_streams");
  suite.expect(a.linked(C) && a.view(C)->transportEpoch == epoch, "strangers_leave_a_working_link_alone");

  fabric.move(c, {"10.6.0.93"});
  suite.expect(fabric.until([&] { return a.linked(C) && trio.answersFrom(a, C, "10.6.0.93"); }), "crowd_does_not_keep_a_moved_brain_out");
  for (const int fd : crowd) ::close(fd);
}

// C is still up at a new address, but the cluster no longer accepts it.
static void testUnenrolledBrainStaysOut(TestSuite& suite, bool removed, bool otherRoot, const char *name)
{
  AddressTrio trio;
  auto& [fabric, a, b, c] = trio;
  constexpr auto A = AddressTrio::A, B = AddressTrio::B, C = AddressTrio::C;
  const auto enrolled = fabric.authority;
  if (otherRoot) fabric.authority.transportCredentialAuthorityRoot.root[7] ^= 0xff;
  fabric.boot(c);
  fabric.authority = enrolled;
  if (otherRoot == false)
    std::erase_if(fabric.authority.transportCredentialEnrollments, [&](const auto& enrollment) { return enrollment.nodeUUID == C; });
  if (removed) std::erase_if(fabric.topology.machines, [&](const ClusterMachine& machine) { return machine.uuid == C; });
  fabric.boot(a);
  fabric.boot(b);
  c.readdress({"10.6.0.93"});
  const bool tried = fabric.until([&] { return a.linked(B) && trio.dials(c, "10.6.0.11") >= 3 && a.brain.unlistedBrainSeenMs != 0; });
  (void)fabric.until([&] { return false; }, 300);
  const bool unproven = removed ? a.view(C) == nullptr : (a.view(C)->addressProof.proven.known() == false && a.linked(C) == false);
  suite.expect(tried && unproven && a.brain.unlistedBrainSeenMs != 0 && c.linked(A) == false, name);
}

static void testSecondMachineWithOneIdentity(TestSuite& suite)
{
  AddressTrio trio;
  auto& [fabric, a, b, c] = trio;
  constexpr auto C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "twin_fabric_meshes");
  const uint32_t epoch = a.view(C)->transportEpoch;
  auto& twin = fabric.twin(C, {"10.6.0.94"});
  fabric.boot(twin);
  suite.expect(fabric.until([&] { return a.view(C)->addressProof.rivalReportedMs != 0; }), "second_machine_with_one_identity_is_reported");
  suite.expect(a.linked(C) && a.view(C)->transportEpoch == epoch && trio.answersFrom(a, C, "10.6.0.94") == false &&
                   a.view(C)->addressProof.proven.known() == false,
               "second_machine_with_one_identity_does_not_displace_the_first");
  suite.expect(twin.linked(AddressTrio::A) == false, "second_machine_with_one_identity_stays_out");
}

static void testExchangedAddresses(TestSuite& suite)
{
  AddressTrio trio;
  auto& [fabric, a, b, c] = trio;
  constexpr auto B = AddressTrio::B, C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "exchange_fabric_meshes");
  fabric.move(b, {"10.6.0.13"});
  fabric.move(c, {"10.6.0.12"});
  suite.expect(fabric.until([&] {
                 return a.linked(B) && a.linked(C) && trio.answersFrom(a, B, "10.6.0.13") && trio.answersFrom(a, C, "10.6.0.12");
               }), "brains_that_exchange_addresses_both_rejoin");
}

// A new router hands every machine another address, also in another subnet.
static void testEveryBrainChangesAddress(TestSuite& suite, bool exchange, const char *name)
{
  AddressTrio trio(true);
  auto& [fabric, a, b, c] = trio;
  constexpr auto C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }) && trio.dials(a, "fe80::13") == 0, "link_local_addresses_stay_unused_while_the_recorded_ones_work");
  fabric.move(a, {exchange ? "10.6.0.13" : "192.168.7.21", "fe80::11"});
  fabric.move(b, {exchange ? "10.6.0.11" : "192.168.7.22", "fe80::12"});
  fabric.move(c, {exchange ? "10.6.0.12" : "192.168.7.23", "fe80::13"});
  suite.expect(fabric.until([&] { return fabric.rejoined(); }, 30'000), name);
  if (exchange == false)
    suite.expect(trio.dials(a, "fe80::13") > 0 && c.view(AddressTrio::A)->addressProof.acceptedFrom.scope == AddressFabric::interfaceIndex, "brains_without_a_recorded_address_meet_on_their_link");
  suite.expect(trio.dials(c, "fe80::11") == 0 && a.linked(C), "only_the_lower_uuid_dials_a_link_local_address");
}

// A cluster is created without inventories. Each machine reports its own once
// it runs, and the master passes it on in the topology.
static void testBrainsOfANewClusterMeetOnTheirLink(TestSuite& suite)
{
  AddressTrio trio(true);
  auto& [fabric, a, b, c] = trio;
  for (ClusterMachine& machine : fabric.topology.machines) machine.hardware = {};
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "new_cluster_meshes");
  {
    AddressFabric::FabricBrain::Entered entered(&a.brain);
    a.brain.weAreMaster = true;
    a.brain.noMasterYet = false;
    suite.require(a.brain.restoreMachinesFromClusterTopology(fabric.topology), "new_cluster_machines_are_restored");
    for (const auto& [uuid, node] : fabric.nodes) a.brain.applyMachineHardwareProfile(a.brain.machinesByUUID[uuid], fabric.inventory(*node));
  }
  const auto known = [](const AddressFabric::Node& at) {
    return std::all_of(at.brain.brains.begin(), at.brain.brains.end(), [](const BrainView *peer) { return peer->addressProof.linkLocal.size() == 1; });
  };
  suite.expect(fabric.until([&] { return known(a); }, 3'000), "master_learns_link_local_addresses_from_inventories");
  for (AddressFabric::Node *follower : {&b, &c})
  {
    AddressFabric::FabricBrain::Entered entered(&follower->brain);
    follower->brain.takeReplicatedClusterTopology(follower->view(AddressTrio::A), *a.brain.servedTopology);
  }
  suite.expect(fabric.until([&] { return known(b) && known(c); }, 3'000), "followers_learn_link_local_addresses_from_the_topology");
  fabric.move(a, {"192.168.7.21", "fe80::11"});
  fabric.move(b, {"192.168.7.22", "fe80::12"});
  fabric.move(c, {"192.168.7.23", "fe80::13"});
  suite.expect(fabric.until([&] { return fabric.rejoined(); }, 30'000), "brains_of_a_new_cluster_meet_on_their_link");
}

// The master learns the new address from the machine's own inventory.
static void testMasterRecordsChangedAddress(TestSuite& suite)
{
  AddressTrio trio(true);
  auto& [fabric, a, b, c] = trio;
  constexpr auto B = AddressTrio::B, C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "record_fabric_meshes");
  AddressFabric::FabricBrain::Entered entered(&a.brain);
  a.brain.weAreMaster = true;
  a.brain.noMasterYet = false;
  suite.require(a.brain.restoreMachinesFromClusterTopology(fabric.topology), "record_machines_are_restored");
  Machine *machine = a.brain.machinesByUUID[C];
  const auto dials = [&](uint32_t dial, const char *address, uint32_t scope = 0) {
    const ScopedPeerAddress target = a.brain.neuronDial(*machine, dial);
    return target.address.equals(fabricAddress(address)) && target.scope == scope;
  };
  suite.expect(dials(0, "10.6.0.13") && dials(1, "10.6.0.13") && dials(2, "fe80::13", AddressFabric::interfaceIndex) && dials(3, "10.6.0.13") &&
                   dials(4, "fe80::13", AddressFabric::interfaceIndex),
               "unanswered_neuron_dials_alternate_with_the_link_local_address");
  machine->cloudID.assign("i-1"_ctv);
  suite.expect(dials(2, "10.6.0.13"), "provider_machine_is_dialed_at_its_recorded_address");
  machine->cloudID.clear();

  // Over the link-local address the two could meet first.
  fabric.move(c, {"10.6.0.93"});
  suite.expect(fabric.until([&] { return a.linked(C) && trio.answersFrom(a, C, "10.6.0.93"); }), "record_brain_rejoins");
  suite.expect(dials(0, "10.6.0.93") && dials(2, "10.6.0.93"), "neuron_is_dialed_where_its_brain_answers");

  const auto recorded = [&](uint128_t uuid) {
    for (ClusterMachine& entry : a.brain.servedTopology->machines) if (entry.uuid == uuid) return std::string(entry.peerAddresses[0].address.c_str());
    return std::string();
  };
  const uint64_t version = a.brain.servedTopology->version;
  const uint32_t epoch = a.view(C)->transportEpoch;
  MachineHardwareProfile hardware = fabric.inventory(c);
  hardware.collectedAtMs = 7;
  a.brain.applyMachineHardwareProfile(machine, hardware);
  suite.expect(fabric.until([&] { return recorded(C) == "10.6.0.93"; }, 3'000) && recorded(B) == "10.6.0.12" && a.brain.servedTopology->version > version,
               "master_records_the_new_address");
  suite.expect(a.view(C)->peerAddress.equals(fabricAddress("10.6.0.93")) && machine->privateAddress.equals("10.6.0.93"_ctv) &&
                   a.brain.unrecordedMachineAddress(*machine).known() == false && a.brain.machinesByUUID[C] == machine,
               "recorded_address_reaches_the_brain_and_the_machine");
  suite.expect(a.linked(C) && a.view(C)->transportEpoch == epoch, "recording_an_address_keeps_the_stream");
}

static void testUnfinishedStreamFromProvenAddress(TestSuite& suite)
{
  AddressTrio trio;
  auto& [fabric, a, b, c] = trio;
  constexpr auto C = AddressTrio::C;
  fabric.boot();
  suite.expect(fabric.until([&] { return fabric.meshed(); }), "unfinished_fabric_meshes");
  fabric.move(c, {});
  suite.expect(fabric.until([&] { return a.linked(C) == false; }), "unplugged_brain_is_lost");
  a.view(C)->addressProof.proven = {fabricAddress("10.6.0.93"), 0};
  const int silent = fabric.call(a, "10.6.0.93");
  suite.expect(fabric.until([&] { return trio.answersFrom(a, C, "10.6.0.93"); }) &&
                   fabric.until([&] { return AddressFabric::ended(silent); }, 5'000),
               "unfinished_handshake_from_a_proven_address_ends");
  ::close(silent);
  fabric.move(c, {"10.6.0.93"});
  suite.expect(fabric.until([&] { return a.linked(C) && b.linked(C); }), "brain_joins_after_an_unfinished_handshake");
}

static void testSourceIsOnLink(TestSuite& suite)
{
  const auto entry = [](const char *name, uint32_t index, const char *address, uint8_t prefix, bool loopback = false) {
    ProdigyInterfaceAddress held = {};
    held.interface.assign(name);
    held.index = index;
    held.loopback = loopback;
    held.address = fabricAddress(address);
    held.prefix = prefix;
    return held;
  };
  Vector<ProdigyInterfaceAddress> held = {};
  held.push_back(entry("lo", 1, "127.0.0.1", 8, true));
  held.push_back(entry("eth0", 2, "10.6.0.11", 24));
  held.push_back(entry("eth0", 2, "fe80::11", 64));
  held.push_back(entry("eth1", 3, "192.168.9.11", 24));
  held.push_back(entry("eth1", 3, "fe80::12", 64));
  held.push_back(entry("containers0", 4, "10.99.0.1", 16));
  held.push_back(entry("containers0", 4, "fe80::13", 64));
  held.push_back(entry("eth0", 2, "198.51.100.11", 24));
  held.push_back(entry("eth0", 2, "10.8.0.11", 0));
  Vector<ClusterMachinePeerAddress> recorded = {};
  recorded.push_back(ClusterMachinePeerAddress {"192.168.9.11"_ctv, 24});
  const auto onLink = [&](const char *source, uint32_t scope = 0) {
    return prodigySourceIsOnLink(held, "eth0"_ctv, recorded, fabricAddress(source), scope);
  };
  suite.expect(onLink("10.6.0.93") && onLink("192.168.9.40") && onLink("fe80::93", 2) && onLink("fe80::93", 3), "source_on_a_cluster_network_is_a_neighbour");
  suite.expect(onLink("10.6.1.93") == false && onLink("198.51.100.12") == false && onLink("127.0.0.2") == false, "routed_public_and_loopback_sources_are_no_neighbours");
  suite.expect(onLink("10.6.0.11") == false, "own_address_is_no_neighbour");
  suite.expect(onLink("10.99.0.7") == false && onLink("fe80::93", 4) == false && onLink("fe80::93") == false, "container_network_is_no_cluster_network");
}

static void testBrainAddressChange(TestSuite& suite)
{
  testSourceIsOnLink(suite);
  testBrainRejoinsFromChangedAddress(suite);
  testStrangersCannotJoin(suite);
  testUnenrolledBrainStaysOut(suite, true, false, "removed_brain_at_a_new_address_stays_out");
  testUnenrolledBrainStaysOut(suite, false, false, "brain_without_an_enrolled_credential_stays_out");
  testUnenrolledBrainStaysOut(suite, false, true, "brain_with_a_credential_of_another_root_stays_out");
  testSecondMachineWithOneIdentity(suite);
  testExchangedAddresses(suite);
  testEveryBrainChangesAddress(suite, false, "brains_that_all_changed_address_find_each_other");
  testEveryBrainChangesAddress(suite, true, "brains_that_all_exchanged_addresses_find_each_other");
  testBrainsOfANewClusterMeetOnTheirLink(suite);
  testMasterRecordsChangedAddress(suite);
  testUnfinishedStreamFromProvenAddress(suite);
}
