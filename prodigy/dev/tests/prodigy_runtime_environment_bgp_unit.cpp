#include <prodigy/iaas/runtime/runtime.h>
#include <prodigy/neuron/fleet.announce.h>
#include <networking/bgp.h>
#include <services/debug.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>
#ifdef __linux__
#include <arpa/inet.h>
#include <sys/mman.h>
#endif

class TestNeuron final : public NeuronBase {
public:

  void pushContainer(Container *container) override { (void)container; }
  void popContainer(Container *container) override { (void)container; }
  bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    if (failureReport != nullptr)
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
};

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static void appendBGP16(std::vector<uint8_t>& bytes, uint16_t value)
{
  bytes.push_back(uint8_t(value >> 8)); bytes.push_back(uint8_t(value));
}

static std::vector<uint8_t> makeBGPIPv6MPAttribute(uint8_t type, const std::vector<std::pair<uint8_t, std::vector<uint8_t>>>& nlri)
{
  std::vector<uint8_t> value = {0, 2, 1};
  if (type == 14)
  {
    value.push_back(16);
    const uint8_t nextHop[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    value.insert(value.end(), nextHop, nextHop + sizeof(nextHop));
    value.push_back(0);
  }
  for (const auto& entry : nlri) { value.push_back(entry.first); value.insert(value.end(), entry.second.begin(), entry.second.end()); }
  std::vector<uint8_t> update = {0, 0};
  appendBGP16(update, uint16_t(value.size() + 3));
  update.push_back(0x80); update.push_back(type); update.push_back(uint8_t(value.size()));
  update.insert(update.end(), value.begin(), value.end());
  return update;
}

static void testBGPCoalescedUpdates(TestSuite& suite)
{
  const auto body = makeBGPIPv6MPAttribute(14, {{96, {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0}}});
  std::vector<uint8_t> frame(16, 0xff);
  appendBGP16(frame, uint16_t(19 + body.size()));
  frame.push_back(2);
  frame.insert(frame.end(), body.begin(), body.end());
  std::vector<uint8_t> combined = frame;
  combined.insert(combined.end(), frame.begin(), frame.end());
  combined.insert(combined.end(), frame.begin(), frame.begin() + 17);
  BGPPeer peer;
  peer.rBuffer.append(combined.data(), uint32_t(combined.size()));
  const bool first = peer.handleMessage();
  suite.expect(first && peer.rBuffer.outstandingBytes() == 17,
               "bgp_coalesced_updates_drain_complete_preserve_partial");
  peer.rBuffer.append(frame.data() + 17, uint32_t(frame.size() - 17));
  suite.expect(peer.handleMessage() && peer.rBuffer.outstandingBytes() == 0,
               "bgp_partial_update_resumes_after_remaining_bytes");
  // A connection that ends mid-frame must not prefix the next session's data.
  peer.rBuffer.append(frame.data(), 17);
  peer.wBuffer.append(frame.data(), 17);
  peer.clearSessionBuffers();
  peer.rBuffer.append(frame.data(), uint32_t(frame.size()));
  suite.expect(peer.wBuffer.outstandingBytes() == 0 && peer.handleMessage() &&
                   peer.rBuffer.outstandingBytes() == 0,
               "bgp_reconnect_discards_previous_session_bytes");
}

#ifdef __linux__
// Hostile BGP framing must fail the session closed (RFC 4271 section 6.1/6.3)
// and must never be decoded past the bytes the peer actually declared.
class FramingHub final : public BGPHub {
public:
  void hasShutdownBGP(void) override {}
};

static std::vector<uint8_t> bgpFrame(uint16_t declaredLength, uint8_t type, const std::vector<uint8_t>& body = {})
{
  std::vector<uint8_t> frame(16, 0xff);
  appendBGP16(frame, declaredLength);
  frame.push_back(type);
  frame.insert(frame.end(), body.begin(), body.end());
  return frame;
}

static std::vector<uint8_t> bgpUpdate(const std::vector<uint8_t>& body)
{
  return bgpFrame(uint16_t(19 + body.size()), 2, body);
}

// Decodes a frame that ends exactly at a PROT_NONE page, so any read past the
// frame faults instead of silently reading neighbouring heap memory.
static bool bgpDecodeAgainstGuardPage(const std::vector<uint8_t>& frame, bool& decoded)
{
  const size_t page = size_t(::sysconf(_SC_PAGESIZE));
  if (frame.size() > page) return false;
  void *mapping = ::mmap(nullptr, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mapping == MAP_FAILED) return false;
  uint8_t *region = static_cast<uint8_t *>(mapping);
  if (::mprotect(region + page, page, PROT_NONE) != 0) { ::munmap(mapping, page * 2); return false; }
  uint8_t *start = region + page - frame.size();
  std::memcpy(start, frame.data(), frame.size());
  decoded = BGPPeer::printMessage(start, frame.size());
  ::munmap(mapping, page * 2);
  return true;
}

static void testBGPReceiveFramingFailsClosed(TestSuite& suite)
{
  RingDispatcher dispatcher;
  Ring::interfacer = &dispatcher; Ring::lifecycler = &dispatcher;
  Ring::exit = false; Ring::shuttingDown = false;
  // One self-created fixed-file slot per crafted peer; closes are never reaped here.
  Ring::createRing(64, 128, 64, 48, -1, -1, 0);
  FramingHub hub;

  auto feed = [&](const std::vector<uint8_t>& bytes, bool& ready) -> BGPPeer * {
    BGPPeer *peer = new BGPPeer();
    peer->setIPVersion(AF_INET6);
    ready = peer->fd >= 0;
    if (!ready) return peer;
    RingDispatcher::installMultiplexee(peer, &hub);
    Ring::installFDIntoFixedFileSlot(peer);
    peer->state = BGPState::established;
    peer->rBuffer.append(bytes.data(), uint32_t(bytes.size()));
    return peer;
  };

  auto expectRejected = [&](const std::vector<uint8_t>& bytes, uint8_t code, uint8_t subcode, const char *name) {
    bool ready = false;
    BGPPeer *peer = feed(bytes, ready);
    const bool accepted = ready && peer->handleMessage();
    // The peer is closed (or leaked if setup failed); it is never reused.
    suite.expect(ready && !accepted && peer->state == BGPState::failed &&
                     Ring::socketIsClosing(peer) && peer->rBuffer.outstandingBytes() == 0 &&
                     peer->receiveErrorCode == code && peer->receiveErrorSubcode == subcode,
                 name);
  };

  std::vector<uint8_t> badMarker = bgpFrame(19, 4);
  badMarker[7] = 0xfe;
  expectRejected(badMarker, 1, 1, "bgp_rejects_bad_marker_connection_not_synchronized");
  std::vector<uint8_t> badMarkerPrefix(badMarker.begin(), badMarker.begin() + 18);
  expectRejected(badMarkerPrefix, 1, 1, "bgp_rejects_bad_marker_before_type_arrives");
  expectRejected(bgpFrame(18, 4), 1, 2, "bgp_rejects_length_18_bad_message_length");
  expectRejected(bgpFrame(4097, 2), 1, 2, "bgp_rejects_length_4097_without_extended_message");
  expectRejected(bgpFrame(65535, 2), 1, 2, "bgp_rejects_length_beyond_receive_buffer");
  expectRejected(bgpFrame(0, 0), 1, 2, "bgp_rejects_zero_length_header");
  expectRejected(bgpFrame(19, 0), 1, 3, "bgp_rejects_type_0_bad_message_type");
  expectRejected(bgpFrame(19, 6), 1, 3, "bgp_rejects_type_6_bad_message_type");
  expectRejected(bgpFrame(20, 4, {0}), 1, 2, "bgp_rejects_keepalive_with_body");
  expectRejected(bgpFrame(28, 1, std::vector<uint8_t>(9, 0)), 1, 2, "bgp_rejects_short_open");
  expectRejected(bgpUpdate({0xff, 0xff, 0x00, 0x00}), 3, 1, "bgp_rejects_update_withdrawn_length_past_message");
  expectRejected(bgpUpdate({0x00, 0x00, 0x00, 0x40}), 3, 1, "bgp_rejects_update_attribute_length_past_message");
  expectRejected(bgpUpdate({0x00, 0x00, 0x00, 0x03, 0x40, 0x01, 0x20}), 3, 1,
                 "bgp_rejects_update_inner_attribute_length_past_block");
  expectRejected(bgpUpdate({0x00, 0x00, 0x00, 0x05, 0x90, 0x0e, 0x01, 0x00, 0x00}), 3, 1,
                 "bgp_rejects_update_extended_attribute_length_past_block");
  expectRejected(bgpUpdate({0x00, 0x02, 0x21, 0x0a, 0x00, 0x00}), 3, 10, "bgp_rejects_update_withdrawn_prefix_over_32_bits");
  expectRejected(bgpUpdate({0x00, 0x00, 0x00, 0x00, 0x18, 0x0a}), 3, 10, "bgp_rejects_update_nlri_past_message");

  // A valid frame ahead of a malformed one is processed before the session fails.
  std::vector<uint8_t> keepaliveThenBad = bgpFrame(19, 4);
  const std::vector<uint8_t> badType = bgpFrame(19, 9);
  keepaliveThenBad.insert(keepaliveThenBad.end(), badType.begin(), badType.end());
  expectRejected(keepaliveThenBad, 1, 3, "bgp_rejects_bad_frame_after_valid_frame");

  // A well-formed header that has not fully arrived keeps waiting.
  {
    bool ready = false;
    std::vector<uint8_t> partial = bgpFrame(19, 4);
    partial.pop_back();
    BGPPeer *peer = feed(partial, ready);
    suite.expect(ready && peer->handleMessage() && peer->state == BGPState::established &&
                     peer->rBuffer.outstandingBytes() == 18 && !Ring::socketIsClosing(peer),
                 "bgp_valid_partial_header_waits_for_type");
    std::vector<uint8_t> refresh = bgpFrame(23, 5, {0x00, 0x02, 0x00, 0x01});
    BGPPeer *refreshPeer = feed(refresh, ready);
    suite.expect(ready && refreshPeer->handleMessage() && refreshPeer->state == BGPState::established &&
                     refreshPeer->rBuffer.outstandingBytes() == 0,
                 "bgp_ignores_unadvertised_route_refresh");
  }

  Ring::shutdownForExec();
  Ring::interfacer = nullptr; Ring::lifecycler = nullptr;
  Ring::exit = false; Ring::shuttingDown = false; RingDispatcher::dispatcher = nullptr;

  // The diagnostic decoder never reads past the frame, whatever lengths it declares.
  struct DecodeCase { std::vector<uint8_t> frame; bool valid; const char *name; };
  const std::vector<DecodeCase> decodeCases = {
      {bgpFrame(19, 4), true, "bgp_decode_accepts_keepalive"},
      {bgpUpdate(makeBGPIPv6MPAttribute(14, {{96, {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0}}})), true,
       "bgp_decode_accepts_ipv6_mp_reach_update"},
      {bgpUpdate({0x00, 0x02, 0x08, 0x0a, 0x00, 0x00}), true, "bgp_decode_accepts_ipv4_withdrawal"},
      {bgpUpdate({0xff, 0xff, 0x00, 0x00}), false, "bgp_decode_bounds_withdrawn_length"},
      {bgpUpdate({0x00, 0x00, 0xff, 0xff}), false, "bgp_decode_bounds_attribute_length"},
      {bgpUpdate({0x00, 0x00, 0x00, 0x03, 0x40, 0x01, 0xff}), false, "bgp_decode_bounds_inner_attribute_length"},
      {bgpUpdate({0x00, 0x00, 0x00, 0x05, 0x40, 0x02, 0x02, 0x02, 0xff}), false, "bgp_decode_bounds_as_path_count"},
      {bgpUpdate({0x00, 0x00, 0x00, 0x06, 0x80, 0x0e, 0x03, 0x00, 0x02, 0x01}), false, "bgp_decode_bounds_mp_reach_next_hop"},
      {bgpUpdate({0x00, 0x00, 0x00, 0x08, 0x80, 0x0f, 0x05, 0x00, 0x02, 0x01, 0xff, 0x20}), false, "bgp_decode_bounds_mp_prefix_length"},
      {bgpUpdate({0x00, 0x00, 0x00, 0x00, 0xff}), false, "bgp_decode_bounds_trailing_nlri"},
      {bgpFrame(29, 1, {0x04, 0x00, 0x01, 0x00, 0xb4, 0x0a, 0x00, 0x00, 0x01, 0xff}), false, "bgp_decode_bounds_open_parameters"},
      {bgpFrame(4096, 2, {0x00, 0x00}), false, "bgp_decode_rejects_declared_length_mismatch"},
  };
  for (const DecodeCase& decodeCase : decodeCases)
  {
    bool decoded = !decodeCase.valid;
    const bool ran = bgpDecodeAgainstGuardPage(decodeCase.frame, decoded);
    suite.expect(ran && decoded == decodeCase.valid, decodeCase.name);
  }
}
#endif

static void testBGPEndOfRibEncoding(TestSuite& suite)
{
  constexpr uint8_t keepalive[] = {
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0x00, 0x13, 0x04};

  auto replayEndOfRib = [&](bool is6, const std::vector<uint8_t>& expected,
                            const char *name) {
    BGPPeer peer = {};
    peer.is6 = is6;
    peer.state = BGPState::openconfirm;
    peer.rBuffer.append(keepalive, sizeof(keepalive));

    const bool replayed = peer.handleMessage();
    const bool exactWire = peer.wBuffer.outstandingBytes() == expected.size() &&
        std::memcmp(peer.wBuffer.pHead(), expected.data(), expected.size()) == 0;
    suite.expect(replayed && peer.state == BGPState::established && exactWire, name);
  };

  std::vector<uint8_t> ipv4(16, 0xff);
  ipv4.insert(ipv4.end(), {0x00, 0x17, 0x02, 0x00, 0x00, 0x00, 0x00});
  replayEndOfRib(false, ipv4, "bgp_ipv4_end_of_rib_uses_legacy_empty_update");

  std::vector<uint8_t> ipv6(16, 0xff);
  ipv6.insert(ipv6.end(), {0x00, 0x1d, 0x02, 0x00, 0x00, 0x00, 0x06,
                            0x80, 0x0f, 0x03, 0x00, 0x02, 0x01});
  replayEndOfRib(true, ipv6, "bgp_ipv6_end_of_rib_uses_empty_mp_unreach");
}

static void testBGPIPv6WithdrawalEncoding(TestSuite& suite)
{
  auto withdraw = [&](const IPPrefix& prefix, const std::vector<uint8_t>& expected,
                      const char *name) {
    BGPPeer peer = {};
    peer.state = BGPState::established;
    peer.withdrawPrefix(prefix);

    const bool exactWire = peer.wBuffer.outstandingBytes() == expected.size() &&
        std::memcmp(peer.wBuffer.pHead(), expected.data(), expected.size()) == 0;
    suite.expect(exactWire, name);
  };

  std::vector<uint8_t> withdrawal48(16, 0xff);
  withdrawal48.insert(withdrawal48.end(), {
      0x00, 0x24, 0x02, 0x00, 0x00, 0x00, 0x0d,
      0x80, 0x0f, 0x0a, 0x00, 0x02, 0x01, 0x30,
      0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01});
  withdraw(IPPrefix("2001:db8:1::", true, 48), withdrawal48,
           "bgp_ipv6_48_withdrawal_uses_nontransitive_mp_unreach");

  std::vector<uint8_t> withdrawal128(16, 0xff);
  withdrawal128.insert(withdrawal128.end(), {
      0x00, 0x2e, 0x02, 0x00, 0x00, 0x00, 0x17,
      0x80, 0x0f, 0x14, 0x00, 0x02, 0x01, 0x80,
      0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01});
  withdraw(IPPrefix("2001:db8:1::1", true, 128), withdrawal128,
           "bgp_ipv6_128_withdrawal_uses_nontransitive_mp_unreach");

  BGPPeer peer = {};
  peer.state = BGPState::established;
  peer.withdrawPrefix(IPPrefix("2001:db8:1::", true, 48));
  peer.withdrawPrefix(IPPrefix("2001:db8:1::1", true, 128));
  std::vector<uint8_t> expected = withdrawal48;
  expected.insert(expected.end(), withdrawal128.begin(), withdrawal128.end());
  suite.expect(peer.wBuffer.outstandingBytes() == expected.size() &&
                   std::memcmp(peer.wBuffer.pHead(), expected.data(), expected.size()) == 0,
               "bgp_queued_ipv6_withdrawals_have_independent_frame_lengths");
}

class FakeVultrBGPHttp {
public:

  MultiCurlClient::Request request;
  MultiCurlClient::Callback callback;
  MultiCurlClient::Ticket ticket {73, 11};

  static MultiCurlClient::Ticket submit(void *context,
                                        MultiCurlClient::Request&& request,
                                        MultiCurlClient::Callback callback)
  {
    FakeVultrBGPHttp& http = *static_cast<FakeVultrBGPHttp *>(context);
    http.request = std::move(request);
    http.callback = callback;
    return http.ticket;
  }

  static bool cancel(void *, MultiCurlClient::Ticket)
  {
    return true;
  }

  ProdigyHostHttpSubmission submission(void)
  {
    return {this, submit, cancel};
  }

  void complete(const String& body, uint16_t statusCode = 200)
  {
    MultiCurlClient::Result result = {};
    result.status = MultiCurlClient::Status::success;
    result.statusCode = statusCode;
    result.body.assign(body);
    callback.function(callback.context, ticket, std::move(result));
  }
};

class VultrBGPRefreshProbe {
public:

  CoroutineStack stack;
  VultrNeuronIaaS& iaas;
  bool ready = false;
  bool complete = false;

  explicit VultrBGPRefreshProbe(VultrNeuronIaaS& requestedIaaS)
      : iaas(requestedIaaS)
  {}

  void refresh(void)
  {
    ready = co_await iaas.refreshBGPConfiguration(&stack);
    complete = true;
  }
};

static const String *findHeader(const MultiCurlClient::Request& request, const String& name)
{
  for (const MultiCurlClient::Header& candidate : request.headers)
  {
    if (candidate.name == name)
    {
      return &candidate.value;
    }
  }
  return nullptr;
}

static void testRuntimeAwareInventoryUsesConfiguredProviderInsteadOfSharedNatBootstrapSnapshots(TestSuite& suite)
{
  TestNeuron neuron = {};
  neuron.uuid = 0x2301;
  neuron.private4 = IPAddress("10.0.2.15", false);
  neuron.metro.assign("test-metro"_ctv);

  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &neuron;

  ProdigyPersistentBootState boot = {};
  boot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  boot.runtimeEnvironment.kind = ProdigyEnvironmentKind::dev;
  for (const char *peer6 : {"2001:db8:230::10", "2001:db8:230::11", "2001:db8:230::12"})
  {
    ProdigyBootstrapConfig::BootstrapPeer peer = {};
    peer.isBrain = true;
    peer.addresses.push_back(ClusterMachinePeerAddress {"10.0.2.15"_ctv, 24});
    peer.addresses.push_back(ClusterMachinePeerAddress {String(peer6), 64});
    boot.bootstrapConfig.bootstrapPeers.push_back(std::move(peer));
  }

  RuntimeAwareBrainIaaS iaas(nullptr, boot.bootstrapConfig, boot, {});
  CoroutineStack coro;
  bytell_hash_set<Machine *> inventory;
  String failure = {};
  iaas.getMachines(&coro, neuron.metro, inventory, failure);
  coro.co_consume();

  suite.expect(failure.empty(), "runtime_aware_inventory_shared_nat_provider_succeeds");
  suite.expect(inventory.empty(), "runtime_aware_inventory_shared_nat_does_not_emit_bootstrap_seed_duplicates");
  for (Machine *machine : inventory)
  {
    prodigyDestroyMachineSnapshot(machine);
  }
  thisNeuron = previousNeuron;
}

// A cluster of owned machines: the adapter knows that there is no provider, says
// so when asked to buy, and has a complete, empty inventory.
static void testRuntimeWithoutProvider(TestSuite& suite)
{
  TestNeuron neuron = {};
  neuron.uuid = 0x2302;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &neuron;

  ProdigyEnvironmentKind kind = ProdigyEnvironmentKind::unknown;
  suite.expect(parseProdigyEnvironmentKind("owned"_ctv, kind) && kind == ProdigyEnvironmentKind::owned &&
                   std::strcmp(prodigyEnvironmentKindName(kind), "owned") == 0 && uint8_t(kind) == 6,
               "owned_environment_has_a_name");
  ProdigyPersistentBootState boot = {};
  boot.bootstrapConfig.nodeRole = ProdigyBootstrapNodeRole::brain;
  boot.runtimeEnvironment.kind = kind;
  RuntimeAwareBrainIaaS iaas(nullptr, boot.bootstrapConfig, boot, {}, 0x99);
  CoroutineStack coro;
  bytell_hash_set<Machine *> machines;
  String failure = {}, metro = {};
  failure.assign("stale"_ctv);
  iaas.getMachines(&coro, metro, machines, failure);
  suite.expect(iaas.hasNoProvider() && !iaas.supportsAutoProvision() && machines.empty() && failure.empty(), "owned_inventory_is_complete_and_empty");
  iaas.spinMachines(&coro, MachineLifetime::ondemand, MachineConfig {}, 1, machines, failure);
  if (!failure.equals(prodigyNoProviderToBuyFrom)) std::fprintf(stderr, "owned_growth: %s\n", failure.c_str());
  suite.expect(machines.empty() && failure.equals(prodigyNoProviderToBuyFrom), "owned_growth_is_refused_by_name");
  for (int act = 0; act < 3; ++act)
  {
    uint32_t destroyed = 0;
    failure.clear();
    if (act == 0) iaas.hardRebootMachine(&coro, "i-1"_ctv, failure);
    if (act == 1) iaas.destroyMachine(&coro, "i-1"_ctv, failure);
    if (act == 2) iaas.destroyClusterMachines(&coro, "1"_ctv, destroyed, failure);
    if (failure.empty()) std::fprintf(stderr, "owned act %d did not fail\n", act);
    suite.expect(!failure.empty() && destroyed == 0, "owned_provider_acts_fail");
  }

  boot.runtimeEnvironment.kind = ProdigyEnvironmentKind::dev;
  RuntimeAwareBrainIaaS dev(nullptr, boot.bootstrapConfig, boot, {}, 0x99);
  suite.expect(!dev.hasNoProvider(), "other_environments_have_one");
  thisNeuron = previousNeuron;
}

static NeuronBGPPeerConfig makeBGPPeer(const String& peerAddress, const String& sourceAddress, uint16_t peerASN, const String& md5Password, uint8_t hopLimit)
{
  NeuronBGPPeerConfig peer = {};
  peer.peerASN = peerASN;
  (void)prodigyParseIPAddressText(peerAddress, peer.peerAddress);
  (void)prodigyParseIPAddressText(sourceAddress, peer.sourceAddress);
  peer.md5Password = md5Password;
  peer.hopLimit = hopLimit;
  return peer;
}

static void testGlobalIPv6DiscoveryUsesInterfaceAddress(TestSuite& suite)
{
  struct sockaddr_in6 linkLocal = {};
  linkLocal.sin6_family = AF_INET6;
  (void)inet_pton(AF_INET6, "fe80::1", &linkLocal.sin6_addr);
  struct sockaddr_in6 global = {};
  global.sin6_family = AF_INET6;
  (void)inet_pton(AF_INET6, "2001:19f0:5c00:456a:5400:6ff:fedd:d6c9", &global.sin6_addr);

  struct ifaddrs globalInterface = {};
  globalInterface.ifa_name = const_cast<char *>("enp1s0");
  globalInterface.ifa_addr = reinterpret_cast<struct sockaddr *>(&global);
  struct ifaddrs linkLocalInterface = {};
  linkLocalInterface.ifa_name = const_cast<char *>("enp1s0");
  linkLocalInterface.ifa_addr = reinterpret_cast<struct sockaddr *>(&linkLocal);
  linkLocalInterface.ifa_next = &globalInterface;

  IPAddress resolved = {};
  suite.expect(prodigyFindGlobalIPv6Address(&linkLocalInterface, "enp1s0"_ctv, resolved) &&
                   resolved.equals(IPAddress("2001:19f0:5c00:456a:5400:6ff:fedd:d6c9", true)),
               "global_ipv6_discovery_reads_ipv6_interface_address");
}

static void testPublicExportTracksSwitchboard(TestSuite& suite)
{
  DistributableExternalSubnet site, siteOrdinary, service, machineOnly, pinned, elastic;
  site.usage = ExternalSubnetUsage::interCluster;
  site.subnet = IPPrefix("2001:db8:1::", true, 48);
  siteOrdinary.subnet = site.subnet;
  service.subnet = IPPrefix("2001:db8:3::", true, 48);
  machineOnly.subnet = IPPrefix("2001:db8:4::", true, 48);
  machineOnly.ingressScope = RoutableIngressScope::singleMachine;
  machineOnly.machineUUID = 123;
  pinned.subnet = IPPrefix("2001:db8:5::", true, 48);
  pinned.routing = ExternalSubnetRouting::switchboardPinnedRoute;
  elastic.subnet = IPPrefix("2001:db8:6::", true, 48);
  elastic.kind = RoutablePrefixKind::elastic;
  Vector<DistributableExternalSubnet> registered = {site, siteOrdinary, service, machineOnly, pinned, elastic};
  NeuronBGPRuntime runtime;
  runtime.setPublicRoutableSubnets(registered);
  suite.expect(!runtime.selectsPublicPrefix(site.subnet) && !runtime.selectsPublicPrefix(service.subnet),
               "fleet_membership_alone_cannot_originate_public_prefixes");
  runtime.setOrdinaryPublicForwardingPrefixes({site.subnet, service.subnet, machineOnly.subnet, pinned.subnet, elastic.subnet});
  suite.expect(runtime.selectsPublicPrefix(service.subnet) && !runtime.selectsPublicPrefix(machineOnly.subnet) &&
               !runtime.selectsPublicPrefix(pinned.subnet) && !runtime.selectsPublicPrefix(elastic.subnet),
               "ordinary_router_only_exports_eligible_covered_fleet_prefixes");
  suite.expect(!runtime.selectsPublicPrefix(site.subnet), "inter_cluster_tagged_slice_is_never_exported");
  runtime.setPublicRoutableSubnets({siteOrdinary, service});
  suite.expect(runtime.selectsPublicPrefix(site.subnet) && runtime.selectsPublicPrefix(service.subnet),
               "untagged_ordinary_registration_is_exported_when_forwarding");
  runtime.setPublicRoutableSubnets(registered);
  suite.expect(!runtime.selectsPublicPrefix(site.subnet) && runtime.selectsPublicPrefix(service.subnet),
               "inter_cluster_tag_withholds_identical_ordinary_registration");
  runtime.setOrdinaryPublicForwardingPrefixes({site.subnet});
  suite.expect(!runtime.selectsPublicPrefix(service.subnet), "ordinary_forwarding_loss_withdraws_service");
  runtime.setOrdinaryPublicForwardingPrefixes({site.subnet, service.subnet});
  runtime.setPublicRoutableSubnets({});
  suite.expect(!runtime.selectsPublicPrefix(service.subnet), "registry_withdrawal_removes_live_export");
  runtime.resetPublicRoutablePrefixes();
  runtime.setPublicRoutableSubnets(registered);
  suite.expect(!runtime.selectsPublicPrefix(site.subnet) && !runtime.selectsPublicPrefix(service.subnet),
               "switchboard_reset_requires_fresh_forwarding_proof");
}

// A fleet 2001:db8:100::/40 in which this cluster has tag 3.
struct FleetFixture {
  IPPrefix slice = IPPrefix("2001:db8:103::", true, 48);
  IPPrefix shared6 = IPPrefix("2001:db8:100::", true, 48);
  IPPrefix shared4 = IPPrefix("198.41.0.0", false, 24);
  IPPrefix ordinary = IPPrefix("2001:db8:900::", true, 48);
  Vector<DistributableExternalSubnet> registered;
  NeuronBGPRuntime runtime;

  FleetFixture()
  {
    DistributableExternalSubnet service;
    service.subnet = ordinary;
    registered = {service, prodigyFleetSharedSubnet(shared6), prodigyFleetSharedSubnet(shared4)};
    NeuronBGPConfig config = {};
    config.enabled = true;
    config.ourBGPID = 1;
    config.nextHop4 = IPAddress("198.18.0.1", false);
    config.nextHop6 = IPAddress("2001:db8:ffff::1", true);
    runtime.configure(config);
    restore();
  }

  void restore(void)
  {
    runtime.setPublicRoutableSubnets(registered);
    runtime.setOrdinaryPublicForwardingPrefixes({ordinary, shared6, shared4});
  }

  ProdigyFleetRouting routing(bool decided, const Vector<IPPrefix>& shared) const
  {
    ProdigyFleetRouting routing = {};
    routing.tag = 3;
    routing.gateway = IPAddress("2001:db8:103:ffff::1", true);
    routing.sharedDecided = decided;
    routing.sharedPrefixes = shared;
    return routing;
  }

  bool announces(const IPPrefix& prefix) const { return runtime.selectsPublicPrefix(prefix); }
  bool announcesShared(void) const { return announces(shared6) && announces(shared4); }
  bool announcesNoShared(void) const { return !announces(shared6) && !announces(shared4); }
};

static void testFleetExportFollowsItsMaster(TestSuite& suite)
{
  FleetFixture fleet;
  const IPPrefix own("2001:db8:103:ffff:0:1::", true, 96);
  fleet.registered.push_back(prodigyFleetOwnSubnetEntry(own));
  fleet.runtime.setPublicRoutableSubnets(fleet.registered);
  fleet.runtime.setOrdinaryPublicForwardingPrefixes({fleet.ordinary, fleet.shared6, fleet.shared4, own});
  suite.expect(fleet.announces(fleet.ordinary) && fleet.announcesNoShared(), "fleet_shared_prefixes_wait_for_the_master");
  fleet.runtime.setFleetRouting(fleet.routing(false, {fleet.shared6}), false);
  suite.expect(fleet.announcesNoShared() && !fleet.announces(fleet.slice), "an_undecided_master_starts_nothing");
  fleet.runtime.setFleetRouting(fleet.routing(true, {fleet.shared6, fleet.shared4}), false);
  suite.expect(fleet.announcesShared() && !fleet.announces(fleet.slice), "the_slice_needs_a_working_gateway");
  fleet.runtime.setFleetRouting(fleet.routing(true, {fleet.shared6, fleet.shared4}), true);
  suite.expect(fleet.announcesShared() && fleet.announces(fleet.slice), "a_serving_cluster_announces_its_slice_and_the_shared_prefixes");
  suite.expect(fleet.announces(fleet.slice) && !fleet.announces(own), "own_entry_is_never_announced");
  fleet.runtime.setFleetRouting(fleet.routing(false, {}), true);
  suite.expect(fleet.announcesShared(), "an_undecided_master_changes_nothing");
  fleet.runtime.setOrdinaryPublicForwardingPrefixes({fleet.ordinary, fleet.shared4});
  suite.expect(!fleet.announces(fleet.shared6) && fleet.announces(fleet.shared4) && fleet.announces(fleet.slice),
               "a_shared_prefix_leaves_with_its_forwarding");
  fleet.runtime.setOrdinaryPublicForwardingPrefixes({fleet.ordinary, fleet.shared6, fleet.shared4});
  fleet.runtime.setFleetRouting(fleet.routing(true, {}), true);
  suite.expect(fleet.announcesNoShared() && fleet.announces(fleet.slice) && fleet.announces(fleet.ordinary),
               "a_cluster_that_steps_back_keeps_its_own_slice");
  fleet.runtime.setFleetRouting(fleet.routing(true, {fleet.shared6}), false);
  suite.expect(fleet.announces(fleet.shared6) && !fleet.announces(fleet.shared4) && !fleet.announces(fleet.slice),
               "the_slice_leaves_with_its_gateway");
  fleet.runtime.setFleetRouting({}, true);
  suite.expect(fleet.announcesNoShared() && !fleet.announces(fleet.slice) && fleet.announces(fleet.ordinary),
               "leaving_the_fleet_ends_what_belongs_to_it");
}

static void testFleetExportSurvivesANewMaster(TestSuite& suite)
{
  FleetFixture fleet;
  const auto serve = fleet.routing(true, {fleet.shared6, fleet.shared4});
  fleet.runtime.setFleetRouting(serve, true);
  fleet.runtime.resetPublicRoutablePrefixes();
  suite.expect(fleet.announcesShared() && fleet.announces(fleet.ordinary) && fleet.announces(fleet.slice) && fleet.runtime.holdsPublicPrefixes(),
               "a_new_masters_reset_withdraws_nothing");
  fleet.runtime.setPublicRoutableSubnets(fleet.registered);
  fleet.runtime.setOrdinaryPublicForwardingPrefixes({});
  suite.expect(fleet.announcesShared(), "a_held_prefix_waits_for_its_forwarding");
  fleet.runtime.setOrdinaryPublicForwardingPrefixes({fleet.ordinary, fleet.shared6, fleet.shared4});
  suite.expect(fleet.announcesShared() && !fleet.runtime.holdsPublicPrefixes(), "restored_prefixes_are_no_longer_held");
  fleet.runtime.setOrdinaryPublicForwardingPrefixes({fleet.ordinary});
  suite.expect(fleet.announcesNoShared(), "after_the_restore_forwarding_loss_withdraws_again");

  fleet.restore();
  fleet.runtime.resetPublicRoutablePrefixes();
  fleet.runtime.setFleetRouting(fleet.routing(true, {}), true);
  suite.expect(fleet.announcesNoShared() && fleet.announces(fleet.ordinary), "a_held_shared_prefix_obeys_the_new_master");
  fleet.runtime.setPublicRoutableSubnets({});
  suite.expect(!fleet.announces(fleet.ordinary), "a_prefix_the_new_master_lacks_is_not_held");

  fleet.restore();
  fleet.runtime.setFleetRouting(serve, true);
  fleet.runtime.resetPublicRoutablePrefixes();
  NeuronFleetAnnouncer announcer;
  suite.expect(announcer.active(&fleet.runtime), "a_fleet_machine_ticks");
  announcer.tick(&fleet.runtime, 1'000);
  announcer.tick(&fleet.runtime, 1'000 + NeuronFleetAnnouncer::holdMs - 1);
  suite.expect(fleet.announcesShared(), "a_new_master_has_time_to_restore");
  announcer.tick(&fleet.runtime, 1'000 + NeuronFleetAnnouncer::holdMs);
  suite.expect(fleet.announcesNoShared() && !fleet.announces(fleet.ordinary) && fleet.announces(fleet.slice),
               "a_master_that_restores_nothing_ends_the_hold");

  FleetFixture alone;
  alone.runtime.resetPublicRoutablePrefixes();
  suite.expect(!alone.announces(alone.ordinary) && !alone.runtime.holdsPublicPrefixes() && !announcer.active(&alone.runtime),
               "outside_a_fleet_a_reset_withdraws_at_once");
}

static void testFleetExportPrecedesARestart(TestSuite& suite)
{
  using Announcer = NeuronFleetAnnouncer;
  FleetFixture fleet;
  Announcer announcer;
  suite.expect(announcer.prepareRestart(&fleet.runtime, 1'000) == 0 && !announcer.active(&fleet.runtime) &&
                   announcer.prepareRestart(nullptr, 1'000) == 0,
               "a_restart_outside_a_fleet_waits_for_nothing");
  fleet.runtime.setFleetRouting(fleet.routing(true, {}), true);
  suite.expect(announcer.prepareRestart(&fleet.runtime, 1'000) == 0, "a_machine_that_announces_nothing_shared_restarts_at_once");
  announcer.restartCancelled(&fleet.runtime);

  const auto serve = fleet.routing(true, {fleet.shared6, fleet.shared4});
  fleet.runtime.setFleetRouting(serve, true);
  suite.expect(announcer.prepareRestart(&fleet.runtime, 10'000) == Announcer::withdrawMs && fleet.announcesNoShared() &&
                   fleet.announces(fleet.slice) && fleet.announces(fleet.ordinary),
               "a_restart_first_withdraws_only_the_shared_prefixes");
  fleet.runtime.setFleetRouting(serve, true);
  suite.expect(fleet.announcesNoShared(), "the_master_cannot_undo_a_restarts_withdrawal");
  suite.expect(announcer.prepareRestart(&fleet.runtime, 12'000) == 1'000 &&
                   announcer.prepareRestart(&fleet.runtime, 13'000) == 0,
               "a_restart_goes_on_once_routes_have_moved");
  announcer.restartCancelled(&fleet.runtime);
  suite.expect(fleet.announcesShared(), "a_refused_restart_announces_again");

  (void)announcer.prepareRestart(&fleet.runtime, 20'000);
  announcer.tick(&fleet.runtime, 20'000 + Announcer::restartLimitMs - 1);
  suite.expect(fleet.announcesNoShared(), "a_restart_has_time");
  announcer.tick(&fleet.runtime, 20'000 + Announcer::restartLimitMs);
  suite.expect(fleet.announcesShared(), "a_restart_that_never_comes_is_given_up");

  constexpr int64_t startMs = 1'000'000;
  announcer.updateStarted(&fleet.runtime, startMs);
  suite.expect(announcer.awaitsUpdate() && fleet.announcesNoShared(), "a_machine_update_withdraws_the_shared_prefixes");
  int64_t nowMs = startMs;
  for (; nowMs < startMs + 600'000; nowMs += 1'000)
  {
    announcer.updateRunning(nowMs);
    announcer.tick(&fleet.runtime, nowMs);
  }
  suite.expect(fleet.announcesNoShared(), "a_long_machine_update_stays_withdrawn");
  announcer.tick(&fleet.runtime, nowMs + Announcer::updateGraceMs);
  suite.expect(fleet.announcesShared() && !announcer.awaitsUpdate(), "an_update_that_restarts_nothing_announces_again");
  announcer.updateStarted(&fleet.runtime, startMs);
  for (nowMs = startMs; nowMs <= startMs + Announcer::updateLimitMs; nowMs += 10'000)
  {
    announcer.updateRunning(nowMs);
    announcer.tick(&fleet.runtime, nowMs);
  }
  suite.expect(fleet.announcesShared(), "a_hanging_update_cannot_withhold_a_machine_for_good");
}

static void testBGPUsesEachMachinesOwnAddresses(TestSuite& suite)
{
  const IPAddress router4("10.0.0.1", false), router6("fd00:10::1", true), own4("10.0.0.21", false), own6("fd00:10::21", true), moved4("10.0.0.99", false);
  NeuronBGPConfig shared = {};
  shared.enabled = true;
  NeuronBGPPeerConfig peer = {};
  peer.peerASN = 64'512;
  peer.peerAddress = router4;
  shared.peers.push_back(peer);
  peer.peerAddress = router6;
  shared.peers.push_back(peer);

  bool route4 = true, route6 = true;
  IPAddress current4 = own4;
  auto towards = [&](const IPAddress& to, IPAddress& address) {
    address = to.is6 ? own6 : current4;
    return to.is6 ? route6 : route4;
  };
  NeuronBGPConfig config = shared, previous = {};
  prodigyFillBGPOwnAddresses(config, previous, {}, towards);
  suite.expect(config.enabled && config.peers.size() == 2 && config.peers[0].sourceAddress.equals(own4) && config.peers[1].sourceAddress.equals(own6) &&
                   config.nextHop4.equals(own4) && config.nextHop6.equals(own6) && config.ourBGPID == own4.v4,
               "a_machine_fills_in_its_own_addresses");
  previous = config;

  route4 = false;
  config = shared;
  prodigyFillBGPOwnAddresses(config, previous, {}, towards);
  suite.expect(config == previous && !neuronBGPPlanReconfigure(previous, true, config).apply, "a_short_loss_of_the_route_ends_no_session");
  route4 = true;
  current4 = moved4;
  config = shared;
  prodigyFillBGPOwnAddresses(config, previous, own4, towards);
  const NeuronBGPReconfigurePlan plan = neuronBGPPlanReconfigure(previous, true, config);
  suite.expect(config.nextHop4.equals(moved4) && plan.removeCurrentPeers.size() == 1 && plan.addNextPeers.size() == 1 && plan.reannounce,
               "a_new_address_replaces_only_its_session");

  route4 = false;
  config = shared;
  prodigyFillBGPOwnAddresses(config, {}, {}, towards);
  suite.expect(config.enabled && config.peers.size() == 1 && config.nextHop4.isNull() && config.nextHop6.equals(own6) && config.ourBGPID != 0,
               "a_family_that_was_never_there_is_left_out");
  route6 = false;
  config = shared;
  prodigyFillBGPOwnAddresses(config, {}, {}, towards);
  suite.expect(!config.enabled && config.peers.empty(), "without_any_route_there_is_no_bgp_yet");

  route4 = route6 = true;
  NeuronBGPConfig fixed = shared;
  fixed.nextHop4 = IPAddress("10.0.0.7", false);
  fixed.peers[0].sourceAddress = IPAddress("10.0.0.8", false);
  fixed.peers[1].sourceAddress = IPAddress("fd00:10::8", true);
  config = fixed;
  prodigyFillBGPOwnAddresses(config, {}, own4, towards);
  suite.expect(config == fixed && !prodigyBGPUsesOwnAddresses(fixed), "a_complete_configuration_stays_as_it_is");
  fixed.peers[1].sourceAddress = {};
  config = fixed;
  prodigyFillBGPOwnAddresses(config, {}, own4, towards);
  suite.expect(config.peers[0].sourceAddress.equals(fixed.peers[0].sourceAddress) && config.nextHop4.equals(fixed.nextHop4) &&
                   config.peers[1].sourceAddress.equals(own6) && config.nextHop6.equals(own6),
               "what_is_given_is_kept");

  IPAddress loopback = {};
  suite.expect(prodigyAddressTowards(IPAddress("127.0.0.2", false), loopback) && loopback.equals(IPAddress("127.0.0.1", false)),
               "the_kernel_knows_the_address_towards_a_peer");
  ProdigyBootstrapConfig bootstrap = {};
  ProdigyPersistentBootState bootState = {};
  bootState.runtimeEnvironment.kind = ProdigyEnvironmentKind::dev;
  bootState.runtimeEnvironment.bgp.specified = true;
  bootState.runtimeEnvironment.bgp.config = shared;
  bootState.runtimeEnvironment.bgp.config.peers[0].peerAddress = IPAddress("127.0.0.2", false);
  RuntimeAwareNeuronIaaS neuron(nullptr, bootstrap, bootState, {});
  EthDevice eth;
  config = {};
  suite.expect(neuron.gatherBGPConfig(config, eth, own4) == NeuronBGPConfigurationRetry::followOwnAddresses && config.enabled &&
                   config.peers[0].sourceAddress.equals(loopback) && config.nextHop4.equals(loopback),
               "a_neuron_gathers_and_goes_on_following_them");
  bootState.runtimeEnvironment.kind = ProdigyEnvironmentKind::owned;
  RuntimeAwareNeuronIaaS withoutProvider(nullptr, bootstrap, bootState, {});
  config = {};
  suite.expect(withoutProvider.gatherBGPConfig(config, eth, own4) == NeuronBGPConfigurationRetry::followOwnAddresses && config.enabled &&
                   config.peers[0].sourceAddress.equals(loopback) && config.nextHop4.equals(loopback),
               "a_neuron_without_a_provider_gathers_the_same");
}

static void testFleetAnnouncingIsWhatAPeerWasTold(TestSuite& suite)
{
  FleetFixture fleet;
  ProdigyFleetAnnouncing announcing = {};
  NeuronFleetAnnouncer announcer;
  suite.expect(!announcer.report(&fleet.runtime, announcing), "a_master_that_sent_no_fleet_state_gets_no_report");
  announcer.routingReceived();
  fleet.runtime.setFleetRouting(fleet.routing(true, {fleet.shared6, fleet.shared4}), true);
  suite.expect(announcer.report(&fleet.runtime, announcing) && !announcing.slice && announcing.sharedPrefixes.empty(),
               "without_a_session_nothing_is_announced");
  suite.expect(!announcer.report(&fleet.runtime, announcing), "an_unchanged_report_is_not_repeated");
  announcer.controlLost();
  announcer.routingReceived();
  suite.expect(announcer.report(&fleet.runtime, announcing), "a_new_master_is_told_again");
  announcer.routingReceived();
  suite.expect(announcer.report(&fleet.runtime, announcing), "so_is_one_that_has_its_place_back");

  fleet.runtime.fleetAnnouncing(announcing, false, true);
  suite.expect(announcing.slice && announcing.sharedPrefixes.size() == 1 && announcing.sharedPrefixes[0].equals(fleet.shared6) && announcing.valid(),
               "an_ipv6_session_reports_only_ipv6_prefixes");
  fleet.runtime.fleetAnnouncing(announcing, true, true);
  suite.expect(announcing.slice && announcing.sharedPrefixes.size() == 2, "both_sessions_report_every_fleet_prefix");
  String serialized;
  ProdigyFleetAnnouncing decoded = {};
  BitseryEngine::serialize(serialized, announcing);
  suite.expect(serialized.size() <= prodigyFleetAnnouncingMaxBytes && BitseryEngine::deserializeSafe(serialized, decoded) && decoded == announcing,
               "a_report_survives_the_wire");
  decoded.sharedPrefixes[0].cidr = 0;
  suite.expect(!decoded.valid(), "a_report_of_every_address_is_refused");
}

static void testBGPPeerReconnectBackoffIsBounded(TestSuite& suite)
{
  suite.expect(BGPHub::reconnectDelayMs(0) == 1000, "bgp_reconnect_initial_delay");
  suite.expect(BGPHub::reconnectDelayMs(1) == 1000, "bgp_reconnect_first_failure_delay");
  suite.expect(BGPHub::reconnectDelayMs(2) == 2000, "bgp_reconnect_second_failure_backoff");
  suite.expect(BGPHub::reconnectDelayMs(7) == 64'000, "bgp_reconnect_backoff_cap");
  suite.expect(BGPHub::reconnectDelayMs(UINT32_MAX) == 64'000, "bgp_reconnect_large_failure_cap");
}

static void testBGPPeersReconnectIndependently(TestSuite& suite)
{
  constexpr int64_t startMs = 1'000'000;
  BGPPeer unreachable;
  BGPPeer dropped;
  unreachable.reconnectFailures = 6;
  BGPHub::scheduleReconnect(unreachable, startMs);
  BGPHub::scheduleReconnect(dropped, startMs + 5000);
  suite.expect(dropped.reconnectFailures == 1 && BGPHub::reconnectDue(dropped, startMs + 5999) == false &&
                   BGPHub::reconnectDue(dropped, startMs + 6000),
               "bgp_reconnect_dropped_peer_ignores_unreachable_peer_backoff");
  suite.expect(unreachable.reconnectFailures == 7 && BGPHub::reconnectDue(unreachable, startMs + 6000) == false &&
                   BGPHub::reconnectDue(unreachable, startMs + 63'999) == false &&
                   BGPHub::reconnectDue(unreachable, startMs + 64'000),
               "bgp_reconnect_unreachable_peer_keeps_its_own_backoff");
  // Its socket is still closing, or a connect is already in flight.
  dropped.awaitingReconnect = false;
  suite.expect(BGPHub::reconnectDue(dropped, startMs + 6000) == false,
               "bgp_reconnect_waits_for_the_close_completion");
}

class RecordingBGPHub {
public:

  uint32_t passwordBytes = 0;
  uint32_t hopLimit = 0;

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& sourceAddress)
  {
    (void)peerASN;
    (void)peerAddress;
    (void)sourceAddress;
    passwordBytes = 0;
    hopLimit = 0;
  }

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& sourceAddress, const String& md5Password)
  {
    addPeer(peerASN, peerAddress, sourceAddress);
    passwordBytes = uint32_t(md5Password.size());
  }

  void addPeer(uint16_t peerASN, const IPAddress& peerAddress, const IPAddress& sourceAddress, const String& md5Password, uint8_t limit)
  {
    addPeer(peerASN, peerAddress, sourceAddress, md5Password);
    hopLimit = limit;
  }
};

static void testBGPPeerHopLimitNeedsNoPassword(TestSuite& suite)
{
  NeuronBGPPeerConfig peer = {};
  peer.peerASN = 64'515;
  RecordingBGPHub hub;
  neuronBGPAddPeer(hub, peer);
  suite.expect(hub.passwordBytes == 0 && hub.hopLimit == 0, "bgp_peer_without_password_or_hop_limit");
  peer.hopLimit = 2;
  neuronBGPAddPeer(hub, peer);
  suite.expect(hub.passwordBytes == 0 && hub.hopLimit == 2, "bgp_peer_hop_limit_applies_without_password");
  peer.md5Password = "secret"_ctv;
  neuronBGPAddPeer(hub, peer);
  suite.expect(hub.passwordBytes == 6 && hub.hopLimit == 2, "bgp_peer_hop_limit_and_password");
  peer.hopLimit = 0;
  neuronBGPAddPeer(hub, peer);
  suite.expect(hub.passwordBytes == 6 && hub.hopLimit == 0, "bgp_peer_password_without_hop_limit");
}

int main(void)
{
  TestSuite suite = {};
  testBGPCoalescedUpdates(suite);
#ifdef __linux__
  testBGPReceiveFramingFailsClosed(suite);
#endif

  testRuntimeAwareInventoryUsesConfiguredProviderInsteadOfSharedNatBootstrapSnapshots(suite);
  testRuntimeWithoutProvider(suite);
  testGlobalIPv6DiscoveryUsesInterfaceAddress(suite);
  testBGPEndOfRibEncoding(suite);
  testBGPIPv6WithdrawalEncoding(suite);
  testBGPPeerReconnectBackoffIsBounded(suite);
  testBGPPeersReconnectIndependently(suite);
  testBGPPeerHopLimitNeedsNoPassword(suite);
  testPublicExportTracksSwitchboard(suite);
  testFleetExportFollowsItsMaster(suite);
  testFleetExportSurvivesANewMaster(suite);
  testFleetExportPrecedesARestart(suite);
  testBGPUsesEachMachinesOwnAddresses(suite);
  testFleetAnnouncingIsWhatAPeerWasTold(suite);

  prodigySetPrimaryNetworkDeviceOverride("lo");
  DevNeuronIaaS devNeuron;
  uint128_t uuid = 1;
  String metro;
  bool isBrain = false;
  EthDevice eth;
  IPAddress devPrivate4 = {};
  devNeuron.gatherSelfData(nullptr, uuid, metro, isBrain, eth, devPrivate4);
  suite.expect(eth.name == "lo"_ctv, "dev_neuron_uses_selected_network_device");
  suite.expect(eth.ifidx == if_nametoindex("lo"), "dev_neuron_resolves_selected_network_device_index");
  suite.expect(metro == "dev"_ctv, "dev_neuron_sets_metro");
  suite.expect(uuid == 0, "dev_neuron_defers_uuid_to_runtime_persistence");
  suite.expect(isBrain, "dev_neuron_preserves_dev_brain_default");
  prodigySetPrimaryNetworkDeviceOverride("");

  ProdigyRuntimeEnvironmentConfig overridden = {};
  overridden.bgp.specified = true;
  overridden.bgp.config.enabled = true;
  overridden.bgp.config.nextHop4 = IPAddress("10.0.0.1", false);
  overridden.bgp.config.nextHop6 = IPAddress("2001:db8::1", true);
  overridden.bgp.config.peers.push_back(makeBGPPeer("169.254.1.1"_ctv, "10.0.0.21"_ctv, 64'512, "peer-md5-v4"_ctv, 2));
  overridden.bgp.config.peers.push_back(makeBGPPeer("2001:19f0:ffff::1"_ctv, "2001:db8::21"_ctv, 64'512, "peer-md5-v6"_ctv, 3));
  IPAddress private4 = {};
  (void)prodigyParseIPAddressText("10.0.0.21"_ctv, private4);

  NeuronBGPConfig resolved = {};
  suite.expect(prodigyResolveRuntimeEnvironmentBGPOverride(overridden, private4, resolved), "runtime_env_bgp_override_applied");
  suite.expect(resolved.enabled, "runtime_env_bgp_override_enabled");
  suite.expect(resolved.ourBGPID == private4.v4, "runtime_env_bgp_override_derives_bgp_id_from_private4");
  suite.expect(resolved.nextHop4.equals(IPAddress("10.0.0.1", false)), "runtime_env_bgp_override_nextHop4");
  suite.expect(resolved.nextHop6.equals(IPAddress("2001:db8::1", true)), "runtime_env_bgp_override_nextHop6");
  suite.expect(resolved.peers.size() == 2, "runtime_env_bgp_override_peer_count");
  suite.expect(resolved.peers[0].hopLimit == 2, "runtime_env_bgp_override_peer_v4_hop_limit");
  suite.expect(resolved.peers[1].peerAddress.equals(IPAddress("2001:19f0:ffff::1", true)), "runtime_env_bgp_override_peer_v6_address");

  IPPrefix publicPrefix = {};
  publicPrefix.network = IPAddress("2602:fac0:1234::", true);
  publicPrefix.cidr = 48;
  IPPrefix machinePrefix = {};
  machinePrefix.network = IPAddress("fd72:1234:5678:9abc::", true);
  machinePrefix.cidr = 120;
  NeuronBGPPeerConfig internalPeer = makeBGPPeer("fd72::2"_ctv, "fd72::1"_ctv, 65'101, "internal-md5"_ctv, 1);
  internalPeer.scope = NeuronBGPPeerScope::internalMachine;
  NeuronBGPConfig separatedPeers = {};
  separatedPeers.peers.push_back(resolved.peers[0]);
  separatedPeers.peers.push_back(internalPeer);
  suite.expect(neuronBGPPeerMayReceivePrefix(NeuronBGPPeerScope::upstreamPublic, publicPrefix) &&
                   !neuronBGPPeerMayReceivePrefix(NeuronBGPPeerScope::upstreamPublic, machinePrefix) &&
                   neuronBGPPeerMayReceivePrefix(NeuronBGPPeerScope::internalMachine, machinePrefix) &&
                   !neuronBGPPeerMayReceivePrefix(NeuronBGPPeerScope::internalMachine, publicPrefix),
               "bgp_peer_scope_separates_public_and_machine_prefix_exports");
  suite.expect(neuronBGPHasInternalPeers(separatedPeers) && !neuronBGPHasInternalPeers(resolved),
               "bgp_internal_peer_presence_is_explicit_and_optional");

  ProdigyRuntimeEnvironmentConfig explicitDisabled = {};
  explicitDisabled.bgp.specified = true;
  resolved = {};
  suite.expect(prodigyResolveRuntimeEnvironmentBGPOverride(explicitDisabled, private4, resolved), "runtime_env_bgp_disabled_override_applied");
  suite.expect(resolved.enabled == false, "runtime_env_bgp_override_disabled");
  suite.expect(resolved.peers.empty(), "runtime_env_bgp_override_disabled_no_peers");

  ProdigyRuntimeEnvironmentConfig fallback = {};
  resolved = {};
  suite.expect(prodigyResolveRuntimeEnvironmentBGPOverride(fallback, private4, resolved) == false, "runtime_env_bgp_fallback_not_overridden");
  suite.expect(resolved.configured() == false, "runtime_env_bgp_falls_back_to_empty_without_override");

  NeuronBGPConfig vultrCloud = {};
  IPAddress vultrPublic4("149.28.50.10", false);
  IPAddress vultrPublic6("2001:19f0:5c00:456a:5400:6ff:fedd:d6c9", true);
  suite.expect(vultrBuildBGPConfig(
                   false, 35'870, "test-md5"_ctv, vultrPublic4.v4, vultrPublic6, vultrCloud) ==
                   NeuronBGPConfigurationRetry::none &&
                   vultrCloud.enabled,
               "vultr_cloud_bgp_config_accepts_customer_asn_and_global_ipv6");
  suite.expect(vultrCloud.enabled && vultrCloud.community == 0 &&
                   vultrCloud.nextHop4.equals(vultrPublic4) &&
                   vultrCloud.nextHop6.equals(vultrPublic6),
               "vultr_cloud_bgp_config_uses_verified_dual_stack_next_hops");
  suite.expect(vultrCloud.peers.size() == 2,
               "vultr_cloud_bgp_config_has_one_peer_per_address_family");
  suite.expect(vultrCloud.peers[0].peerASN == 64'515 &&
                   vultrCloud.peers[0].peerAddress.equals(IPAddress("169.254.169.254", false)) &&
                   vultrCloud.peers[0].sourceAddress.equals(vultrPublic4) &&
                   vultrCloud.peers[0].hopLimit == 2 &&
                   vultrCloud.peers[0].scope == NeuronBGPPeerScope::upstreamPublic &&
                   vultrCloud.peers[0].md5Password == "test-md5"_ctv,
               "vultr_cloud_bgp_config_uses_documented_ipv4_peer");
  suite.expect(vultrCloud.peers[1].peerASN == 64'515 &&
                   vultrCloud.peers[1].peerAddress.equals(IPAddress("2001:19f0:ffff::1", true)) &&
                   vultrCloud.peers[1].sourceAddress.equals(vultrPublic6) &&
                   vultrCloud.peers[1].hopLimit == 2 &&
                   vultrCloud.peers[1].scope == NeuronBGPPeerScope::upstreamPublic &&
                   vultrCloud.peers[1].md5Password == "test-md5"_ctv,
               "vultr_cloud_bgp_config_retains_documented_ipv6_peer");

  NeuronBGPConfig vultrMetal = {};
  suite.expect(vultrBuildBGPConfig(
                   true, 35'870, "test-md5"_ctv, vultrPublic4.v4, vultrPublic6, vultrMetal) ==
                       NeuronBGPConfigurationRetry::none &&
                   vultrMetal.enabled && vultrMetal.peers.size() == 2 &&
                   vultrMetal.nextHop4.equals(vultrPublic4) && vultrMetal.nextHop6.equals(vultrPublic6),
               "vultr_bare_metal_bgp_config_has_one_peer_per_address_family");
  suite.expect(vultrMetal.peers.size() == 2 && vultrMetal.peers[0].peerASN == 20'473 &&
                   vultrMetal.peers[0].peerAddress.equals(IPAddress("169.254.1.1", false)) &&
                   vultrMetal.peers[0].sourceAddress.equals(vultrPublic4) &&
                   vultrMetal.peers[0].hopLimit == 2 &&
                   vultrMetal.peers[0].md5Password == "test-md5"_ctv,
               "vultr_bare_metal_bgp_config_uses_documented_ipv4_peer");
  suite.expect(vultrMetal.peers.size() == 2 && vultrMetal.peers[1].peerASN == 20'473 &&
                   vultrMetal.peers[1].peerAddress.equals(IPAddress("2001:19f0:ffff::1", true)) &&
                   vultrMetal.peers[1].sourceAddress.equals(vultrPublic6) &&
                   vultrMetal.peers[1].hopLimit == 2 &&
                   vultrMetal.peers[1].md5Password == "test-md5"_ctv,
               "vultr_bare_metal_bgp_config_uses_documented_ipv6_peer");
  {
    char vendorPath[] = "/tmp/prodigy-vultr-vendor-XXXXXX";
    const int vendorFD = ::mkstemp(vendorPath);
    auto isBareMetal = [&](const char *vendor) -> bool {
      std::ofstream(vendorPath, std::ios::trunc) << vendor;
      return vultrHostIsBareMetal(vendorPath);
    };
    suite.expect(vendorFD >= 0 && isBareMetal("Vultr\n") == false,
                 "vultr_cloud_server_is_recognized_by_its_manufacturer");
    suite.expect(vendorFD >= 0 && isBareMetal("Supermicro\n") && isBareMetal("Dell Inc.\n"),
                 "vultr_bare_metal_is_recognized_by_another_manufacturer");
    suite.expect(vendorFD >= 0 && isBareMetal("\n") == false,
                 "vultr_unnamed_manufacturer_keeps_cloud_server_peers");
    if (vendorFD >= 0)
    {
      ::close(vendorFD);
      ::unlink(vendorPath);
    }
    suite.expect(vultrHostIsBareMetal(vendorPath) == false,
                 "vultr_unreadable_manufacturer_keeps_cloud_server_peers");
  }

  NeuronBGPConfig rejectedVultr = {};
  suite.expect(vultrBuildBGPConfig(
                   false, 64'512, "test-md5"_ctv, private4.v4, vultrPublic6, rejectedVultr) ==
                   NeuronBGPConfigurationRetry::none &&
                   rejectedVultr.configured() == false,
               "vultr_cloud_bgp_config_rejects_unsupported_customer_asn");
  suite.expect(vultrBuildBGPConfig(
                   false, 35'870, String {}, private4.v4, IPAddress {}, rejectedVultr) ==
                   NeuronBGPConfigurationRetry::none &&
                   rejectedVultr.configured() == false,
               "vultr_cloud_bgp_config_does_not_retry_permanent_account_input_failure");
  suite.expect(vultrBuildBGPConfig(
                   false, 35'870, "test-md5"_ctv, 0, vultrPublic6, rejectedVultr) ==
                   NeuronBGPConfigurationRetry::none &&
                   rejectedVultr.configured() == false,
               "vultr_cloud_bgp_config_rejects_missing_public_ipv4_source");
  suite.expect(vultrBuildBGPConfig(
                   false, 35'870, "test-md5"_ctv, private4.v4, vultrPublic6, rejectedVultr) ==
                   NeuronBGPConfigurationRetry::none &&
                   rejectedVultr.configured() == false,
               "vultr_cloud_bgp_config_rejects_private_ipv4_source");
  suite.expect(vultrBuildBGPConfig(
                   false, 35'870, "test-md5"_ctv, vultrPublic4.v4, IPAddress {}, rejectedVultr) ==
                   NeuronBGPConfigurationRetry::waitForPublicIPv6 &&
                   rejectedVultr.configured() == false,
               "vultr_cloud_bgp_config_reports_public_ipv6_pending");
  IPAddress vultrULA("fdf8:d94c:1::1", true);
  suite.expect(vultrBuildBGPConfig(
                   false, 35'870, "test-md5"_ctv, vultrPublic4.v4, vultrULA, rejectedVultr) ==
                   NeuronBGPConfigurationRetry::waitForPublicIPv6 &&
                   rejectedVultr.configured() == false,
               "vultr_cloud_bgp_config_rejects_ula_and_preserves_public_ipv6_retry");

  suite.expect(prodigyBGPIPv6ReadinessRetryEligible(
                   true, rejectedVultr,
                   NeuronBGPConfigurationRetry::waitForPublicIPv6, 0),
               "bgp_ipv6_readiness_retry_arms_for_provider_reported_address_pending");
  suite.expect(prodigyBGPIPv6ReadinessRetryDelayMs(0) == 1'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(1) == 2'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(2) == 4'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(3) == 8'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(4) == 16'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(5) == 32'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(6) == 60'000 &&
                   prodigyBGPIPv6ReadinessRetryDelayMs(
                       prodigyBGPIPv6ReadinessRetryMaximumAttempts - 1) == 60'000,
               "bgp_ipv6_readiness_retry_backoff_caps_at_one_minute");
  uint32_t bgpIPv6ReadinessRetryTotalDelayMs = 0;
  for (uint32_t attempt = 0;
       attempt < prodigyBGPIPv6ReadinessRetryMaximumAttempts; attempt += 1)
  {
    bgpIPv6ReadinessRetryTotalDelayMs += prodigyBGPIPv6ReadinessRetryDelayMs(attempt);
  }
  suite.expect(bgpIPv6ReadinessRetryTotalDelayMs == 603'000,
               "bgp_ipv6_readiness_retry_covers_ten_minute_provider_window");
  suite.expect(prodigyBGPIPv6ReadinessRetryEligible(
                   true, rejectedVultr,
                   NeuronBGPConfigurationRetry::waitForPublicIPv6,
                   prodigyBGPIPv6ReadinessRetryMaximumAttempts) == false &&
                   prodigyBGPIPv6ReadinessRetryEligible(
                       false, rejectedVultr,
                       NeuronBGPConfigurationRetry::waitForPublicIPv6, 0) == false &&
                   prodigyBGPIPv6ReadinessRetryEligible(
                       true, vultrCloud,
                       NeuronBGPConfigurationRetry::none, 0) == false,
               "bgp_ipv6_readiness_retry_rejects_exhausted_unready_and_enabled_configs");

  {
    FakeVultrBGPHttp http = {};
    VultrNeuronIaaS vultr = {};
    ProdigyProviderServices services = {};
    services.http = http.submission();
    vultr.configureProviderServices(services);
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::vultr;
    runtime.providerCredentialMaterial = "test-token"_ctv;
    vultr.configureRuntimeEnvironment(runtime);

    VultrBGPRefreshProbe probe(vultr);
    probe.refresh();
    const String *authorization = findHeader(http.request, "Authorization"_ctv);
    suite.expect(probe.complete == false &&
                     http.request.method == MultiCurlClient::Method::get &&
                     http.request.url == "https://api.vultr.com/v2/account/bgp"_ctv,
                 "vultr_bgp_refresh_suspends_on_exact_account_request");
    suite.expect(authorization != nullptr && *authorization == "Bearer test-token"_ctv &&
                     http.request.originPolicy.requiredHost == "api.vultr.com"_ctv,
                 "vultr_bgp_refresh_owns_scoped_authorization");
    http.complete(R"json({"enabled":true,"asn":35870,"password":"test-md5"})json"_ctv);
    suite.expect(probe.complete && probe.ready,
                 "vultr_bgp_refresh_accepts_enabled_customer_account");
  }

  {
    FakeVultrBGPHttp http = {};
    VultrNeuronIaaS vultr = {};
    ProdigyProviderServices services = {};
    services.http = http.submission();
    vultr.configureProviderServices(services);
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::vultr;
    runtime.providerCredentialMaterial = "test-token"_ctv;
    vultr.configureRuntimeEnvironment(runtime);

    VultrBGPRefreshProbe probe(vultr);
    // One line for every change of the account's state, none for a repeat.
    std::fflush(stderr);
    const int savedStderr = ::dup(STDERR_FILENO);
    std::FILE *log = std::tmpfile();
    ::dup2(::fileno(log), STDERR_FILENO);
    for (const char *answer : {"no json", "no json", "{}", "{}", "no json"})
    {
      VultrBGPRefreshProbe failing(vultr);
      failing.refresh();
      http.complete(String(answer));
    }
    std::fflush(stderr);
    ::dup2(savedStderr, STDERR_FILENO);
    ::close(savedStderr);
    char written[4096];
    const ssize_t size = ::pread(::fileno(log), written, sizeof(written), 0);
    std::fclose(log);
    suite.expect(size > 0 && std::count(written, written + size, '\n') == 3,
                 "vultr_bgp_refresh_logs_each_account_state_once");

    probe.refresh();
    http.complete(R"json({"enabled":true,"asn":35870})json"_ctv);
    suite.expect(probe.complete && probe.ready == false,
                 "vultr_bgp_refresh_rejects_missing_password");
  }

#ifdef __linux__
  {
    BGPPeer peer = {};
    peer.is6 = true;
    peer.setIPVersion(AF_INET6);
    peer.setHopLimit(2);
    int hopLimit = 0;
    socklen_t hopLimitSize = sizeof(hopLimit);
    suite.expect(getsockopt(peer.fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
                            &hopLimit, &hopLimitSize) == 0 && hopLimit == 2,
                 "bgp_first_socket_applies_provider_hop_limit");
  }
#endif

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
