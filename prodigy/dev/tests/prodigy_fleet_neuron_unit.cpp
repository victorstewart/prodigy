// What a Neuron does with the fleet routing its Brain gives it: the rows the
// eBPF programs route by, the wrapper keys of each hour, the grants of
// pairings with other clusters and the fleet link address. The programs are
// loaded, never attached, and lo is never touched.

#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>

#include <bpf/libbpf.h>
#include <ebpf/common/structs.h>

#include <prodigy/neuron/neuron.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <switchboard/common/fleet.route.h>

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>

// A friend of Switchboard: gives it a loaded program that was never attached.
class SwitchboardRingTestAccess {
public:

  static void setBoundaryRouter(Switchboard& board, BPFProgram *program)
  {
    board.bpf_router = program;
  }
};

namespace {

constexpr uint8_t localTag = 1, otherTag = 2;
constexpr int64_t hourMs = int64_t(prodigyFleetWrapEpochMs);
constexpr uint16_t servicePort = 43000;
constexpr uint64_t service = 0x7182;

int failures = 0;

void expect(bool condition, const char *name)
{
  std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
  if (!condition) failures += 1;
}

// The machine's route to every gateway, in place of the kernel's.
bool pathKnown = true;
ProdigyFleetPath machinePath = {};

bool fakePath(const IPAddress&, ProdigyFleetPath& path)
{
  path = pathKnown ? machinePath : ProdigyFleetPath {};
  return pathKnown;
}

uint128_t address(const char *text)
{
  uint128_t value = 0;
  if (inet_pton(AF_INET6, text, &value) != 1) std::abort();
  return value;
}

template <typename Key, typename Value>
bool lookup(BPFProgram& program, StringType auto&& map, const Key& key, Value& value)
{
  bool found = false;
  program.openMap(map, [&](int fd) { found = fd >= 0 && bpf_map_lookup_elem(fd, &key, &value) == 0; });
  return found;
}

template <typename Key, typename Value>
void update(BPFProgram& program, StringType auto&& map, const Key& key, const Value& value)
{
  // A map that allocates as it grows answers ENOMEM until the kernel has refilled its small reserve.
  bool written = false;
  for (int attempt = 0; !written && attempt < 50; ++attempt)
  {
    if (attempt > 0) ::usleep(2'000);
    program.openMap(map, [&](int fd) { written = fd >= 0 && bpf_map_update_elem(fd, &key, &value, BPF_ANY) == 0; });
    if (!written && errno != ENOMEM) break;
  }
  if (!written) expect(false, "write_a_map");
}

bool holdsGrant(BPFProgram& program, const flow_key& grant, uint64_t *expiry = nullptr)
{
  container_tcp_authorization held = {};
  const bool found = lookup(program, "ct_tcp_grants"_ctv, grant, held);
  if (expiry) *expiry = held.authorizationExpiresAtNs;
  return found;
}

bool standing(BPFProgram& program, const flow_key& grant)
{
  uint64_t expiry = 0;
  return holdsGrant(program, grant, &expiry) && expiry == CONTAINER_TCP_GRANT_STANDING;
}

// A provider without BGP: this unit looks at what the Neuron installs.
class FleetTestProvider final : public NeuronIaaS {
public:

  void gatherSelfData(CoroutineStack *, uint128_t&, String&, bool&, EthDevice&, IPAddress&) override
  {}
};

class FleetTestNeuron final : public Neuron {
  FleetTestProvider provider;

public:

  std::map<std::string, bool> lo; // /128s held on lo
  bool loRefuses = false;
  uint32_t endpointMarks = 0;

  using Neuron::fleetDatapath;
  using Neuron::syncFleetRouting;

  FleetTestNeuron()
  {
    iaas = &provider;
    lcsubnet6.dpfx = localTag;
    lcsubnet6.mpfx[2] = 1;
    fleetDatapath.readPath = fakePath;
  }

  static std::string text(const IPPrefix& prefix)
  {
    char buffer[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, prefix.network.v6, buffer, sizeof(buffer));
    return std::string(buffer) + "/" + std::to_string(prefix.cidr);
  }

  bool installManagementEndpointLoopbackAddress(const IPPrefix& prefix, uint8_t mark) override
  {
    if (loRefuses) return false;
    endpointMarks += mark != 0;
    lo[text(prefix)] = true;
    return true;
  }

  bool deleteManagementEndpointLoopbackAddress(const IPPrefix& prefix) override
  {
    if (loRefuses) return false;
    return lo.erase(text(prefix)) == 1;
  }

  bool managementEndpointLoopbackAddressPresent(const IPPrefix& prefix) override
  {
    return lo.contains(text(prefix));
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    (void)coro;
    (void)deploymentID;
  }

  void usePrograms(BPFProgram *ingress, BPFProgram *balancer)
  {
    tcx_ingress_program = ingress;
    if (balancer != nullptr || switchboard) SwitchboardRingTestAccess::setBoundaryRouter(*ensureSwitchboard(), balancer);
  }

  void stopUsingPrograms(void)
  {
    usePrograms(nullptr, nullptr);
    switchboard.reset();
  }

  void hold(Container& container)
  {
    containers.insert_or_assign(container.plan.uuid, &container);
  }

  void release(Container& container)
  {
    containers.erase(container.plan.uuid);
  }

  // Exactly as a frame from the Brain: validated, then handled.
  bool fromBrain(ProdigyFleetRouting routing)
  {
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, routing);
    Message::construct(frame, NeuronTopic::fleetRouting, serialized);
    Message *message = reinterpret_cast<Message *>(frame.data());
    if (!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal())) return false;
    neuronHandler(message);
    return true;
  }
};

// Generations confirmed to the Brain, oldest first, as its validation sees them.
Vector<uint64_t> takeConfirmations(NeuronBrainControlStream& brain)
{
  Vector<uint64_t> generations;
  uint8_t *at = brain.wBuffer.data(), *end = at + brain.wBuffer.size();
  while (at < end)
  {
    Message *message = reinterpret_cast<Message *>(at);
    if (NeuronTopic(message->topic) == NeuronTopic::fleetRouting &&
        ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()))
    {
      uint64_t generation = 0;
      std::memcpy(&generation, message->args, sizeof(generation));
      generations.push_back(generation);
    }
    at += message->size;
  }
  brain.wBuffer.clear();
  return generations;
}

ProdigyFleetRouting makeRouting(uint64_t generation)
{
  ProdigyFleetRouting routing = {};
  routing.generation = generation;
  routing.tag = localTag;
  routing.gateway = IPAddress("2602:fac0:1:ffff::1", true);
  for (uint8_t tag : {otherTag, uint8_t(3)})
  {
    ProdigyFleetRoute route = {};
    route.tag = tag;
    route.gateway = IPAddress(tag == otherTag ? "2602:fac0:2:ffff::1" : "2602:fac0:3:ffff::1", true);
    route.innerMTU = 1444;
    route.sendSecret.fill(uint8_t(0x10 + tag));
    route.receiveSecret.fill(uint8_t(0x20 + tag));
    routing.routes.push_back(route);
  }
  return routing;
}

// The key a program would use at that moment, compared with the key both
// clusters derive from the secret.
template <typename Row>
bool keyAt(const Row& row, const std::array<uint8_t, 32>& secret, int64_t unixMs)
{
  const uint32_t epoch = switchboardFleetEpochAt(uint64_t(unixMs) * 1'000'000ull);
  if (epoch - row.first_epoch >= SWITCHBOARD_FLEET_KEY_EPOCHS) return false;
  std::array<uint8_t, SWITCHBOARD_FLEET_WRAP_KEY_BYTES> key = {};
  return prodigyFleetWrapKey(secret, epoch, key) && std::memcmp(row.keys[epoch - row.first_epoch], key.data(), key.size()) == 0;
}

void testKeysFollowTheClock(void)
{
  ProdigyFleetDatapath datapath;
  datapath.readPath = fakePath;
  const ProdigyFleetRouting routing = makeRouting(1);
  const ProdigyFleetRoute& route = routing.routes[0];
  int64_t now = 495'000 * hourMs + 1234;
  expect(datapath.adopt(routing, localTag), "routing_is_adopted");
  expect(datapath.sendRows().empty() && datapath.receiveRows().empty(), "no_row_before_its_keys_exist");
  datapath.refresh(now);
  auto sends = [&](int64_t at) { return keyAt(datapath.sendRows()[0].second, route.sendSecret, at); };
  auto receives = [&](int64_t at) { return keyAt(datapath.receiveRows()[0].second, route.receiveSecret, at); };
  expect(datapath.sendRows().size() == 2 && datapath.receiveRows().size() == 2, "every_other_cluster_has_both_rows");
  expect(sends(now) && receives(now) && receives(now - hourMs) && receives(now + hourMs), "keys_of_this_hour_and_both_neighbours");
  expect(sends(now + 2 * 24 * hourMs) && receives(now + 2 * 24 * hourMs + hourMs), "keys_last_two_days_without_a_brain_or_a_neuron");

  const uint32_t first = datapath.sendRows()[0].second.first_epoch;
  datapath.refresh(now + hourMs);
  expect(datapath.sendRows()[0].second.first_epoch == first, "keys_are_not_derived_again_each_hour");
  now += 30 * hourMs;
  datapath.refresh(now);
  expect(datapath.sendRows()[0].second.first_epoch > first && sends(now) && receives(now - hourMs) && receives(now + hourMs),
         "keys_are_replaced_after_a_day");
  now -= 300 * hourMs;
  datapath.refresh(now);
  expect(sends(now) && receives(now - hourMs) && receives(now + hourMs), "keys_follow_a_clock_that_was_set_back");

  ProdigyFleetRouting rotated = routing;
  rotated.routes[0].sendSecret.fill(0x77);
  expect(datapath.adopt(rotated, localTag), "new_secret_is_adopted");
  datapath.refresh(now);
  expect(keyAt(datapath.sendRows()[0].second, rotated.routes[0].sendSecret, now) && receives(now), "a_new_secret_replaces_the_keys");
}

void testPathFollowsTheMachine(void)
{
  ProdigyFleetDatapath datapath;
  datapath.readPath = fakePath;
  const int64_t now = 495'000 * hourMs;
  pathKnown = false;
  expect(datapath.adopt(makeRouting(1), localTag), "routing_is_adopted_without_a_path");
  datapath.refresh(now);
  expect(datapath.sendRows().empty() && datapath.unreachable() == 2 && datapath.receiveRows().size() == 2,
         "a_machine_without_a_global_address_still_receives");
  pathKnown = true;
  datapath.refresh(now);
  expect(datapath.sendRows().size() == 2 && datapath.unreachable() == 0 &&
             std::memcmp(datapath.sendRows()[0].second.source6, machinePath.source.data(), 16) == 0 &&
             datapath.sendRows()[0].second.egress_ifindex == machinePath.ifindex && datapath.sendRows()[0].second.inner_mtu == 1444,
         "a_path_that_appears_is_used");
  machinePath.mtu = 1400;
  datapath.refresh(now);
  expect(datapath.sendRows()[0].second.inner_mtu == 1344, "a_smaller_device_lowers_the_largest_packet");
  machinePath.mtu = 9000;
  datapath.refresh(now);
  expect(datapath.sendRows()[0].second.inner_mtu == 1444, "a_jumbo_device_does_not_raise_it");
  pathKnown = false;
  datapath.refresh(now);
  expect(datapath.sendRows().size() == 2, "a_path_that_cannot_be_read_now_stays_in_use");
  pathKnown = true;
}

void testRoutingIsChecked(void)
{
  auto refused = [](auto&& change) {
    ProdigyFleetRouting routing = makeRouting(1);
    change(routing);
    return !ProdigyFleetDatapath::routingValid(routing, localTag);
  };
  expect(!refused([](auto&) {}), "a_whole_routing_is_valid");
  expect(refused([](auto& routing) { routing.tag = 9; }), "another_clusters_routing_is_refused");
  expect(refused([](auto& routing) { routing.gateway = {}; }), "a_routing_without_a_gateway_is_refused");
  expect(refused([](auto& routing) { routing.routes[0].tag = localTag; }), "a_route_to_this_cluster_is_refused");
  expect(refused([](auto& routing) { std::swap(routing.routes[0], routing.routes[1]); }), "unordered_routes_are_refused");
  expect(refused([](auto& routing) { routing.routes[1].tag = otherTag; }), "a_repeated_tag_is_refused");
  expect(refused([](auto& routing) { routing.routes[0].sendSecret = {}; }), "a_missing_secret_is_refused");
  expect(refused([](auto& routing) { routing.routes[0].innerMTU = 1200; }), "a_size_below_ipv6s_minimum_is_refused");
  expect(refused([](auto& routing) { routing.tag = 0; }), "a_cleared_routing_with_routes_is_refused");

  uint64_t zero = 0;
  String frame = {};
  Message::construct(frame, NeuronTopic::fleetRouting, zero);
  Message *message = reinterpret_cast<Message *>(frame.data());
  expect(!ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
         "a_confirmation_of_nothing_is_refused");
}

// Switchboard and the Neuron queue their work on the ring; no test waits for it.
class ScopedRing {
  RingDispatcher dispatcher {false};

public:

  ScopedRing()
  {
    RingDispatcher::dispatcher = &dispatcher;
    Ring::interfacer = &dispatcher;
    Ring::lifecycler = &dispatcher;
    Ring::createRing(64, 128, 8, 2, -1, -1, 8);
  }

  ~ScopedRing()
  {
    Ring::shutdownForExec();
    Ring::interfacer = nullptr;
    Ring::lifecycler = nullptr;
    RingDispatcher::dispatcher = nullptr;
  }
};

// Everything below goes through the Neuron and its loaded programs.
void testNeuron(void)
{
  String directory(PRODIGY_TEST_BINARY_DIR);
  auto load = [&](BPFProgram& program, const char *file, auto&& name) {
    String path = directory;
    path.append("/"_ctv);
    path.append(file);
    const bool loaded = program.load(path, name);
    expect(loaded, file);
    return loaded;
  };
  BPFProgram hostIngress = {}, balancer = {}, egress = {}, ingress = {}, restartedIngress = {};
  if (!load(hostIngress, "host.ingress.router.ebpf.o", "host_ingress"_ctv) || !load(balancer, "balancer.ebpf.o", "bal_ingress"_ctv) ||
      !load(egress, "container.egress.router.declared.ebpf.o", "ct_egress"_ctv) ||
      !load(ingress, "container.ingress.router.declared.ebpf.o", "ct_ingress"_ctv)) return;

  auto owned = std::make_unique<FleetTestNeuron>();
  FleetTestNeuron& neuron = *owned;
  NeuronBase *previous = thisNeuron;
  thisNeuron = &neuron;
  neuron.usePrograms(&hostIngress, &balancer);
  auto stream = std::make_unique<NeuronBrainControlStream>();
  stream->isFixedFile = false;
  stream->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  stream->connected = true;
  stream->pendingSend = true;
  neuron.brain = stream.get();

  auto ownedContainer = std::make_unique<Container>();
  Container& container = *ownedContainer;
  container.plan.uuid = 41;
  container.plan.fragment = 1;
  container.plan.networkAccess = ContainerNetworkAccess::declaredOnly;
  container.peer_program = &egress;
  container.primary_program = &ingress;
  neuron.hold(container);

  const uint32_t other = otherTag, third = 3, zero = 0;
  switchboard_fleet_send sending = {};
  switchboard_fleet_receive receiving = {};
  switchboard_fleet_config config = {};
  const uint128_t remote = address("fdf8:d94c:7c33:e26e:ca4b:f502:0:c01"), remoteToo = address("fdf8:d94c:7c33:e26e:ca4b:f502:0:c02");
  const uint128_t near = address("fdf8:d94c:7c33:e26e:ca4b:f501:0:b01");

  // A Neuron that just restarted knows nothing: what its predecessor wrote stays.
  switchboard_fleet_send retained = {};
  retained.first_epoch = uint32_t(prodigyFleetWrapEpoch(Time::now<TimeResolution::ms>())) - 1;
  update(egress, "flt_send"_ctv, other, retained);
  update(hostIngress, "flt_send"_ctv, other, retained);
  expect(!neuron.syncFleetRouting() && !container.syncFleetRoutes() && lookup(egress, "flt_send"_ctv, other, sending) &&
             lookup(hostIngress, "flt_send"_ctv, other, sending),
         "rows_survive_a_neuron_that_has_heard_no_brain");
  expect(container.pairingForwardingReady(remote), "a_retained_row_carries_a_new_pairing");
  retained.first_epoch -= 500;
  update(egress, "flt_send"_ctv, other, retained);
  expect(!container.pairingForwardingReady(remote), "a_row_without_a_key_for_this_hour_carries_nothing");

  // Routing arrives.
  const uint32_t gone = 9;
  update(hostIngress, "flt_recv"_ctv, gone, receiving);
  ProdigyFleetRouting routing = makeRouting(7);
  expect(neuron.fromBrain(routing), "routing_frame_is_accepted");
  const int64_t now = Time::now<TimeResolution::ms>();
  expect(lookup(hostIngress, "flt_config"_ctv, zero, config) && config.tag == localTag && !std::memcmp(config.gateway6, routing.gateway.v6, 16) &&
             lookup(balancer, "flt_config"_ctv, zero, config) && config.tag == localTag, "both_receiving_programs_know_the_gateway");
  expect(lookup(hostIngress, "flt_recv"_ctv, other, receiving) && keyAt(receiving, routing.routes[0].receiveSecret, now) &&
             lookup(balancer, "flt_recv"_ctv, third, receiving) && keyAt(receiving, routing.routes[1].receiveSecret, now),
         "both_receiving_programs_hold_the_keys");
  expect(!lookup(hostIngress, "flt_recv"_ctv, gone, receiving), "a_cluster_that_left_is_forgotten");
  expect(lookup(hostIngress, "flt_send"_ctv, other, sending) && keyAt(sending, routing.routes[0].sendSecret, now) &&
             lookup(egress, "flt_send"_ctv, other, sending) && keyAt(sending, routing.routes[0].sendSecret, now) &&
             !std::memcmp(sending.gateway6, routing.routes[0].gateway.v6, 16) && !std::memcmp(sending.source6, machinePath.source.data(), 16),
         "both_sending_programs_hold_the_route");
  Vector<uint64_t> confirmed = takeConfirmations(*stream);
  expect(confirmed.size() == 1 && confirmed[0] == 7, "the_brain_hears_that_the_routing_is_in_place");
  (void)neuron.syncFleetRouting();
  expect(takeConfirmations(*stream).empty(), "it_hears_it_once");
  ProdigyFleetRouting foreign = makeRouting(8);
  foreign.tag = otherTag;
  neuron.fromBrain(foreign);
  expect(takeConfirmations(*stream).empty() && neuron.fleetDatapath.routing().generation == 7, "a_refused_routing_changes_and_confirms_nothing");
  neuron.usePrograms(nullptr, &balancer);
  neuron.fromBrain(makeRouting(9));
  expect(takeConfirmations(*stream).empty(), "nothing_is_confirmed_before_the_host_program_exists");
  neuron.usePrograms(&hostIngress, &balancer);
  (void)neuron.syncFleetRouting();
  confirmed = takeConfirmations(*stream);
  expect(confirmed.size() == 1 && confirmed[0] == 9, "it_is_confirmed_once_the_program_holds_it");

  // Pairings. The plan changes first, as in the Neuron's own handler.
  const SubscriptionPairing dial(1, remote, service, servicePort), dialNear(2, near, service, servicePort);
  const AdvertisementPairing serve(3, remoteToo, service);
  const flow_key dialGrant = container.fleetGrant(remote, servicePort, false), serveGrant = container.fleetGrant(remoteToo, servicePort, true),
                 nearGrant = container.fleetGrant(near, servicePort, false);
  container.plan.advertisements.insert_or_assign(service, Advertisement(service, ContainerState::scheduled, ContainerState::destroying, servicePort));
  container.plan.applySubscriptionPairing(dial, true);
  (void)container.syncDeclaredNetworkPairingPolicy(false, remote, servicePort, false);
  expect(standing(egress, dialGrant) && standing(ingress, dialGrant) && container.pairingForwardingReady(remote),
         "a_subscription_to_another_cluster_is_granted_in_both_programs");
  container.plan.applyAdvertisementPairing(serve, true);
  (void)container.syncDeclaredNetworkPairingPolicy(false, remoteToo, servicePort, true);
  expect(standing(egress, serveGrant) && standing(ingress, serveGrant), "an_advertisement_to_another_cluster_is_granted_in_both_programs");
  container.plan.applySubscriptionPairing(dialNear, true);
  (void)container.syncDeclaredNetworkPairingPolicy(false, near, servicePort, false);
  expect(!holdsGrant(egress, nearGrant) && !holdsGrant(ingress, nearGrant), "a_pairing_inside_the_cluster_gets_no_grant");

  container.plan.applySubscriptionPairing(dial, false);
  (void)container.syncDeclaredNetworkPairingPolicy(true, remote, servicePort, false);
  uint64_t expiry = 0;
  struct timespec clock = {};
  clock_gettime(CLOCK_MONOTONIC, &clock);
  const uint64_t monotonic = uint64_t(clock.tv_sec) * 1'000'000'000ull;
  expect(holdsGrant(egress, dialGrant, &expiry) && expiry != CONTAINER_TCP_GRANT_STANDING && expiry <= monotonic + 16'000'000'000ull &&
             !standing(ingress, dialGrant) && standing(egress, serveGrant) && container.fleetGrantsUnsettled,
         "an_ended_pairing_may_only_finish_its_connections");
  container_tcp_authorization passed = {};
  passed.authorizationExpiresAtNs = 1;
  update(egress, "ct_tcp_grants"_ctv, dialGrant, passed);
  update(ingress, "ct_tcp_grants"_ctv, dialGrant, passed);
  (void)neuron.syncFleetRouting();
  expect(!holdsGrant(egress, dialGrant) && !holdsGrant(ingress, dialGrant) && !container.fleetGrantsUnsettled,
         "its_grants_are_removed_when_their_time_has_passed");

  // A restarted Neuron or a repaired program: the plan is the truth.
  update(egress, "ct_tcp_grants"_ctv, dialGrant, container_tcp_authorization {.authorizationExpiresAtNs = CONTAINER_TCP_GRANT_STANDING});
  if (load(restartedIngress, "container.ingress.router.declared.ebpf.o", "ct_ingress"_ctv))
  {
    container.primary_program = &restartedIngress;
    expect(container.syncFleetGrants() && standing(restartedIngress, serveGrant) && !standing(egress, dialGrant),
           "a_restored_container_gets_exactly_its_plans_grants");
    container.primary_program = &ingress;
  }

  // The fleet link address is on lo of the master's machine only.
  const IPAddress link("2602:fac0:1:ffff::2", true);
  const std::string held = "2602:fac0:1:ffff::2/128";
  routing = makeRouting(10);
  routing.link = link;
  neuron.fromBrain(routing);
  switchboard_host_management6_key delivery = {};
  std::memcpy(delivery.address, link.v6, 16);
  delivery.port = htons(uint16_t(ReservedPorts::fleet));
  __u8 present = 0;
  expect(neuron.lo.size() == 1 && neuron.lo.contains(held) && lookup(hostIngress, "host_mgmt6"_ctv, delivery, present),
         "the_masters_machine_holds_the_link_address");
  expect(neuron.endpointMarks == 0, "the_link_address_is_not_marked_as_a_management_endpoint");
  neuron.loRefuses = true;
  neuron.fromBrain(makeRouting(11));
  expect(neuron.lo.contains(held) && !lookup(hostIngress, "host_mgmt6"_ctv, delivery, present), "an_address_lo_keeps_is_remembered");
  neuron.loRefuses = false;
  (void)neuron.syncFleetRouting();
  expect(neuron.lo.empty(), "a_former_master_gives_the_link_address_up");

  // A former master that restarted does not remember holding it.
  auto restarted = std::make_unique<FleetTestNeuron>();
  thisNeuron = restarted.get();
  restarted->lo[held] = true;
  restarted->usePrograms(&hostIngress, nullptr);
  restarted->fromBrain(makeRouting(12));
  expect(restarted->lo.empty(), "a_former_master_gives_it_up_after_a_restart_too");
  restarted->stopUsingPrograms();
  thisNeuron = &neuron;

  // A cluster that leaves its fleet.
  (void)takeConfirmations(*stream);
  ProdigyFleetRouting cleared = {};
  cleared.generation = 13;
  neuron.fromBrain(cleared);
  confirmed = takeConfirmations(*stream);
  expect(lookup(hostIngress, "flt_config"_ctv, zero, config) && config.tag == 0 && !lookup(hostIngress, "flt_recv"_ctv, other, receiving) &&
             !lookup(balancer, "flt_recv"_ctv, other, receiving) && !lookup(egress, "flt_send"_ctv, other, sending) &&
             !container.pairingForwardingReady(remote) && confirmed.size() == 1 && confirmed[0] == 13,
         "leaving_the_fleet_clears_every_program");

  neuron.release(container);
  container.peer_program = nullptr;
  container.primary_program = nullptr;
  neuron.brain = nullptr;
  ::close(stream->fd);
  stream->fd = -1;
  neuron.stopUsingPrograms();
  thisNeuron = previous;
  for (BPFProgram *program : {&hostIngress, &balancer, &egress, &ingress, &restartedIngress}) program->close();
}

} // namespace

int main(void)
{
  const IPAddress source("2001:db8:a::10", true);
  std::memcpy(machinePath.source.data(), source.v6, 16);
  machinePath.ifindex = 4;
  machinePath.mtu = 1500;
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  testKeysFollowTheClock();
  testPathFollowsTheMachine();
  testRoutingIsChecked();
  if (const char *allow = std::getenv("PRODIGY_DEV_ALLOW_BPF_ATTACH"); allow == nullptr || std::strcmp(allow, "1") != 0)
  {
    std::fprintf(stderr, "SKIP: the rest loads BPF programs; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an isolated network namespace\n");
    return failures == 0 ? 77 : EXIT_FAILURE;
  }
  {
    ScopedRing ring;
    testNeuron();
  }
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
