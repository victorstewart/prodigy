// The packet path between two clusters, run through the real eBPF objects with
// BPF_PROG_TEST_RUN. Nothing is attached to a device. The kernel cannot make a
// segmentation-offload packet this way, and a container never sends one.
// prodigy_fleet_netns_unit runs whole connections.
//
// Cluster 1 sends from container 01 of machine 0a0a01. Cluster 2 has machine
// 0b0b01, whose programs run here as the gateway, and machine 0b0b02 behind it.

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include <networking/includes.h>

#include <ebpf/common/structs.h>
#include <prodigy/dev/tests/test_selector.h>
#include <prodigy/quic.cid.generator.h>
#include <switchboard/common/balancer.policy.h>
#include <switchboard/common/constants.h>
#include <switchboard/common/fleet.route.h>
#include <switchboard/common/structs.h>
#include <switchboard/kernel/structs.h>
#include <switchboard/common/local_container_subnet.h>

namespace {

using Bytes = std::vector<uint8_t>;

constexpr int netkitPass = 0, netkitDrop = 2, netkitRedirect = 7;

constexpr const char *containerA = "fdf8:d94c:7c33:e26e:ca4b:f501:a0a:101";
constexpr const char *containerB = "fdf8:d94c:7c33:e26e:ca4b:f502:b0b:102";
constexpr const char *containerBFar = "fdf8:d94c:7c33:e26e:ca4b:f502:b0b:203";
constexpr const char *siteAddressA = "2001:db8:a::10";
constexpr const char *gatewayB = "2602:fac0:2:ffff::1";
constexpr const char *sharedAddress = "2602:fac0:0:1::443";
constexpr uint32_t innerMTU = 1444;

int failures = 0;

void expect(bool condition, const std::string& name)
{
  std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name.c_str());
  if (!condition) failures += 1;
}

std::array<uint8_t, 16> address6(const char *text)
{
  std::array<uint8_t, 16> bytes = {};
  if (inet_pton(AF_INET6, text, bytes.data()) != 1) std::abort();
  return bytes;
}

class Object {
public:

  bpf_object *object = nullptr;

  explicit Object(const char *name)
  {
    const std::string path = std::string(PRODIGY_TEST_BINARY_DIR) + "/" + name;
    object = bpf_object__open_file(path.c_str(), nullptr);
    if (object == nullptr || bpf_object__load(object) != 0)
    {
      expect(false, std::string("load ") + name);
      if (object != nullptr) bpf_object__close(object);
      object = nullptr;
    }
  }

  ~Object()
  {
    if (object != nullptr) bpf_object__close(object);
  }

  Object(const Object&) = delete;
  Object& operator=(const Object&) = delete;

  int map(const char *name) const
  {
    return bpf_object__find_map_fd_by_name(object, name);
  }

  template <typename Key, typename Value>
  void set(const char *name, const Key& key, const Value& value) const
  {
    // A map that allocates as it grows answers ENOMEM until the kernel has refilled its small reserve.
    int result = -1;
    for (int attempt = 0; attempt < 50; ++attempt)
    {
      result = bpf_map_update_elem(map(name), &key, &value, BPF_ANY);
      if (result == 0 || errno != ENOMEM) break;
      ::usleep(2'000);
    }
    if (result != 0) expect(false, std::string("write ") + name + ": " + std::strerror(errno));
  }

  template <typename Key>
  void erase(const char *name, const Key& key) const
  {
    (void)bpf_map_delete_elem(map(name), &key);
  }

  uint64_t counted(uint32_t counter) const
  {
    std::vector<uint64_t> values(static_cast<size_t>(libbpf_num_possible_cpus()));
    if (bpf_map_lookup_elem(map("flt_count"), &counter, values.data()) != 0) return UINT64_MAX;
    uint64_t total = 0;
    for (uint64_t value : values) total += value;
    return total;
  }
};

struct Result {
  int verdict = INT32_MIN;
  Bytes frame;
  uint32_t mark = 0;
  uint32_t nanoseconds = 0;
};

Result runSKB(const Object& object, const char *program, const Bytes& frame, uint32_t mark = 0)
{
  // The kernel refuses a context whose unnamed padding is not zero.
  __sk_buff context;
  std::memset(&context, 0, sizeof(context));
  context.mark = mark;
  Result result;
  result.frame.resize(frame.size() + 512);
  __sk_buff after = {};
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = frame.data(), .data_out = result.frame.data(),
              .data_size_in = uint32_t(frame.size()), .data_size_out = uint32_t(result.frame.size()),
              .ctx_in = &context, .ctx_out = &after, .ctx_size_in = sizeof(context), .ctx_size_out = sizeof(after),
              .repeat = 1, );
  bpf_program *found = bpf_object__find_program_by_name(object.object, program);
  if (found != nullptr && bpf_prog_test_run_opts(bpf_program__fd(found), &opts) == 0)
  {
    result.verdict = int(opts.retval);
    result.frame.resize(opts.data_size_out);
    result.mark = after.mark;
    result.nanoseconds = opts.duration;
  }
  else expect(false, std::string(program) + " did not run: " + std::strerror(errno));
  return result;
}

Result runXDP(const Object& object, const Bytes& frame)
{
  Result result;
  result.frame.resize(frame.size() + 512);
  LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = frame.data(), .data_out = result.frame.data(),
              .data_size_in = uint32_t(frame.size()), .data_size_out = uint32_t(result.frame.size()), .repeat = 1, );
  bpf_program *found = bpf_object__find_program_by_name(object.object, "bal_ingress");
  if (found != nullptr && bpf_prog_test_run_opts(bpf_program__fd(found), &opts) == 0)
  {
    result.verdict = int(opts.retval);
    result.frame.resize(opts.data_size_out);
    result.nanoseconds = opts.duration;
  }
  return result;
}

uint32_t sumBytes(const uint8_t *data, size_t bytes, uint32_t sum = 0)
{
  for (size_t index = 0; index < bytes; ++index) sum += (index & 1) ? data[index] : uint32_t(data[index]) << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return sum;
}

// The sum of a segment and its IPv6 pseudo-header; 0xffff when it is intact.
uint32_t sumSegment6(const uint8_t *header, uint8_t protocol, const uint8_t *segment, size_t bytes)
{
  return sumBytes(segment, bytes, sumBytes(header + 8, 32) + uint32_t(bytes) + protocol);
}

// Ethernet, IPv6, TCP or UDP, and `payload` bytes, all with right checksums.
Bytes packet6(const char *source, const char *destination, uint8_t protocol, uint16_t sourcePort, uint16_t destinationPort,
              size_t payload, uint8_t tcpFlags = 0x02, uint16_t mss = 0)
{
  const size_t options = mss == 0 ? 0 : 4;
  const size_t transport = protocol == IPPROTO_TCP ? sizeof(tcphdr) + options : sizeof(udphdr);
  Bytes frame(sizeof(ethhdr) + sizeof(ipv6hdr) + transport + payload);
  reinterpret_cast<ethhdr *>(frame.data())->h_proto = htons(ETH_P_IPV6);
  auto *ip = reinterpret_cast<ipv6hdr *>(frame.data() + sizeof(ethhdr));
  ip->version = 6;
  ip->nexthdr = protocol;
  ip->hop_limit = 64;
  ip->payload_len = htons(uint16_t(transport + payload));
  std::memcpy(&ip->saddr, address6(source).data(), 16);
  std::memcpy(&ip->daddr, address6(destination).data(), 16);
  uint8_t *segment = reinterpret_cast<uint8_t *>(ip + 1);
  for (size_t index = 0; index < payload; ++index) segment[transport + index] = uint8_t(index * 31 + 7);
  __be16 *check = nullptr;
  if (protocol == IPPROTO_TCP)
  {
    auto *tcp = reinterpret_cast<tcphdr *>(segment);
    tcp->source = htons(sourcePort);
    tcp->dest = htons(destinationPort);
    tcp->doff = uint16_t((sizeof(tcphdr) + options) / 4);
    segment[13] = tcpFlags;
    if (options != 0)
    {
      segment[20] = 2;
      segment[21] = 4;
      segment[22] = uint8_t(mss >> 8);
      segment[23] = uint8_t(mss);
    }
    check = reinterpret_cast<__be16 *>(segment + 16);
  }
  else
  {
    auto *udp = reinterpret_cast<udphdr *>(segment);
    udp->source = htons(sourcePort);
    udp->dest = htons(destinationPort);
    udp->len = htons(uint16_t(transport + payload));
    check = reinterpret_cast<__be16 *>(segment + 6);
  }
  const uint16_t sum = uint16_t(~sumSegment6(reinterpret_cast<uint8_t *>(ip), protocol, segment, transport + payload));
  *check = htons(sum == 0 && protocol == IPPROTO_UDP ? 0xffff : sum);
  return frame;
}

Bytes packet4(const char *source, const char *destination, uint16_t sourcePort, uint16_t destinationPort, const Bytes& payload)
{
  Bytes frame(sizeof(ethhdr) + sizeof(iphdr) + sizeof(udphdr) + payload.size());
  reinterpret_cast<ethhdr *>(frame.data())->h_proto = htons(ETH_P_IP);
  auto *ip = reinterpret_cast<iphdr *>(frame.data() + sizeof(ethhdr));
  ip->version = 4;
  ip->ihl = 5;
  ip->ttl = 64;
  ip->protocol = IPPROTO_UDP;
  ip->tot_len = htons(uint16_t(frame.size() - sizeof(ethhdr)));
  if (inet_pton(AF_INET, source, &ip->saddr) != 1 || inet_pton(AF_INET, destination, &ip->daddr) != 1) std::abort();
  ip->check = htons(uint16_t(~sumBytes(reinterpret_cast<uint8_t *>(ip), sizeof(*ip))));
  auto *udp = reinterpret_cast<udphdr *>(ip + 1);
  udp->source = htons(sourcePort);
  udp->dest = htons(destinationPort);
  udp->len = htons(uint16_t(sizeof(*udp) + payload.size()));
  std::copy(payload.begin(), payload.end(), reinterpret_cast<uint8_t *>(udp + 1));
  const uint32_t pseudo = sumBytes(reinterpret_cast<uint8_t *>(&ip->saddr), 8) + ntohs(udp->len) + IPPROTO_UDP;
  udp->check = htons(uint16_t(~sumBytes(reinterpret_cast<uint8_t *>(udp), ntohs(udp->len), pseudo)));
  return frame;
}

uint32_t epochNow(void)
{
  timespec now = {};
  clock_gettime(CLOCK_TAI, &now);
  return switchboardFleetEpochAt(uint64_t(now.tv_sec) * 1000000000ull + uint64_t(now.tv_nsec));
}

// Any function of the epoch does here; the derivation has its own unit.
std::array<uint8_t, 6> keyAt(uint32_t epoch, uint8_t fromTag)
{
  return {fromTag, uint8_t(epoch >> 24), uint8_t(epoch >> 16), uint8_t(epoch >> 8), uint8_t(epoch), 0x5a};
}

switchboard_fleet_send sendRow(uint32_t firstEpoch)
{
  switchboard_fleet_send row = {};
  std::memcpy(row.gateway6, address6(gatewayB).data(), 16);
  std::memcpy(row.source6, address6(siteAddressA).data(), 16);
  row.inner_mtu = innerMTU;
  row.first_epoch = firstEpoch;
  for (uint32_t index = 0; index < SWITCHBOARD_FLEET_KEY_EPOCHS; ++index)
    std::memcpy(row.keys[index], keyAt(firstEpoch + index, 1).data(), 6);
  return row;
}

switchboard_fleet_receive receiveRow(uint32_t firstEpoch)
{
  switchboard_fleet_receive row = {};
  row.first_epoch = firstEpoch;
  for (uint32_t index = 0; index < SWITCHBOARD_FLEET_KEY_EPOCHS; ++index)
    std::memcpy(row.keys[index], keyAt(firstEpoch + index, 1).data(), 6);
  return row;
}

local_container_subnet6 subnetOf(uint8_t tag, uint8_t a, uint8_t b, uint8_t c)
{
  local_container_subnet6 subnet = {};
  subnet.dpfx = tag;
  subnet.mpfx[0] = a;
  subnet.mpfx[1] = b;
  subnet.mpfx[2] = c;
  return subnet;
}

switchboard_overlay_machine_route_key machineKey(uint8_t tag, uint32_t machine)
{
  switchboard_overlay_machine_route_key key = {};
  key.fragment = switchboardMakeOverlayMachineIdentity(tag, machine);
  return key;
}

// The programs of cluster 1's sending container.
void joinSender(const Object& egress)
{
  egress.set("lc_subnet", uint32_t(0), subnetOf(1, 0x0a, 0x0a, 0x01));
  container_network_policy policy = {};
  policy.mode = CONTAINER_NETWORK_UNRESTRICTED;
  policy.interContainerMTU = 9000;
  policy.containerFragment = 1;
  egress.set("ct_net_policy", uint32_t(0), policy);
  switchboard_overlay_config overlay = {};
  overlay.container_network_enabled = 1;
  egress.set("ovl_config", uint32_t(0), overlay);
  egress.set("flt_send", uint32_t(2), sendRow(epochNow() - 1));
}

// The programs of a machine of cluster 2 that receives at the gateway.
void joinGateway(const Object& router, const char *gateway = gatewayB)
{
  router.set("lc_subnet", uint32_t(0), subnetOf(2, 0x0b, 0x0b, 0x01));
  switchboard_fleet_config config = {};
  config.tag = 2;
  std::memcpy(config.gateway6, address6(gateway).data(), 16);
  router.set("flt_config", uint32_t(0), config);
  router.set("flt_recv", uint32_t(1), receiveRow(epochNow() - 2));
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
  const uint8_t mac[6] = {2, 0, 0, 0, 0, 0x22};
  std::memcpy(route.next_hop_mac, mac, 6);
  std::memcpy(route.source6, address6("2001:db8:b::1").data(), 16);
  std::memcpy(route.next_hop6, address6("2001:db8:b::2").data(), 16);
  router.set("ovl_mach_full", machineKey(2, 0x0b0b02), route);
}

void grant(const Object& object, const char *self, const char *peer, uint16_t selfPort, uint16_t peerPort, uint64_t expiry)
{
  flow_key key = {};
  std::memcpy(key.srcv6, address6(self).data(), 16);
  std::memcpy(key.dstv6, address6(peer).data(), 16);
  key.port16[0] = htons(selfPort);
  key.port16[1] = htons(peerPort);
  key.proto = IPPROTO_TCP;
  if (expiry == 0)
  {
    object.erase("ct_tcp_grants", key);
    return;
  }
  container_tcp_authorization value = {};
  value.authorizationExpiresAtNs = expiry;
  value.authorizationLo = 1;
  object.set("ct_tcp_grants", key, value);
}

struct Wrapped {
  const ipv6hdr *outer;
  const udphdr *udp;
  const switchboard_fleet_wrap *wrap;
  Bytes inner; // from the inner network header on
};

std::optional<Wrapped> readWrapper(const Bytes& frame)
{
  if (frame.size() < sizeof(ethhdr) + SWITCHBOARD_FLEET_WRAP_OVERHEAD + 20) return std::nullopt;
  Wrapped wrapped = {};
  wrapped.outer = reinterpret_cast<const ipv6hdr *>(frame.data() + sizeof(ethhdr));
  wrapped.udp = reinterpret_cast<const udphdr *>(wrapped.outer + 1);
  wrapped.wrap = reinterpret_cast<const switchboard_fleet_wrap *>(wrapped.udp + 1);
  wrapped.inner.assign(frame.begin() + sizeof(ethhdr) + SWITCHBOARD_FLEET_WRAP_OVERHEAD, frame.end());
  return wrapped;
}

Bytes networkPacket(const Bytes& frame)
{
  return Bytes(frame.begin() + sizeof(ethhdr), frame.end());
}

// What a sender puts on the wire, built without the programs under test.
Bytes wrapperAround(const Bytes& frame, uint8_t kind, uint32_t epoch, uint8_t fromTag = 1)
{
  const Bytes inner = networkPacket(frame);
  Bytes out(sizeof(ethhdr) + SWITCHBOARD_FLEET_WRAP_OVERHEAD);
  reinterpret_cast<ethhdr *>(out.data())->h_proto = htons(ETH_P_IPV6);
  auto *outer = reinterpret_cast<ipv6hdr *>(out.data() + sizeof(ethhdr));
  auto *udp = reinterpret_cast<udphdr *>(outer + 1);
  auto *wrap = reinterpret_cast<switchboard_fleet_wrap *>(udp + 1);
  outer->version = 6;
  outer->nexthdr = IPPROTO_UDP;
  outer->hop_limit = 60;
  outer->payload_len = udp->len = htons(uint16_t(inner.size() + 16));
  std::memcpy(&outer->saddr, address6(siteAddressA).data(), 16);
  std::memcpy(&outer->daddr, address6(gatewayB).data(), 16);
  udp->source = htons(50000);
  udp->dest = htons(SWITCHBOARD_FLEET_WRAP_PORT);
  wrap->version_kind = switchboardFleetWrapVersionKind(kind);
  wrap->source_tag = fromTag;
  std::memcpy(wrap->key, keyAt(epoch, 1).data(), 6);
  out.insert(out.end(), inner.begin(), inner.end());
  return out;
}

void testWrap(void)
{
  Object egress("container.egress.router.ebpf.o");
  if (egress.object == nullptr) return;
  joinSender(egress);
  grant(egress, containerA, containerB, 0, 5432, CONTAINER_TCP_GRANT_STANDING);

  {
    const std::string name = "wrap: ";
    const Bytes frame = packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 1001, 0x10);
    const Result sent = runSKB(egress, "ct_egress", frame);
    expect(sent.verdict == netkitPass, name + "leaves through the host stack");
    expect(sent.mark == SWITCHBOARD_FLEET_WRAPPED_SKB_MARK, name + "tells host egress that it is wrapped");
    const auto wrapped = readWrapper(sent.frame);
    if (!wrapped || sent.frame.size() != frame.size() + SWITCHBOARD_FLEET_WRAP_OVERHEAD)
    {
      expect(false, name + "adds exactly the wrapper");
      return;
    }
    expect(wrapped->inner == networkPacket(frame), name + "keeps the container's packet unchanged");
    expect(wrapped->outer->version == 6 && wrapped->outer->nexthdr == IPPROTO_UDP && wrapped->outer->hop_limit == 64 &&
               ntohs(wrapped->outer->payload_len) == wrapped->inner.size() + 16 && wrapped->udp->len == wrapped->outer->payload_len,
           name + "has a whole outer header");
    expect(std::memcmp(&wrapped->outer->saddr, address6(siteAddressA).data(), 16) == 0 &&
               std::memcmp(&wrapped->outer->daddr, address6(gatewayB).data(), 16) == 0,
           name + "goes from this machine to the other cluster's gateway");
    expect(ntohs(wrapped->udp->dest) == SWITCHBOARD_FLEET_WRAP_PORT && ntohs(wrapped->udp->source) >= SWITCHBOARD_FLEET_WRAP_SOURCE_PORT_FIRST,
           name + "uses the fleet port and a flow's source port");
    expect(wrapped->wrap->version_kind == switchboardFleetWrapVersionKind(SWITCHBOARD_FLEET_WRAP_CONTAINER) && wrapped->wrap->source_tag == 1 &&
               std::memcmp(wrapped->wrap->key, keyAt(epochNow(), 1).data(), 6) == 0,
           name + "carries this hour's key");
    const auto *segment = reinterpret_cast<const uint8_t *>(wrapped->udp);
    expect(wrapped->udp->check != 0 &&
               sumSegment6(reinterpret_cast<const uint8_t *>(wrapped->outer), IPPROTO_UDP, segment, ntohs(wrapped->udp->len)) == 0xffff,
           name + "has a right UDP checksum");
  }

  // Receive queues and equal-cost paths need different ports for different flows.
  std::vector<uint16_t> ports;
  for (uint16_t source = 40000; source < 40032; ++source)
  {
    const Result sent = runSKB(egress, "ct_egress", packet6(containerA, containerB, IPPROTO_TCP, source, 5432, 100, 0x10));
    const Result again = runSKB(egress, "ct_egress", packet6(containerA, containerB, IPPROTO_TCP, source, 5432, 300, 0x18));
    const auto one = readWrapper(sent.frame), two = readWrapper(again.frame);
    if (!one || !two || one->udp->source != two->udp->source)
    {
      expect(false, "one flow keeps one source port");
      break;
    }
    ports.push_back(ntohs(one->udp->source));
  }
  std::sort(ports.begin(), ports.end());
  expect(ports.size() == 32 && std::unique(ports.begin(), ports.end()) - ports.begin() >= 28, "flows spread over source ports");

  const Bytes fits = packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, innerMTU - 60, 0x10);
  expect(runSKB(egress, "ct_egress", fits).verdict == netkitPass, "a packet of the largest size crosses");
  const Result tooBig = runSKB(egress, "ct_egress", packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, innerMTU - 59, 0x10));
  const auto *error = reinterpret_cast<const ipv6hdr *>(tooBig.frame.data() + sizeof(ethhdr));
  const uint8_t *icmp = tooBig.frame.data() + sizeof(ethhdr) + sizeof(ipv6hdr);
  uint32_t reported = 0;
  if (tooBig.frame.size() > sizeof(ethhdr) + sizeof(ipv6hdr) + 8) std::memcpy(&reported, icmp + 4, 4);
  expect(tooBig.verdict == netkitRedirect && error->nexthdr == IPPROTO_ICMPV6 && icmp[0] == 2 && ntohl(reported) == innerMTU &&
             std::memcmp(&error->daddr, address6(containerA).data(), 16) == 0,
         "one byte more is answered with Packet Too Big, naming the size that crosses");
  expect(std::all_of(tooBig.frame.begin(), tooBig.frame.begin() + 12, [](uint8_t byte) { return byte == 0; }),
         "the answer names no link address, so that the machine's stack accepts it from the container's device");

  for (const uint16_t mss : {uint16_t(8940), uint16_t(1000)})
  {
    const Result opened = runSKB(egress, "ct_egress", packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 0, 0x02, mss));
    const auto syn = readWrapper(opened.frame);
    const uint16_t offered = syn && syn->inner.size() == 64 ? uint16_t(syn->inner[62] << 8 | syn->inner[63]) : 0;
    expect(offered == std::min<uint16_t>(mss, innerMTU - 60), "a SYN offers a segment that crosses, from " + std::to_string(mss));
    expect(syn && syn->inner.size() == 64 && sumSegment6(syn->inner.data(), IPPROTO_TCP, syn->inner.data() + 40, 24) == 0xffff,
           "its TCP checksum stays right, from " + std::to_string(mss));
    expect(syn && sumSegment6(reinterpret_cast<const uint8_t *>(syn->outer), IPPROTO_UDP, reinterpret_cast<const uint8_t *>(syn->udp),
                              ntohs(syn->udp->len)) == 0xffff,
           "and so does the wrapper's, from " + std::to_string(mss));
  }

  const Bytes plain = packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 100, 0x10);
  egress.set("flt_send", uint32_t(2), sendRow(epochNow() - (SWITCHBOARD_FLEET_KEY_EPOCHS - 1)));
  expect(runSKB(egress, "ct_egress", plain).verdict == netkitPass, "the last hour of a row still sends");
  egress.set("flt_send", uint32_t(2), sendRow(epochNow() - SWITCHBOARD_FLEET_KEY_EPOCHS));
  expect(runSKB(egress, "ct_egress", plain).verdict == netkitDrop && egress.counted(SWITCHBOARD_FLEET_NO_KEY) == 1,
         "a row without this hour's key sends nothing");
  egress.erase("flt_send", uint32_t(2));
  expect(runSKB(egress, "ct_egress", plain).verdict == netkitDrop && egress.counted(SWITCHBOARD_FLEET_NO_ROUTE) == 1,
         "a packet for an unknown cluster is dropped, never sent bare");
}

void testGrants(void)
{
  Object egress("container.egress.router.ebpf.o"), ingress("container.ingress.router.ebpf.o");
  if (egress.object == nullptr || ingress.object == nullptr) return;
  constexpr uint8_t syn = 0x02, synAck = 0x12, ack = 0x10, reset = 0x14;
  for (const uint8_t mode : {uint8_t(CONTAINER_NETWORK_UNRESTRICTED), uint8_t(CONTAINER_NETWORK_DECLARED_ONLY)})
  {
    const std::string name = mode == CONTAINER_NETWORK_UNRESTRICTED ? "unrestricted: " : "declared only: ";
    joinSender(egress);
    container_network_policy policy = {};
    policy.mode = mode;
    policy.interContainerMTU = 9000;
    policy.containerFragment = 1;
    egress.set("ct_net_policy", uint32_t(0), policy);
    policy.containerFragment = 2;
    ingress.set("ct_net_policy", uint32_t(0), policy);
    ingress.set("lc_subnet", uint32_t(0), subnetOf(2, 0x0b, 0x0b, 0x01));

    // The container dials 5432 at its peer; the peer's own program accepts it.
    auto sends = [&](uint16_t from, uint16_t to, uint8_t flags) {
      return runSKB(egress, "ct_egress", packet6(containerA, containerB, IPPROTO_TCP, from, to, 0, flags)).verdict == netkitPass;
    };
    auto accepts = [&](uint16_t from, uint16_t to, uint8_t flags) {
      return runSKB(ingress, "ct_ingress", packet6(containerA, containerB, IPPROTO_TCP, from, to, 0, flags)).verdict == netkitPass;
    };
    expect(!sends(40000, 5432, syn) && !accepts(40000, 5432, syn), name + "no connection to another cluster without a pairing");

    grant(egress, containerA, containerB, 0, 5432, CONTAINER_TCP_GRANT_STANDING);
    grant(ingress, containerB, containerA, 5432, 0, CONTAINER_TCP_GRANT_STANDING);
    expect(sends(40000, 5432, syn) && accepts(40000, 5432, syn) && sends(40001, 5432, syn) && accepts(40001, 5432, syn),
           name + "the subscriber opens connections from any port");
    expect(sends(40000, 5432, ack) && accepts(40000, 5432, ack) && sends(40000, 5432, reset) && accepts(40000, 5432, reset),
           name + "their packets pass, also after a long silence");
    expect(!sends(40000, 5433, syn) && !accepts(40000, 5433, syn) && !sends(40000, 5433, ack) && !accepts(40000, 5433, ack),
           name + "another port of the same peer stays closed");
    expect(runSKB(egress, "ct_egress", packet6(containerA, "fdf8:d94c:7c33:e26e:ca4b:f502:b0b:109", IPPROTO_TCP, 40000, 5432, 0, syn)).verdict == netkitDrop,
           name + "so does another container of that cluster");

    // The other direction of each side: only the subscriber opens.
    grant(egress, containerA, containerB, 0, 5432, 0);
    grant(ingress, containerB, containerA, 5432, 0, 0);
    grant(egress, containerA, containerB, 5432, 0, CONTAINER_TCP_GRANT_STANDING);
    grant(ingress, containerB, containerA, 0, 5432, CONTAINER_TCP_GRANT_STANDING);
    expect(sends(5432, 40000, synAck) && accepts(5432, 40000, synAck) && sends(5432, 40000, ack) && accepts(5432, 40000, ack),
           name + "the advertiser answers");
    expect(!sends(5432, 40000, syn) && !accepts(5432, 40000, syn), name + "but never opens a connection to its subscriber");

    timespec now = {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    const uint64_t later = (uint64_t(now.tv_sec) + 60) * 1000000000ull;
    grant(egress, containerA, containerB, 5432, 0, 0);
    grant(ingress, containerB, containerA, 0, 5432, 0);
    grant(egress, containerA, containerB, 0, 5432, later);
    grant(ingress, containerB, containerA, 5432, 0, later);
    expect(!sends(40000, 5432, syn) && !accepts(40000, 5432, syn), name + "a revoked pairing opens nothing more");
    expect(sends(40000, 5432, ack) && accepts(40000, 5432, ack) && sends(40000, 5432, reset), name + "but lets open connections finish");
    grant(egress, containerA, containerB, 0, 5432, 1);
    grant(ingress, containerB, containerA, 5432, 0, 1);
    expect(!sends(40000, 5432, ack) && !accepts(40000, 5432, ack), name + "until its last moment");
    grant(egress, containerA, containerB, 0, 5432, 0);
    grant(ingress, containerB, containerA, 5432, 0, 0);
  }
}

void testGateway(void)
{
  Object router("host.ingress.router.ebpf.o");
  if (router.object == nullptr) return;
  joinGateway(router);
  router.set("ct_dev_map", uint32_t(2), uint32_t(1));
  const uint32_t now = epochNow();
  const Bytes near = packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 777, 0x10);
  const Bytes far = packet6(containerA, containerBFar, IPPROTO_TCP, 40000, 5432, 777, 0x10);

  const Result delivered = runSKB(router, "host_ingress", wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now));
  expect(delivered.verdict == TC_ACT_REDIRECT && networkPacket(delivered.frame) == networkPacket(near) &&
             router.counted(SWITCHBOARD_FLEET_DELIVERED) == 1,
         "gateway: a container of this machine receives the packet as it was sent");

  const Result relayed = runSKB(router, "host_ingress", wrapperAround(far, SWITCHBOARD_FLEET_WRAP_CONTAINER, now));
  const auto *envelope = reinterpret_cast<const ipv6hdr *>(relayed.frame.data() + sizeof(ethhdr));
  const Bytes farPacket = networkPacket(far);
  expect(relayed.verdict == TC_ACT_REDIRECT && relayed.frame.size() == far.size() + sizeof(ipv6hdr) && envelope->nexthdr == IPPROTO_IPV6 &&
             std::memcmp(&envelope->saddr, address6("2001:db8:b::1").data(), 16) == 0 &&
             std::memcmp(&envelope->daddr, address6("2001:db8:b::2").data(), 16) == 0 &&
             ntohs(envelope->payload_len) == farPacket.size() &&
             std::equal(farPacket.begin(), farPacket.end(), relayed.frame.begin() + sizeof(ethhdr) + sizeof(ipv6hdr)),
         "gateway: a packet for another machine takes the same-cluster path");
  expect(reinterpret_cast<const ethhdr *>(relayed.frame.data())->h_dest[5] == 0x22, "gateway: it goes to that machine's link address");

  switchboard_overlay_machine_route four = {};
  four.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV4;
  four.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
  four.next_hop_mac[0] = 2;
  four.source4 = inet_addr("10.0.0.1");
  four.next_hop4 = inet_addr("10.0.0.2");
  const auto machine = machineKey(2, 0x0b0b02);
  router.set("ovl_mach_full", machine, four);
  const Result relayed4 = runSKB(router, "host_ingress", wrapperAround(far, SWITCHBOARD_FLEET_WRAP_CONTAINER, now));
  const auto *envelope4 = reinterpret_cast<const iphdr *>(relayed4.frame.data() + sizeof(ethhdr));
  expect(relayed4.verdict == TC_ACT_REDIRECT && relayed4.frame.size() == far.size() + sizeof(iphdr) &&
             reinterpret_cast<const ethhdr *>(relayed4.frame.data())->h_proto == htons(ETH_P_IP) && envelope4->protocol == IPPROTO_IPV6 &&
             envelope4->daddr == four.next_hop4 && ntohs(envelope4->tot_len) == farPacket.size() + sizeof(iphdr) &&
             sumBytes(reinterpret_cast<const uint8_t *>(envelope4), sizeof(iphdr)) == 0xffff &&
             std::equal(farPacket.begin(), farPacket.end(), relayed4.frame.begin() + sizeof(ethhdr) + sizeof(iphdr)),
         "gateway: also over an IPv4 underlay");
  router.erase("ovl_mach_full", machine);

  auto delivers = [&](const Bytes& frame) { return runSKB(router, "host_ingress", frame).verdict == TC_ACT_REDIRECT; };
  auto refused = [&](const Bytes& frame, uint32_t counter) {
    const uint64_t before = router.counted(counter);
    return runSKB(router, "host_ingress", frame).verdict == TC_ACT_SHOT && router.counted(counter) == before + 1;
  };
  expect(refused(wrapperAround(far, SWITCHBOARD_FLEET_WRAP_CONTAINER, now), SWITCHBOARD_FLEET_NO_MACHINE), "gateway: a packet for an unknown machine is dropped");
  expect(delivers(wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now - 1)) && delivers(wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now + 1)),
         "gateway: the hour before and the hour after are accepted");
  expect(refused(wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now - 2), SWITCHBOARD_FLEET_WRONG_KEY) &&
             refused(wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now + 2), SWITCHBOARD_FLEET_WRONG_KEY),
         "gateway: no other hour is");
  expect(refused(wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now, 3), SWITCHBOARD_FLEET_UNKNOWN_SENDER), "gateway: nor a cluster outside the fleet");
  for (size_t byte = 0; byte < 6; ++byte)
  {
    Bytes frame = wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
    frame[sizeof(ethhdr) + 50 + byte] ^= 0x80;
    if (!refused(frame, SWITCHBOARD_FLEET_WRONG_KEY)) expect(false, "gateway: every byte of the key counts");
  }

  expect(refused(wrapperAround(packet6("fdf8:d94c:7c33:e26e:ca4b:f502:a0a:101", containerB, IPPROTO_TCP, 1, 2, 9, 0x10), SWITCHBOARD_FLEET_WRAP_CONTAINER, now),
                 SWITCHBOARD_FLEET_WRONG_ADDRESS),
         "gateway: a sender cannot pose as a container of this cluster");
  expect(refused(wrapperAround(packet6("fdf8:d94c:7c33:e26e:ca4b:f503:a0a:101", containerB, IPPROTO_TCP, 1, 2, 9, 0x10), SWITCHBOARD_FLEET_WRAP_CONTAINER, now),
                 SWITCHBOARD_FLEET_WRONG_ADDRESS),
         "gateway: or of a third one");
  expect(refused(wrapperAround(packet6(containerA, "fdf8:d94c:7c33:e26e:ca4b:f503:b0b:102", IPPROTO_TCP, 1, 2, 9, 0x10), SWITCHBOARD_FLEET_WRAP_CONTAINER, now),
                 SWITCHBOARD_FLEET_WRONG_ADDRESS),
         "gateway: a packet for a third cluster is not sent on");

  Bytes truncated = wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
  truncated.resize(truncated.size() - 1);
  expect(refused(truncated, SWITCHBOARD_FLEET_MALFORMED), "gateway: a truncated packet is dropped");
  Bytes fragment = wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
  fragment[sizeof(ethhdr) + 6] = IPPROTO_FRAGMENT;
  expect(refused(fragment, SWITCHBOARD_FLEET_MALFORMED), "gateway: so is a fragment");
  Bytes otherPort = wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
  otherPort[sizeof(ethhdr) + 43] ^= 1;
  expect(refused(otherPort, SWITCHBOARD_FLEET_MALFORMED), "gateway: so is anything else sent to the gateway address");
  Bytes otherVersion = wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
  otherVersion[sizeof(ethhdr) + 48] = 0x21;
  expect(refused(otherVersion, SWITCHBOARD_FLEET_MALFORMED), "gateway: so is a wrapper of another version");

  // A cluster in no fleet: the address means nothing, and nothing changes.
  router.set("flt_config", uint32_t(0), switchboard_fleet_config {});
  const Bytes foreign = wrapperAround(near, SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
  const Result untouched = runSKB(router, "host_ingress", foreign);
  expect(untouched.verdict != TC_ACT_REDIRECT && untouched.frame == foreign, "a cluster in no fleet leaves the packet alone");
}

void testGatewayXDP(void)
{
  Object balancer("balancer.ebpf.o");
  if (balancer.object == nullptr) return;
  joinGateway(balancer);
  const uint32_t now = epochNow();
  const Bytes near = wrapperAround(packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 777, 0x10), SWITCHBOARD_FLEET_WRAP_CONTAINER, now);
  const Result local = runXDP(balancer, near);
  expect(local.verdict == XDP_PASS && local.frame == near, "xdp: a packet for this machine goes to host ingress as it is");

  const Bytes far = packet6(containerA, containerBFar, IPPROTO_TCP, 40000, 5432, 777, 0x10);
  const Result relayed = runXDP(balancer, wrapperAround(far, SWITCHBOARD_FLEET_WRAP_CONTAINER, now));
  const auto *envelope = reinterpret_cast<const ipv6hdr *>(relayed.frame.data() + sizeof(ethhdr));
  const Bytes farPacket = networkPacket(far);
  expect(relayed.verdict == XDP_TX && relayed.frame.size() == far.size() + sizeof(ipv6hdr) && envelope->nexthdr == IPPROTO_IPV6 &&
             std::memcmp(&envelope->daddr, address6("2001:db8:b::2").data(), 16) == 0 &&
             std::equal(farPacket.begin(), farPacket.end(), relayed.frame.begin() + sizeof(ethhdr) + sizeof(ipv6hdr)),
         "xdp: a packet for another machine leaves in that machine's envelope");
  expect(runXDP(balancer, wrapperAround(far, SWITCHBOARD_FLEET_WRAP_CONTAINER, now - 2)).verdict == XDP_DROP, "xdp: an old key is refused");
  Bytes truncated = near;
  truncated.resize(80);
  expect(runXDP(balancer, truncated).verdict == XDP_DROP, "xdp: a truncated wrapper is dropped");
}

void testHostEgress(void)
{
  Object egress("host.egress.router.ebpf.o");
  if (egress.object == nullptr) return;
  egress.set("lc_subnet", uint32_t(0), subnetOf(1, 0x0a, 0x0a, 0x01));
  switchboard_overlay_config overlay = {};
  overlay.container_network_enabled = 1;
  egress.set("ovl_config", uint32_t(0), overlay);
  const Bytes frame = wrapperAround(packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 77, 0x10), SWITCHBOARD_FLEET_WRAP_CONTAINER, epochNow());
  const Result sent = runSKB(egress, "host_egress", frame, SWITCHBOARD_FLEET_WRAPPED_SKB_MARK);
  expect(sent.verdict == TC_ACT_OK && sent.frame == frame && sent.mark == 0, "host egress sends a wrapped packet as it is");
  expect(runSKB(egress, "host_egress", packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, 77, 0x10)).verdict == TC_ACT_SHOT,
         "host egress never lets a bare container packet leave for another cluster");
}

// One shared QUIC address, open in both clusters with the same connection-ID key.
struct SharedPortal {
  uint8_t key[16] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01};
  ProdigyQuicCidEncryptor encryptor = {};
  uint32_t nonce = 11;

  SharedPortal()
  {
    if (!encryptor.setKey(key)) std::abort();
  }

  void open(const Object& router, bool ipv6) const
  {
    portal_definition portal = {};
    if (ipv6) std::memcpy(portal.addr6, address6(sharedAddress).data(), 16);
    else portal.addr4 = inet_addr("198.51.100.7");
    portal.port = htons(443);
    portal.proto = IPPROTO_UDP;
    portal_meta meta = {};
    meta.flags = F_QUIC_PORTAL;
    meta.slot = 7;
    router.set("ext_portals", portal, meta);
    struct
    {
      uint32_t words[44];
    } schedule = {};
    if (!prodigyBuildQuicCidDecryptRoundKeys(key, schedule.words)) std::abort();
    for (uint32_t index = 0; index < 2; ++index) router.set("quic_cid_dec", uint32_t(quicCidPortalDecryptMapIndex(meta.slot, uint8_t(index))), schedule);
    if (ipv6)
    {
      switchboard_owned_routable_prefix6_key prefix = {};
      prefix.prefixlen = 48;
      std::memcpy(prefix.addr, address6("2602:fac0::").data(), 16);
      if (router.map("owned_pfx6") >= 0) router.set("owned_pfx6", prefix, uint8_t(1));
    }
    else
    {
      switchboard_owned_routable_prefix4_key prefix = {};
      prefix.prefixlen = 24;
      prefix.addr = inet_addr("198.51.100.0");
      if (router.map("owned_pfx4") >= 0) router.set("owned_pfx4", prefix, uint8_t(1));
    }
  }

  // A client's packet of an established connection to the given container.
  Bytes packet(std::array<uint8_t, 5> container, bool ipv6, size_t bytes = 200)
  {
    sockaddr_storage address = {};
    if (ipv6)
    {
      auto *six = reinterpret_cast<sockaddr_in6 *>(&address);
      six->sin6_family = AF_INET6;
      six->sin6_port = htons(443);
      std::memcpy(&six->sin6_addr, address6(sharedAddress).data(), 16);
    }
    else
    {
      auto *four = reinterpret_cast<sockaddr_in *>(&address);
      four->sin_family = AF_INET;
      four->sin_port = htons(443);
      four->sin_addr.s_addr = inet_addr("198.51.100.7");
    }
    const ProdigyQuicCID cid = prodigyGenerateQuicCID(encryptor, container.data(), &nonce, reinterpret_cast<const sockaddr *>(&address));
    Bytes payload(bytes, 0x33);
    payload[0] = 0x40; // a short header, then the connection ID
    std::memcpy(payload.data() + 1, cid.id, cid.id_len);
    if (!ipv6) return packet4("203.0.113.9", "198.51.100.7", 5555, 443, payload);
    Bytes frame = packet6("2a00:1450::9", sharedAddress, IPPROTO_UDP, 5555, 443, bytes);
    std::copy(payload.begin(), payload.end(), frame.begin() + sizeof(ethhdr) + sizeof(ipv6hdr) + sizeof(udphdr));
    auto *udp = reinterpret_cast<udphdr *>(frame.data() + sizeof(ethhdr) + sizeof(ipv6hdr));
    udp->check = 0;
    udp->check = htons(uint16_t(~sumSegment6(frame.data() + sizeof(ethhdr), IPPROTO_UDP, reinterpret_cast<uint8_t *>(udp), ntohs(udp->len))));
    return frame;
  }
};

void testOwnAddress(void)
{
  Object balancer("balancer.ebpf.o");
  if (balancer.object == nullptr) return;
  constexpr const char *gateway = "2001:db8:2:ffff::1";
  constexpr const char *own = "2001:db8:2:ffff:0:1:0:2a";
  joinGateway(balancer, gateway);
  switchboard_owned_routable_prefix6_key prefix = {};
  prefix.prefixlen = 96;
  std::memcpy(prefix.addr, address6(own).data(), 12);
  balancer.set("owned_pfx6", prefix, uint8_t(SWITCHBOARD_OWNED_SHARED));
  portal_definition portal = {};
  std::memcpy(portal.addr6, address6(own).data(), 16);
  portal.proto = IPPROTO_UDP;
  portal.port = htons(443);
  portal_meta meta = {};
  meta.slot = 7;
  balancer.set("ext_portals", portal, meta);

  // A single target on the other machine of this cluster.
  const container_id target = {{2, 0x0b, 0x0b, 0x02, 3}, true};
  const int ring = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(uint32_t), sizeof(target), RING_SIZE, nullptr);
  bool ready = ring >= 0;
  for (uint32_t i = 0; ready && i < RING_SIZE; ++i) ready = bpf_map_update_elem(ring, &i, &target, BPF_ANY) == 0;
  if (ready) balancer.set("cid_rings", meta.slot, ring);
  if (ring >= 0) ::close(ring);
  if (!ready) return expect(false, "client: prepare the cluster address ring");
  switchboard_wormhole_target_key binding = {};
  binding.slot = meta.slot;
  std::memcpy(binding.container, target.value, sizeof(target.value));
  balancer.set("wh_targets", binding, __be16(htons(8443)));

  auto send = [&](const char *address) {
    return runXDP(balancer, packet6("2001:db8:900::9", address, IPPROTO_UDP, 5555, 443, 8));
  };
  const Result routed = send(own);
  constexpr size_t offset = sizeof(ethhdr) + sizeof(ipv6hdr);
  switchboard_wormhole_overlay_header header = {};
  if (routed.frame.size() >= offset + sizeof(header)) std::memcpy(&header, routed.frame.data() + offset, sizeof(header));
  expect(routed.verdict == XDP_TX && switchboardWormholeOverlayHeaderValid(&header) &&
             std::memcmp(header.container, target.value, sizeof(target.value)) == 0,
         "client: the cluster address finds its wormhole");
  const uint64_t malformed = balancer.counted(SWITCHBOARD_FLEET_MALFORMED);
  expect(send(gateway).verdict == XDP_DROP && balancer.counted(SWITCHBOARD_FLEET_MALFORMED) == malformed + 1,
         "client: the gateway still expects a fleet wrapper");
}

void testClient(void)
{
  Object routerA("host.ingress.router.ebpf.o"), balancerA("balancer.ebpf.o"), balancerB("balancer.ebpf.o");
  if (routerA.object == nullptr || balancerA.object == nullptr || balancerB.object == nullptr) return;
  SharedPortal portal;
  switchboard_fleet_config configA = {};
  configA.tag = 1;
  std::memcpy(configA.gateway6, address6("2602:fac0:1:ffff::1").data(), 16);
  for (const Object *router : {&routerA, &balancerA})
  {
    router->set("lc_subnet", uint32_t(0), subnetOf(1, 0x0a, 0x0a, 0x01));
    router->set("flt_config", uint32_t(0), configA);
    portal.open(*router, true);
    portal.open(*router, false);
  }
  routerA.set("flt_send", uint32_t(2), sendRow(epochNow() - 1));
  joinGateway(balancerB);
  portal.open(balancerB, true);
  portal.open(balancerB, false);

  constexpr std::array<uint8_t, 5> serverB = {2, 0x0b, 0x0b, 0x01, 0x02}, serverC = {3, 0x0c, 0x0c, 0x01, 0x02};
  switchboard_wormhole_target_key target = {};
  target.slot = 7;
  std::memcpy(target.container, serverB.data(), 5);
  balancerB.set("wh_targets", target, __be16(htons(8443)));

  for (const bool ipv6 : {true, false})
  {
    const std::string name = ipv6 ? "client ipv6: " : "client ipv4: ";
    const Bytes frame = portal.packet(serverB, ipv6);
    const Result first = runXDP(balancerA, frame);
    expect(first.verdict == XDP_PASS && first.frame == frame, name + "the wrong cluster's balancer hands the packet to host ingress");
    const Result sent = runSKB(routerA, "host_ingress", frame);
    const auto wrapped = readWrapper(sent.frame);
    expect(sent.verdict == TC_ACT_REDIRECT && sent.mark == SWITCHBOARD_FLEET_WRAPPED_SKB_MARK && wrapped && wrapped->inner == networkPacket(frame) &&
               wrapped->wrap->version_kind == switchboardFleetWrapVersionKind(SWITCHBOARD_FLEET_WRAP_CLIENT),
           name + "host ingress forwards it to the cluster the connection ID names");
    expect(wrapped && sumSegment6(reinterpret_cast<const uint8_t *>(wrapped->outer), IPPROTO_UDP, reinterpret_cast<const uint8_t *>(wrapped->udp),
                                  ntohs(wrapped->udp->len)) == 0xffff,
           name + "with a right UDP checksum");
    const Result arrived = runXDP(balancerB, sent.frame);
    expect(arrived.verdict == XDP_PASS && networkPacket(arrived.frame) == networkPacket(frame) &&
               reinterpret_cast<const ethhdr *>(arrived.frame.data())->h_proto == htons(ipv6 ? ETH_P_IPV6 : ETH_P_IP),
           name + "the right cluster unwraps it and serves it");
    const uint64_t refused = balancerB.counted(SWITCHBOARD_FLEET_NOT_OURS);
    expect(runXDP(balancerB, wrapperAround(portal.packet(serverC, ipv6), SWITCHBOARD_FLEET_WRAP_CLIENT, epochNow())).verdict == XDP_DROP &&
               balancerB.counted(SWITCHBOARD_FLEET_NOT_OURS) == refused + 1,
           name + "a forwarded packet for a third cluster is dropped, not forwarded again");
    expect(runSKB(routerA, "host_ingress", portal.packet(serverC, ipv6)).verdict == TC_ACT_SHOT, name + "a cluster the fleet does not have gets nothing");
  }
  expect(runXDP(balancerB, wrapperAround(packet6("2a00:1450::9", sharedAddress, IPPROTO_TCP, 5555, 443, 9), SWITCHBOARD_FLEET_WRAP_CLIENT, epochNow())).verdict == XDP_DROP,
         "client: only packets of QUIC connections are accepted from another cluster");
  expect(runXDP(balancerB, wrapperAround(packet6("2a00:1450::9", "2602:fac0:2:1::5", IPPROTO_UDP, 5555, 53, 9), SWITCHBOARD_FLEET_WRAP_CLIENT, epochNow())).verdict == XDP_DROP,
         "client: and only to an open address");
}

// Nanoseconds of the programs for one packet, against the same-cluster path.
int measure(void)
{
  Object egress("container.egress.router.ebpf.o"), router("host.ingress.router.ebpf.o"), balancer("balancer.ebpf.o");
  if (egress.object == nullptr || router.object == nullptr || balancer.object == nullptr) return EXIT_FAILURE;
  joinSender(egress);
  joinGateway(router);
  joinGateway(balancer);
  router.set("ct_dev_map", uint32_t(2), uint32_t(1));
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
  std::memcpy(route.source6, address6("2001:db8:a::1").data(), 16);
  std::memcpy(route.next_hop6, address6("2001:db8:a::2").data(), 16);
  egress.set("ovl_mach_full", machineKey(1, 0x0a0a02), route);
  grant(egress, containerA, containerB, 0, 5432, CONTAINER_TCP_GRANT_STANDING);
  switchboard_overlay_config overlay = {};
  overlay.container_network_enabled = 1;
  router.set("ovl_config", uint32_t(0), overlay);

  auto median = [](auto&& run) {
    std::vector<uint32_t> samples;
    for (uint32_t index = 0; index < 50000; ++index) samples.push_back(run().nanoseconds);
    std::nth_element(samples.begin(), samples.begin() + samples.size() / 2, samples.end());
    return samples[samples.size() / 2];
  };
  for (const size_t payload : {size_t(64), size_t(innerMTU - 60)})
  {
    const Bytes same = packet6(containerA, "fdf8:d94c:7c33:e26e:ca4b:f501:a0a:202", IPPROTO_TCP, 40000, 5432, payload, 0x10);
    const Bytes other = packet6(containerA, containerB, IPPROTO_TCP, 40000, 5432, payload, 0x10);
    const Bytes near = wrapperAround(other, SWITCHBOARD_FLEET_WRAP_CONTAINER, epochNow());
    const Bytes far = wrapperAround(packet6(containerA, containerBFar, IPPROTO_TCP, 40000, 5432, payload, 0x10), SWITCHBOARD_FLEET_WRAP_CONTAINER, epochNow());
    if (runSKB(egress, "ct_egress", same).verdict != netkitPass || runSKB(egress, "ct_egress", other).verdict != netkitPass ||
        runSKB(router, "host_ingress", near).verdict != TC_ACT_REDIRECT || runXDP(balancer, far).verdict != XDP_TX) return EXIT_FAILURE;
    std::printf("payload %4zu: send same cluster %u ns, other cluster %u ns; gateway delivers %u ns, relays in XDP %u ns, in TC %u ns\n", payload,
                median([&] { return runSKB(egress, "ct_egress", same); }), median([&] { return runSKB(egress, "ct_egress", other); }),
                median([&] { return runSKB(router, "host_ingress", near); }), median([&] { return runXDP(balancer, far); }),
                median([&] { return runSKB(router, "host_ingress", far); }));
  }
  return EXIT_SUCCESS;
}

} // namespace

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"measure"}) == false) return 2;
  if (const char *allow = std::getenv("PRODIGY_DEV_ALLOW_BPF_ATTACH"); allow == nullptr || std::strcmp(allow, "1") != 0)
  {
    std::fprintf(stderr, "SKIP: this unit loads BPF programs; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 only inside an isolated network namespace\n");
    return 77;
  }
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only != nullptr && std::strcmp(only, "measure") == 0) return measure();
  testWrap();
  testGrants();
  testGateway();
  testGatewayXDP();
  testHostEgress();
  testOwnAddress();
  testClient();
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
