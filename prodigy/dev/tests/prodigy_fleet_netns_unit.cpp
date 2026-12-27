// Two clusters in network namespaces of their own, joined by a router that
// stands for the internet. Containers of the two exchange real TCP through the
// programs a Neuron attaches, so this covers what BPF_PROG_TEST_RUN cannot:
// checksums left to the device, forwarding, delivery of Packet Too Big, and the
// source address the machine's own routes give. It enters namespaces of its own before
// it touches the network. It is not a test cluster: no Neuron runs, and of a
// Brain only what the clusters of a fleet settle between them.
//
//   machine a (cluster 1) -- net (router) -- bridge -- machine b (cluster 2, the gateway)
//                                                  \-- machine c (cluster 2, behind it)

#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/dev/tests/prodigy_fleet_brain_fixture.h>

#include <bpf/libbpf.h>
#include <ebpf/common/structs.h>

#include <prodigy/neuron/neuron.h>
#include <prodigy/quic.cid.generator.h>
#include <switchboard/common/balancer.policy.h>
#include <switchboard/common/fleet.route.h>
#include <switchboard/kernel/structs.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/ipv6.h>
#include <memory>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sched.h>
#include <string>
#include <sys/mount.h>
#include <thread>
#include <vector>

namespace {

constexpr uint16_t servicePort = 5432;
constexpr uint32_t innerMTU = 1444, containerMTU = 2900;

std::atomic<int> failures {0};

bool expect(bool condition, const std::string& name)
{
  std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name.c_str());
  if (!condition) failures += 1;
  return condition;
}

[[noreturn]] void broken(const std::string& what)
{
  std::fprintf(stderr, "FAIL: %s: %s\n", what.c_str(), std::strerror(errno));
  std::exit(EXIT_FAILURE);
}

void enter(const char *space)
{
  const int fd = ::open((std::string("/run/netns/") + space).c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0 || ::setns(fd, CLONE_NEWNET) != 0) broken(std::string("enter ") + space);
  ::close(fd);
}

// Runs in the namespace, on a thread of its own.
template <typename Work>
void in(const char *space, Work&& work)
{
  std::thread([&] { enter(space); work(); }).join();
}

void shell(const std::string& command)
{
  if (std::system(command.c_str()) != 0) broken(command);
}

void ip(const char *space, const std::string& arguments)
{
  shell(std::string("ip -n ") + space + " " + arguments);
}

void writeFile(const char *space, const std::string& path, const std::string& value)
{
  in(space, [&] {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0 || ::write(fd, value.data(), value.size()) != ssize_t(value.size())) broken(path);
    ::close(fd);
  });
}

uint32_t indexOf(const char *space, const char *device)
{
  uint32_t index = 0;
  in(space, [&] { index = if_nametoindex(device); });
  if (index == 0) broken(std::string("no device ") + device);
  return index;
}

std::array<uint8_t, 6> macOf(const char *space, const char *device)
{
  std::array<uint8_t, 6> mac = {};
  in(space, [&] {
    ifreq request = {};
    std::strncpy(request.ifr_name, device, IFNAMSIZ - 1);
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (::ioctl(fd, SIOCGIFHWADDR, &request) != 0) broken("mac");
    ::close(fd);
    std::memcpy(mac.data(), request.ifr_hwaddr.sa_data, 6);
  });
  return mac;
}

std::array<uint8_t, 16> address6(const std::string& text)
{
  std::array<uint8_t, 16> bytes = {};
  if (inet_pton(AF_INET6, text.c_str(), bytes.data()) != 1) std::abort();
  return bytes;
}

uint128_t address(const std::string& text)
{
  uint128_t value = 0;
  std::memcpy(&value, address6(text).data(), 16);
  return value;
}

template <typename Key, typename Value>
void set(BPFProgram& program, const char *map, const Key& key, const Value& value)
{
  bool written = false;
  String name(map);
  program.openMap(name, [&](int fd) { written = fd >= 0 && bpf_map_update_elem(fd, &key, &value, BPF_ANY) == 0; });
  if (!written) broken(std::string("write ") + map);
}

uint64_t counted(BPFProgram& program, uint32_t counter)
{
  std::vector<uint64_t> values(static_cast<size_t>(libbpf_num_possible_cpus()));
  program.openMap("flt_count"_ctv, [&](int fd) { (void)bpf_map_lookup_elem(fd, &counter, values.data()); });
  uint64_t total = 0;
  for (uint64_t value : values) total += value;
  return total;
}

void lend(bpf_object *object, Vector<int>& borrowed, BPFProgram& from, const char *map)
{
  String name(map);
  from.openMap(name, [&](int fd) {
    borrowed.push_back(::dup(fd));
    if (bpf_map__reuse_fd(bpf_object__find_map_by_name(object, map), borrowed.back()) != 0) broken(std::string("share ") + map);
  });
}

// `flows` lends the program its map of open connections, as the two programs of
// one container share it. `host` lends the owners of public flows, which every
// program of a machine shares.
void load(BPFProgram& program, const char *file, const char *name, BPFProgram *flows = nullptr, BPFProgram *host = nullptr)
{
  String path(PRODIGY_TEST_BINARY_DIR);
  path.append("/"_ctv);
  path.append(file);
  String entry(name);
  const bool loaded = program.load(path, entry, [&](bpf_object *object, Vector<int>& borrowed) {
    if (flows) lend(object, borrowed, *flows, "ct_tcp_flows");
    if (host)
      for (const char *map : {"wh_targets", "wh_flows", "wh_pending", "wh_quic"}) lend(object, borrowed, *host, map);
  });
  if (!loaded) broken(std::string("load ") + file);
}

int attach(BPFProgram& program, uint32_t ifindex, bpf_attach_type type)
{
  const int link = bpf_link_create(program.prog_fd, int(ifindex), type, nullptr);
  if (link < 0) broken("attach");
  return link;
}

struct Machine {
  const char *space;
  uint8_t tag;
  uint8_t number; // the last byte of its machine identity
  std::string site;
  BPFProgram ingress = {}, egress = {}, balancer = {};
  ProdigyFleetDatapath fleet;
  int balancerLink = -1;

  local_container_subnet6 subnet(void) const
  {
    local_container_subnet6 subnet = {};
    subnet.dpfx = tag;
    subnet.mpfx[0] = subnet.mpfx[1] = 0x0b;
    subnet.mpfx[2] = number;
    return subnet;
  }

  std::string container(uint8_t fragment) const
  {
    char text[64];
    std::snprintf(text, sizeof(text), "fdf8:d94c:7c33:e26e:ca4b:f5%02x:b0b:%02x%02x", tag, number, fragment);
    return text;
  }

  template <typename Work>
  void eachProgram(Work&& work)
  {
    for (BPFProgram *program : {&ingress, &egress, &balancer}) work(*program);
  }
};

void joinCluster(BPFProgram& program, const Machine& machine)
{
  set(program, "lc_subnet", uint32_t(0), machine.subnet());
  switchboard_overlay_config overlay = {};
  overlay.container_network_enabled = 1;
  set(program, "ovl_config", uint32_t(0), overlay);
}

void knowLink(BPFProgram& program, const Machine& machine)
{
  set(program, "mac_map", uint32_t(0), macOf(machine.space, "eth0"));
  set(program, "gw_mac_map", uint32_t(0), macOf("net", machine.tag == 1 ? "wa" : "br0"));
}

// How `from`'s programs reach a sibling machine on the same link.
void reachSibling(BPFProgram& program, const Machine& from, const Machine& to)
{
  switchboard_overlay_machine_route_key key = {};
  key.fragment = switchboardMakeOverlayMachineIdentity(to.tag, 0x0b0b00u | to.number);
  switchboard_overlay_machine_route route = {};
  route.family = SWITCHBOARD_OVERLAY_ROUTE_FAMILY_IPV6;
  route.use_gateway_mac = SWITCHBOARD_OVERLAY_ROUTE_ACTION_DIRECT_MAC;
  std::memcpy(route.next_hop_mac, macOf(to.space, "eth0").data(), 6);
  std::memcpy(route.source6, address6(from.site).data(), 16);
  std::memcpy(route.next_hop6, address6(to.site).data(), 16);
  set(program, "ovl_mach_full", key, route);
}

void startMachine(Machine& machine, bool balancer)
{
  load(machine.ingress, "host.ingress.router.ebpf.o", "host_ingress");
  load(machine.egress, "host.egress.router.ebpf.o", "host_egress");
  load(machine.balancer, "balancer.ebpf.o", "bal_ingress");
  machine.eachProgram([&](BPFProgram& program) { joinCluster(program, machine); });
  machine.eachProgram([&](BPFProgram& program) { knowLink(program, machine); });
  const uint32_t device = indexOf(machine.space, "eth0");
  in(machine.space, [&] {
    (void)attach(machine.ingress, device, BPF_TCX_INGRESS);
    (void)attach(machine.egress, device, BPF_TCX_EGRESS);
    if (balancer) machine.balancerLink = attach(machine.balancer, device, BPF_XDP);
  });
}

void becomeSiblings(Machine& one, Machine& other)
{
  for (auto [from, to] : {std::pair(&one, &other), std::pair(&other, &one)})
  {
    from->eachProgram([&](BPFProgram& program) { reachSibling(program, *from, *to); });
    switchboard_overlay_ingress_peer6_key peer = {};
    std::memcpy(peer.source, address6(to->site).data(), 16);
    std::memcpy(peer.destination, address6(from->site).data(), 16);
    set(from->ingress, "ovl_peer6", peer, uint8_t(1));
  }
}

struct Pod {
  Machine& machine;
  std::string space;
  uint8_t fragment;
  std::string self;
  BPFProgram primary = {}, peer = {};

  Pod(Machine& onMachine, uint8_t withFragment)
      : machine(onMachine), space(std::string("c") + onMachine.space + char('0' + withFragment)), fragment(withFragment), self(onMachine.container(withFragment))
  {
    shell("ip netns add " + space);
    ip(space.c_str(), "link set lo up");
    in(machine.space, [&] {
      NetkitPair pair; // its netlink socket belongs to the namespace it is made in
      String name(space.c_str());
      pair.setNames(name);
      std::atomic<pid_t> holder {0};
      std::atomic<bool> made {false};
      std::thread inside([&] { enter(space.c_str()); holder = gettid(); while (!made) usleep(1000); });
      while (holder == 0) usleep(1000);
      // As Container::setupNetwork makes it.
      pair.createPair(holder, NETKIT_SCRUB_NONE, NETKIT_SCRUB_NONE);
      made = true;
      inside.join();
    });
    const std::string host = space + "_netkit0", inner = space + "_netkit1";
    // As Container::applyHostMTUToNetkitPair: the stack hands over single segments.
    const std::string size = std::to_string(containerMTU), budget = " mtu " + size + " gso_max_size " + size + " gso_max_segs 1 up";
    ip(machine.space, "link set " + host + budget);
    ip(space.c_str(), "link set " + inner + budget);
    ip(space.c_str(), "-6 addr add " + self + "/128 dev " + inner + " nodad");
    ip(space.c_str(), "-6 route add default dev " + inner);
    ip(machine.space, "-6 route add " + self + "/128 dev " + host);

    load(peer, "container.egress.router.declared.ebpf.o", "ct_egress", nullptr, &machine.ingress);
    load(primary, "container.ingress.router.declared.ebpf.o", "ct_ingress", &peer, &machine.ingress);
    limitTo(CONTAINER_NETWORK_DECLARED_ONLY);
    set(primary, "lc_subnet", uint32_t(0), machine.subnet());
    joinCluster(peer, machine);
    knowLink(peer, machine);
    const uint32_t device = indexOf(machine.space, host.c_str());
    in(machine.space, [&] {
      (void)attach(primary, device, prodigyContainerIngressNetkitAttachType());
      (void)attach(peer, device, prodigyContainerEgressNetkitAttachType());
    });
    for (BPFProgram *program : {&machine.ingress, &machine.balancer}) set(*program, "ct_dev_map", uint32_t(fragment), device);
  }

  void limitTo(uint8_t mode)
  {
    container_network_policy policy = {};
    policy.mode = mode;
    policy.interContainerMTU = containerMTU;
    policy.containerFragment = fragment;
    set(primary, "ct_net_policy", uint32_t(0), policy);
    set(peer, "ct_net_policy", uint32_t(0), policy);
  }

  flow_key grant(const Pod& other, bool advertisement) const
  {
    return ProdigyFleetGrants::key(address6(self).data(), address(other.self), servicePort, advertisement);
  }
};

// What pairing two containers does in their programs. `subscriber` dials.
void pairUp(Pod& subscriber, Pod& advertiser)
{
  if (subscriber.machine.tag == advertiser.machine.tag)
  {
    container_service_peer peer = {};
    std::memcpy(peer.address, address6(advertiser.self).data(), 16);
    peer.port = htons(servicePort);
    set(subscriber.peer, "ct_sub_targets", peer, uint8_t(1));
    std::memcpy(peer.address, address6(subscriber.self).data(), 16);
    set(advertiser.primary, "ct_adv_sources", peer, uint8_t(1));
    return;
  }
  for (Pod *pod : {&subscriber, &advertiser})
    for (BPFProgram *program : {&pod->primary, &pod->peer})
      if (!ProdigyFleetGrants::install(program, pod->grant(pod == &subscriber ? advertiser : subscriber, pod == &advertiser))) broken("grant");
}

uint32_t sumBytes(const uint8_t *data, size_t bytes, uint32_t sum = 0)
{
  for (size_t index = 0; index < bytes; ++index) sum += (index & 1) ? data[index] : uint32_t(data[index]) << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return sum;
}

// Looks at every packet that crosses the internet link.
class Wire {
  std::atomic<bool> stop {false};
  std::thread watcher;

public:

  uint64_t wrapped = 0, client = 0, checksummed = 0, wrongChecksum = 0, bare = 0, other = 0, innerWrong = 0;
  uint32_t largest = 0;

  Wire()
  {
    std::atomic<bool> ready {false};
    watcher = std::thread([&, this] {
      enter("net");
      const int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
      sockaddr_ll at = {};
      at.sll_family = AF_PACKET;
      at.sll_protocol = htons(ETH_P_ALL);
      at.sll_ifindex = int(if_nametoindex("wa"));
      const int room = 64 << 20;
      (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &room, sizeof(room));
      const timeval wait = {0, 50'000};
      (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
      if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr *>(&at), sizeof(at)) != 0) broken("watch the wire");
      ready = true;
      std::vector<uint8_t> frame(70'000);
      while (true)
      {
        const ssize_t bytes = ::recv(fd, frame.data(), frame.size(), 0);
        if (bytes > 0) look(frame.data(), size_t(bytes));
        else if (stop) break;
      }
      ::close(fd);
    });
    while (!ready) usleep(1000);
  }

  void look(const uint8_t *frame, size_t bytes)
  {
    const auto *ip = reinterpret_cast<const ipv6hdr *>(frame + sizeof(ethhdr));
    if (bytes < sizeof(ethhdr) + sizeof(ipv6hdr) || reinterpret_cast<const ethhdr *>(frame)->h_proto != htons(ETH_P_IPV6) || ip->nexthdr == IPPROTO_ICMPV6 ||
        ip->nexthdr == IPPROTO_HOPOPTS) return;
    const auto *udp = reinterpret_cast<const udphdr *>(ip + 1);
    if (ip->saddr.s6_addr[0] == 0xfd || ip->daddr.s6_addr[0] == 0xfd) { bare += 1; return; }
    if (ip->nexthdr != IPPROTO_UDP || udp->dest != htons(SWITCHBOARD_FLEET_WRAP_PORT)) { other += 1; return; }
    wrapped += 1;
    largest = std::max(largest, uint32_t(bytes - sizeof(ethhdr)));
    const auto *wrap = reinterpret_cast<const switchboard_fleet_wrap *>(udp + 1);
    if (wrap->version_kind == switchboardFleetWrapVersionKind(SWITCHBOARD_FLEET_WRAP_CLIENT)) client += 1;
    if (udp->check != 0)
    {
      checksummed += 1;
      const uint32_t pseudo = sumBytes(reinterpret_cast<const uint8_t *>(&ip->saddr), 32) + ntohs(udp->len) + IPPROTO_UDP;
      if (sumBytes(reinterpret_cast<const uint8_t *>(udp), ntohs(udp->len), pseudo) != 0xffff) wrongChecksum += 1;
    }
    const auto *inner = reinterpret_cast<const ipv6hdr *>(wrap + 1);
    if (inner->version == 6 && inner->nexthdr == IPPROTO_TCP)
    {
      const uint16_t length = ntohs(inner->payload_len);
      if (sumBytes(reinterpret_cast<const uint8_t *>(inner + 1), length, sumBytes(reinterpret_cast<const uint8_t *>(&inner->saddr), 32) + length + IPPROTO_TCP) != 0xffff)
        innerWrong += 1;
    }
  }

  void finish(void)
  {
    if (!watcher.joinable()) return;
    usleep(100'000);
    stop = true;
    watcher.join();
  }

  ~Wire()
  {
    finish();
  }
};

struct Transfer {
  bool complete = false;
  double seconds = 0;
  uint32_t segment = 0; // what the sender's stack ended with

  double megabits(size_t bytes) const
  {
    return double(bytes) * 8 / 1e6 / seconds;
  }
};

sockaddr_in6 endpoint(const std::string& host, uint16_t port)
{
  sockaddr_in6 at = {};
  at.sin6_family = AF_INET6;
  at.sin6_port = htons(port);
  std::memcpy(&at.sin6_addr, address6(host).data(), 16);
  return at;
}

void limitWait(int fd, int seconds)
{
  const timeval wait = {seconds, 0};
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
  (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof(wait));
}

uint8_t patternAt(uint64_t position)
{
  return uint8_t(position * 131 + (position >> 11));
}

// The client dials the server, sends `bytes`, and gets as many back when
// `echo` is set; every byte is compared. `between` runs halfway.
Transfer transfer(Pod& client, Pod& server, size_t bytes, bool echo = false, int maximumSegment = 0, const std::function<void()>& between = {})
{
  std::atomic<int> listening {0};
  bool received = false;
  constexpr size_t chunk = 1 << 16;
  static const std::vector<uint8_t> pattern = [] {
    std::vector<uint8_t> bytes(chunk * 32);
    for (size_t at = 0; at < bytes.size(); ++at) bytes[at] = patternAt(at);
    return bytes;
  }();
  auto readAll = [&](int fd, size_t total) {
    std::vector<uint8_t> buffer(chunk);
    for (size_t at = 0; at < total;)
    {
      const size_t phase = at % pattern.size();
      const ssize_t got = ::recv(fd, buffer.data(), std::min({chunk, total - at, pattern.size() - phase}), 0);
      if (got <= 0 || std::memcmp(buffer.data(), pattern.data() + phase, size_t(got)) != 0) return false;
      at += size_t(got);
    }
    return true;
  };
  auto writeAll = [&](int fd, size_t total, bool interrupt) {
    for (size_t at = 0; at < total;)
    {
      if (interrupt && between && at >= total / 2) { between(); interrupt = false; }
      const size_t phase = at % pattern.size();
      const ssize_t sent = ::send(fd, pattern.data() + phase, std::min({chunk, total - at, pattern.size() - phase}), MSG_NOSIGNAL);
      if (sent <= 0) return false;
      at += size_t(sent);
    }
    return true;
  };
  std::thread serving([&] {
    enter(server.space.c_str());
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const int yes = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (maximumSegment != 0) (void)::setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &maximumSegment, sizeof(maximumSegment));
    limitWait(fd, 8);
    const sockaddr_in6 at = endpoint(server.self, servicePort);
    if (::bind(fd, reinterpret_cast<const sockaddr *>(&at), sizeof(at)) != 0 || ::listen(fd, 4) != 0) broken("listen");
    listening = 1;
    const int connection = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (connection >= 0)
    {
      limitWait(connection, 8);
      const uint8_t done = 1;
      received = readAll(connection, bytes) && (echo ? writeAll(connection, bytes, false) : ::send(connection, &done, 1, MSG_NOSIGNAL) == 1);
      ::close(connection);
    }
    ::close(fd);
  });
  while (listening == 0) usleep(1000);
  Transfer result;
  std::thread calling([&] {
    enter(client.space.c_str());
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    limitWait(fd, 8);
    const sockaddr_in6 at = endpoint(server.self, servicePort);
    if (::connect(fd, reinterpret_cast<const sockaddr *>(&at), sizeof(at)) == 0)
    {
      const auto start = std::chrono::steady_clock::now();
      uint8_t done = 0;
      result.complete = writeAll(fd, bytes, true) && (echo ? readAll(fd, bytes) : ::recv(fd, &done, 1, 0) == 1);
      result.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
      tcp_info info = {};
      socklen_t length = sizeof(info);
      (void)::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length);
      result.segment = info.tcpi_snd_mss;
    }
    ::close(fd);
  });
  calling.join();
  serving.join();
  result.complete = result.complete && received;
  return result;
}

void offload(const char *space, const char *device, bool on)
{
  const std::string state = on ? " on" : " off";
  shell(std::string("ip netns exec ") + space + " ethtool -K " + device + " tx" + state + " tso" + state + " gso" + state + " >/dev/null 2>&1");
}

// On some kernels, such as 7.1, a veth device never delivers what its peer sends
// with XDP_TX unless it runs an XDP program itself, even with GRO on.
void takeXDPFrames(const char *device)
{
  const bpf_insn pass[] = {{.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = XDP_PASS}, {.code = BPF_JMP | BPF_EXIT}};
  const int program = bpf_prog_load(BPF_PROG_TYPE_XDP, "peer_pass", "GPL", pass, std::size(pass), nullptr);
  // The link stays for as long as this process runs.
  if (program < 0 || bpf_link_create(program, int(if_nametoindex(device)), BPF_XDP, nullptr) < 0) broken("peer XDP program");
  ::close(program);
}

void buildNetwork(void)
{
  for (const char *space : {"net", "a", "b", "c"})
  {
    shell(std::string("ip netns add ") + space);
    ip(space, "link set lo up");
    writeFile(space, "/proc/sys/net/ipv6/conf/all/forwarding", "1");
    writeFile(space, "/proc/sys/net/ipv6/conf/default/accept_dad", "0");
  }
  ip("net", "link add br0 type bridge");
  ip("net", "link set br0 mtu 3000 up");
  ip("net", "-6 addr add 2001:db8:b::ff/64 dev br0 nodad");
  for (const char *machine : {"a", "b", "c"})
  {
    const std::string port = std::string("w") + machine;
    ip("net", "link add " + port + " type veth peer name eth0 netns " + machine);
    const bool lan = machine[0] != 'a';
    ip("net", "link set " + port + (lan ? " mtu 3000 master br0 up" : " mtu 1500 up"));
    // veth runs XDP in its driver up to this size.
    ip(machine, std::string("link set eth0 mtu ") + (lan ? "3000" : "1500") + " up");
    if (lan) in("net", [&] { takeXDPFrames(port.c_str()); });
  }
  ip("net", "-6 addr add 2001:db8:a::ff/64 dev wa nodad");
  ip("a", "-6 addr add 2001:db8:a::10/64 dev eth0 nodad");
  ip("b", "-6 addr add 2001:db8:b::1/64 dev eth0 nodad");
  ip("c", "-6 addr add 2001:db8:b::2/64 dev eth0 nodad");
  ip("a", "-6 route add default via 2001:db8:a::ff");
  for (const char *machine : {"b", "c"}) ip(machine, "-6 route add default via 2001:db8:b::ff");
  // What each cluster announces over BGP.
  ip("net", "-6 route add 2602:fac0:1::/48 via 2001:db8:a::10");
  ip("net", "-6 route add 2602:fac0:2::/48 via 2001:db8:b::1");
}

ProdigyFleetRouting routingOf(uint8_t tag, uint32_t mtu = innerMTU)
{
  const uint8_t other = tag == 1 ? 2 : 1;
  ProdigyFleetRouting routing = {};
  routing.generation = 1;
  routing.tag = tag;
  auto gateway = [](uint8_t of) { return IPAddress(of == 1 ? "2602:fac0:1:ffff::1" : "2602:fac0:2:ffff::1", true); };
  routing.gateway = gateway(tag);
  ProdigyFleetRoute route = {};
  route.tag = other;
  route.gateway = gateway(other);
  route.innerMTU = uint16_t(mtu);
  route.sendSecret.fill(uint8_t(0x40 + tag));
  route.receiveSecret.fill(uint8_t(0x40 + other));
  routing.routes.push_back(route);
  return routing;
}

void joinFleet(Machine& machine, std::initializer_list<Pod *> pods, const ProdigyFleetRouting& routing)
{
  bool synced = false;
  uint32_t unreachable = 0;
  std::array<uint8_t, 16> source = {};
  in(machine.space, [&] {
    synced = machine.fleet.adopt(routing, machine.tag);
    machine.fleet.refresh(Time::now<TimeResolution::ms>());
    unreachable = machine.fleet.unreachable();
    if (unreachable == 0) std::memcpy(source.data(), machine.fleet.sendRows()[0].second.source6, 16);
    synced = machine.fleet.syncHost(&machine.ingress, &machine.balancer) && synced;
    for (Pod *pod : pods) synced = machine.fleet.syncContainer(&pod->peer) && synced;
  });
  expect(synced && unreachable == 0 && source == address6(machine.site), std::string("machine ") + machine.space + " wraps from the address its site routes");
}

void joinFleet(Machine& machine, std::initializer_list<Pod *> pods, uint32_t mtu = innerMTU)
{
  joinFleet(machine, pods, routingOf(machine.tag, mtu));
}

// The address that every cluster of the fleet serves.
struct SharedAddress {
  static constexpr const char *text = "2602:fac0:0:1::443";
  static constexpr uint16_t port = 443, targetPort = 8443;
  static constexpr uint32_t slot = 7;

  static std::array<uint8_t, 5> containerOf(const Pod& pod)
  {
    return {pod.machine.tag, 0x0b, 0x0b, pod.machine.number, pod.fragment};
  }

  static void open(BPFProgram& program)
  {
    portal_definition portal = {};
    std::memcpy(portal.addr6, address6(text).data(), 16);
    portal.port = htons(port);
    portal.proto = IPPROTO_UDP;
    portal_meta meta = {};
    meta.flags = F_QUIC_PORTAL;
    meta.slot = slot;
    set(program, "ext_portals", portal, meta);
    bool balancer = false; // it looks only at packets for prefixes the cluster owns
    program.openMap("owned_pfx6"_ctv, [&](int fd) { balancer = fd >= 0; });
    switchboard_owned_routable_prefix6_key prefix = {};
    prefix.prefixlen = 64;
    std::memcpy(prefix.addr, address6(text).data(), 8);
    if (balancer) set(program, "owned_pfx6", prefix, uint8_t(SWITCHBOARD_OWNED_SHARED));
  }

  // Gives the program the keys that a Brain has, as Switchboard does.
  static void useKeys(BPFProgram& program, const Wormhole::QuicCidKeyState& keys)
  {
    for (const uint128_t material : keys.keyMaterialByIndex)
    {
      uint8_t key[16];
      wormholeQuicCidExtractKeyBytes(material, key);
      struct
      {
        uint32_t words[44];
      } schedule = {};
      if (!prodigyBuildQuicCidDecryptRoundKeys(key, schedule.words)) broken("connection-ID key");
      set(program, "quic_cid_dec", uint32_t(quicCidPortalDecryptMapIndex(slot, wormholeQuicCidKeyMaterialPhase(material))), schedule);
    }
  }

  // What the Neurons of the pod's cluster do when the pod serves the address.
  static void serve(Pod& pod, Machine& gateway)
  {
    const auto container = containerOf(pod);
    switchboard_wormhole_target_key target = {};
    target.slot = slot;
    std::memcpy(target.container, container.data(), container.size());
    for (BPFProgram *program : {&gateway.balancer, &gateway.ingress, &pod.machine.ingress}) set(*program, "wh_targets", target, __be16(htons(targetPort)));
    switchboard_wormhole_egress_key exposed = {};
    std::memcpy(exposed.container, container.data(), container.size());
    exposed.port = htons(targetPort);
    exposed.proto = IPPROTO_UDP;
    switchboard_wormhole_egress_binding binding = {};
    if (!switchboardBuildWormholeEgressBinding(IPAddress(text, true), port, IPPROTO_UDP, slot + 1, binding)) broken("wormhole binding");
    for (BPFProgram *program : {&pod.machine.ingress, &pod.primary, &pod.peer}) set(*program, "wh_egress", exposed, binding);
    // Only an unrestricted container may serve the public.
    pod.limitTo(CONTAINER_NETWORK_UNRESTRICTED);
  }

  // Whether `machine` holds a row for that phone and that pod in `map`.
  template <typename Row>
  static bool holds(Machine& machine, const char *map, const Pod& pod, const char *phone, uint16_t phonePort, Row& row)
  {
    flow_key reply = {};
    std::memcpy(reply.srcv6, address6(pod.self).data(), 16);
    std::memcpy(reply.dstv6, address6(phone).data(), 16);
    reply.port16[0] = htons(targetPort);
    reply.port16[1] = htons(phonePort);
    reply.proto = IPPROTO_UDP;
    const switchboard_wormhole_flow_key key = switchboardWormholeFlowMapKey(&reply, slot + 1);
    bool held = false;
    String name(map);
    machine.ingress.openMap(name, [&](int fd) { held = fd >= 0 && bpf_map_lookup_elem(fd, &key, &row) == 0; });
    return held;
  }
};

// The application in a container: answers each packet with the same one, whose
// first byte is then the tag of its cluster.
class Answering {
  std::atomic<bool> stop {false};
  std::thread server;

public:

  explicit Answering(const Pod& pod)
  {
    std::atomic<bool> listening {false};
    server = std::thread([&] {
      const uint8_t tag = pod.machine.tag;
      enter(pod.space.c_str());
      const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      const timeval wait = {0, 50'000};
      (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
      const sockaddr_in6 at = endpoint(pod.self, SharedAddress::targetPort);
      if (::bind(fd, reinterpret_cast<const sockaddr *>(&at), sizeof(at)) != 0) broken("serve the shared address");
      listening = true;
      while (!stop)
      {
        uint8_t packet[1500];
        sockaddr_in6 from = {};
        socklen_t length = sizeof(from);
        const ssize_t bytes = ::recvfrom(fd, packet, sizeof(packet), 0, reinterpret_cast<sockaddr *>(&from), &length);
        if (bytes <= 0) continue;
        packet[0] = tag;
        (void)::sendto(fd, packet, size_t(bytes), 0, reinterpret_cast<const sockaddr *>(&from), length);
      }
      ::close(fd);
    });
    while (!listening) usleep(1000);
  }

  ~Answering()
  {
    stop = true;
    server.join();
  }
};

// Where the network of a phone brings its packets: each network has a cluster
// that is nearest to it.
struct PhoneNetwork {
  const char *phone; // its address there
  const char *table;
  const char *nearest;
};

constexpr PhoneNetwork nearCluster1 = {"2001:db8:1::5", "101", "2001:db8:a::10"}, nearCluster2 = {"2001:db8:2::5", "102", "2001:db8:b::1"};

// Connection IDs that the container of a cluster gives out with one key.
struct Issuer {
  std::array<uint8_t, 5> container;
  ProdigyQuicCidEncryptor encryptor = {};
  uint32_t nonce = 11;

  Issuer(const std::array<uint8_t, 5>& container, const Wormhole::QuicCidKeyState& keys) : container(container)
  {
    uint8_t key[16];
    wormholeQuicCidExtractKeyBytes(keys.keyMaterialByIndex[keys.activeKeyIndex], key);
    if (!encryptor.setKey(key)) broken("connection-ID key");
  }
};

// One cluster as its phones see it: its own Brain with the real fleet links, and
// containers of the QUIC application at the shared address.
class ServingCluster {
  std::vector<std::unique_ptr<Answering>> applications;

public:

  Machine& gateway;
  std::vector<BPFProgram *> programs; // that open connection IDs
  Fixture f;
  Host host;

  ServingCluster(Machine& gateway, std::initializer_list<Pod *> pods) : gateway(gateway), programs {&gateway.ingress, &gateway.balancer}, host(f.brain, gateway.tag)
  {
    f.brain.fleetClients.attach(host.control, [this] { host.control.reconcile(); });
    f.deployment.plan.wormholes.clear();
    f.deployment.plan.wormholes.push_back(sharedQuicWormhole(IPAddress(SharedAddress::text, true)));
    for (Pod *pod : pods)
      if (&pod->machine != &gateway) programs.push_back(&pod->machine.ingress);
    for (BPFProgram *program : programs) SharedAddress::open(*program);
    for (Pod *pod : pods)
    {
      SharedAddress::serve(*pod, gateway);
      applications.push_back(std::make_unique<Answering>(*pod));
    }
  }

  ~ServingCluster()
  {
    f.brain.fleetClients.attach(f.links, {});
    f.brain.deployments.clear();
  }

  // Joins with the other clusters and makes the links to them from its gateway.
  bool join(const SignedFleet& fleet)
  {
    IPAddress link = {};
    if (!prodigyFleetLinkAddress(fleet.roster.aggregate, gateway.tag, link)) return false;
    char text[INET6_ADDRSTRLEN] = {};
    (void)inet_ntop(AF_INET6, link.v6, text, sizeof(text));
    ip(gateway.space, std::string("-6 addr add ") + text + "/128 dev lo nodad preferred_lft 0");
    bool joined = false;
    in(gateway.space, [&] {
      thisBrain = &f.brain;
      joined = fleet.configure(host);
    });
    return joined;
  }

  // As a Brain admits and starts the application.
  void deploy(int64_t wallMs)
  {
    thisBrain = &f.brain;
    DeploymentPlan& plan = f.deployment.plan;
    (void)f.brain.prepareDeploymentPlanWormholeQuicCidState(plan, wallMs);
    f.brain.deployments.insert_or_assign(plan.config.deploymentID(), &f.deployment);
    f.container.wormholes = plan.wormholes;
    f.deploy();
  }

  void rotate(int64_t wallMs)
  {
    thisBrain = &f.brain;
    (void)f.brain.refreshDeploymentWormholeQuicCidState(&f.deployment, wallMs, true);
  }

  bool linked(void) const { return host.control.fleetPeerConnected(gateway.tag == 1 ? 2 : 1); }

  const Wormhole::QuicCidKeyState& keys(void) const { return f.deployment.plan.wormholes[0].quicCidKeyState; }

  Issuer issuer(const Pod& pod) const { return Issuer(SharedAddress::containerOf(pod), f.container.wormholes[0].quicCidKeyState); }

  void publishKeys(void)
  {
    for (BPFProgram *program : programs) SharedAddress::useKeys(*program, keys());
  }
};

struct Call {
  uint8_t cluster = 0; // whose container answered, 0 without an answer
  uint32_t answers = 0;
  uint16_t port = 0; // the phone's
};

// A phone in that network sends `count` packets of one connection, each after
// the answer to the one before.
Call talk(Issuer& issuer, const PhoneNetwork& network, uint32_t count)
{
  Call call;
  in("net", [&] {
    const sockaddr_in6 to = endpoint(SharedAddress::text, SharedAddress::port);
    sockaddr_in6 self = endpoint(network.phone, 0);
    socklen_t length = sizeof(self);
    const ProdigyQuicCID cid = prodigyGenerateQuicCID(issuer.encryptor, issuer.container.data(), &issuer.nonce, reinterpret_cast<const sockaddr *>(&to));
    const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    limitWait(fd, 2);
    // A connected socket takes answers from the shared address only.
    if (::bind(fd, reinterpret_cast<const sockaddr *>(&self), sizeof(self)) != 0 || ::connect(fd, reinterpret_cast<const sockaddr *>(&to), sizeof(to)) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr *>(&self), &length) != 0) broken("reach the shared address");
    call.port = ntohs(self.sin6_port);
    for (uint32_t index = 0; index < count; ++index)
    {
      uint8_t packet[1200] = {0x40}, answer[1500]; // a short header, then the connection ID
      std::memcpy(packet + 1, cid.id, cid.id_len);
      packet[sizeof(packet) - 1] = uint8_t(index);
      if (::send(fd, packet, sizeof(packet), 0) != ssize_t(sizeof(packet)) || ::recv(fd, answer, sizeof(answer), 0) != ssize_t(sizeof(packet)) ||
          std::memcmp(packet + 1, answer + 1, sizeof(packet) - 1) != 0) break;
      call.cluster = answer[0];
      call.answers += 1;
    }
    ::close(fd);
  });
  return call;
}

uint8_t ask(Issuer& issuer, const PhoneNetwork& network)
{
  return talk(issuer, network, 1).cluster;
}

// Anycast brings the packets of a phone that changed networks to the cluster
// that does not have its connection. That cluster has to open the connection ID
// with the keys that its own Brain has.
void phonesMoveBetweenClusters(Machine& a, Machine& b, Machine& c)
{
  Pod podA(a, 4), podB(b, 5), podC(c, 6); // podC is behind the gateway of cluster 2
  offload(a.space, "eth0", false); // so that Wire sees finished checksums
  // The phone fills in its checksums itself: a virtual device would leave them
  // to the next one, which cannot once XDP has sent the packet on.
  for (const char *port : {"wa", "wb", "wc", "br0"}) offload("net", port, false);
  for (const PhoneNetwork& network : {nearCluster1, nearCluster2})
  {
    ip("net", std::string("-6 addr add ") + network.phone + "/128 dev lo nodad");
    ip("net", std::string("-6 rule add from ") + network.phone + " lookup " + network.table);
    ip("net", std::string("-6 route add 2602:fac0::/48 via ") + network.nearest + " table " + network.table);
  }
  // Every public machine runs the balancer.
  const uint32_t device = indexOf(a.space, "eth0");
  int balancer = -1;
  in(a.space, [&] { balancer = attach(a.balancer, device, BPF_XDP); });

  // The internet between the Brains, apart from that between the gateways.
  auto linksReach = [](bool reach) {
    for (const char *link : {"2602:fac0:1:ffff::2", "2602:fac0:2:ffff::2"})
      ip("net", std::string("-6 route ") + (reach ? "del" : "add") + " blackhole " + link + "/128");
  };
  linksReach(false);

  const SignedFleet fleet(IPPrefix("2602:fac0::", true, 40), 2);
  ServingCluster one(a, {&podA}), two(b, {&podB, &podC});
  auto until = [&](const std::function<bool()>& done, int64_t limitMs) {
    for (const int64_t endMs = Time::msSinceBoot() + limitMs; Time::msSinceBoot() < endMs; usleep(20'000))
    {
      one.host.turn();
      two.host.turn();
      if (done()) return true;
    }
    return false;
  };
  auto same = [&] { return prodigyQuicKeysEqual(one.keys(), two.keys()); };
  auto publish = [&] { one.publishKeys(); two.publishKeys(); };

  expect(one.join(fleet) && two.join(fleet), "two clusters join a fleet before they reach each other");
  joinFleet(a, {&podA}, one.host.routing);
  joinFleet(b, {&podB}, two.host.routing);
  joinFleet(c, {&podC}, two.host.routing);
  expect(until([&] { return one.f.shared() != nullptr && two.f.shared() != nullptr; }, 5'000), "and each has the shared addresses");
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  two.deploy(nowMs - 2000);
  one.deploy(nowMs - 1000);
  publish();
  Issuer first = two.issuer(podB);
  expect(!same() && ask(first, nearCluster2) == 2, "a phone has a connection to the cluster that is nearest to it");
  expect(ask(first, nearCluster1) == 0, "a cluster with keys of its own cannot tell whose that connection is");

  linksReach(true);
  expect(until([&] { return one.linked() && two.linked() && same(); }, 90'000), "clusters that reach each other settle on the keys that started first");
  publish();
  {
    const uint64_t unwrapped = counted(b.balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED);
    Wire wire;
    const Call moved = talk(first, nearCluster1, 20);
    wire.finish();
    std::fprintf(stderr, "wire: client=%lu wrongChecksum=%lu\n", wire.client, wire.wrongChecksum);
    expect(moved.answers == 20 && moved.cluster == 2, "then a phone that changes networks keeps its connection through the wrong cluster");
    expect(wire.client == 20 && wire.wrongChecksum == 0 && counted(b.balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED) == unwrapped + 20,
           "which sends each packet on once, to the cluster that its connection ID names");
  }
  // There the packets find the connection's owner, as if the phone had reached
  // that cluster itself.
  for (Pod *pod : {&podB, &podC})
  {
    const std::string name = pod == &podB ? "a phone of the gateway machine's container: " : "a phone of a container behind the gateway: ";
    Issuer issuer = two.issuer(*pod);
    expect(talk(issuer, nearCluster2, 8).answers == 8, name + "it talks to its own cluster directly");
    const uint64_t forwarded = counted(b.balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED);
    const Call call = talk(issuer, nearCluster1, 8);
    expect(call.answers == 8 && counted(b.balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED) == forwarded + 8,
           name + "every packet is forwarded, delivered and answered");
    switchboard_quic_flow phone = {};
    switchboard_wormhole_flow pending = {};
    const auto container = SharedAddress::containerOf(*pod);
    expect(SharedAddress::holds(pod->machine, "wh_quic", *pod, nearCluster1.phone, call.port, phone) &&
               std::memcmp(phone.container, container.data(), container.size()) == 0 && phone.programs == SWITCHBOARD_QUIC_FLOW_CONTAINER_PROGRAMS,
           name + "it has its lasting row there");
    expect(!SharedAddress::holds(a, "wh_quic", *pod, nearCluster1.phone, call.port, phone) &&
               !SharedAddress::holds(a, "wh_pending", *pod, nearCluster1.phone, call.port, pending),
           name + "and none in the cluster that forwarded it");
  }
  Issuer other = one.issuer(podA);
  expect(ask(other, nearCluster1) == 1 && ask(other, nearCluster2) == 1, "and so it goes the other way");

  const int64_t intervalMs = int64_t(Brain::wormholeQuicCidRotationIntervalMs(two.f.deployment.plan.wormholes[0])), startedMs = two.keys().rotatedAtMs;
  const uint64_t counter = two.keys().chain.counter;
  two.rotate(startedMs + intervalMs);
  one.rotate(startedMs + intervalMs);
  publish();
  Issuer second = two.issuer(podB);
  expect(same() && two.keys().chain.counter == counter + 1, "both rotate their keys");
  expect(ask(first, nearCluster1) == 2, "a connection ID from before the rotation still leads to its cluster");
  expect(ask(second, nearCluster1) == 2, "and so does one from after it");

  linksReach(false);
  expect(until([&] { return !one.linked() && !two.linked(); }, 60'000), "the clusters lose each other");
  // One gets to it an hour late.
  two.rotate(startedMs + 2 * intervalMs);
  const bool alone = !same();
  one.rotate(startedMs + 2 * intervalMs + 3'600'000);
  publish();
  Issuer third = two.issuer(podB), behind = two.issuer(podC);
  expect(alone && same() && two.keys().chain.counter == counter + 2 && !one.linked() && !two.linked(), "and rotate alone, to the same keys");
  expect(ask(second, nearCluster1) == 2, "a phone that moves then keeps a connection from before that rotation");
  expect(ask(third, nearCluster1) == 2, "and one from after it");
  expect(ask(behind, nearCluster1) == 2, "also with a container behind the gateway");
  expect(ask(first, nearCluster1) == 0 && ask(first, nearCluster2) == 0, "a connection ID of a key that is two rotations old leads nowhere");

  linksReach(true);
  const Wormhole::QuicCidKeyState held = two.keys();
  expect(until([&] { return one.linked() && two.linked(); }, 90'000), "the clusters find each other again");
  (void)until([] { return false; }, 5'000);
  expect(same() && prodigyQuicKeysEqual(two.keys(), held), "with nothing to settle");
  publish();
  expect(ask(third, nearCluster1) == 2, "and the phone goes on");

  ::close(balancer);
}

void run(void)
{
  buildNetwork();
  std::unique_ptr<Machine> a(new Machine {.space = "a", .tag = 1, .number = 1, .site = "2001:db8:a::10"});
  std::unique_ptr<Machine> b(new Machine {.space = "b", .tag = 2, .number = 1, .site = "2001:db8:b::1"});
  std::unique_ptr<Machine> c(new Machine {.space = "c", .tag = 2, .number = 2, .site = "2001:db8:b::2"});
  startMachine(*a, false);
  startMachine(*b, true);
  startMachine(*c, false);
  becomeSiblings(*b, *c);
  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "phones") == 0) return phonesMoveBetweenClusters(*a, *b, *c);
  Pod podA(*a, 1), podB(*b, 2), podC(*c, 3);
  for (auto [pod, from, to] : {std::tuple(&podB, b.get(), c.get()), std::tuple(&podC, c.get(), b.get())}) reachSibling(pod->peer, *from, *to);
  joinFleet(*a, {&podA});
  joinFleet(*b, {&podB});
  joinFleet(*c, {&podC});

  pairUp(podC, podB);
  const Transfer near = transfer(podC, podB, 4 << 20, true);
  expect(near.complete, "containers of one cluster exchange data between machines");

  expect(!transfer(podA, podB, 1000).complete, "no connection crosses without a pairing");
  pairUp(podA, podB);
  pairUp(podA, podC);
  pairUp(podC, podA);

  constexpr size_t bulk = 6 << 20;
  // Without offload the sending machine cuts the segments and fills in every
  // checksum itself, as they then appear on the wire.
  for (const char *machine : {"a", "b", "c"}) offload(machine, "eth0", false);
  {
    Wire wire;
    const Transfer direct = transfer(podA, podB, bulk, true);
    expect(direct.complete, "a container of the gateway machine and one of the other cluster exchange data");
    expect(direct.segment > 1300 && direct.segment <= innerMTU - 60, "with segments that cross whole");
    const Transfer relayed = transfer(podA, podC, bulk, true);
    expect(relayed.complete, "so does a container of a machine behind the gateway");
    expect(counted(b->balancer, SWITCHBOARD_FLEET_RELAYED) > 1000, "through the gateway's balancer");
    const Transfer back = transfer(podC, podA, bulk, true);
    expect(back.complete, "and one that dials the other way");
    wire.finish();
    std::fprintf(stderr, "wire: wrapped=%lu checksummed=%lu largest=%u\n", wire.wrapped, wire.checksummed, wire.largest);
    expect(wire.wrapped > 20'000 && wire.bare == 0 && wire.other == 0, "nothing but wrapped packets crosses between the clusters");
    expect(wire.largest == innerMTU + SWITCHBOARD_FLEET_WRAP_OVERHEAD, "the largest of them fills the path and no more");
    expect(wire.checksummed > 0 && wire.wrongChecksum == 0, "every outer checksum that is there is right");
    expect(wire.innerWrong == 0, "and so is every inner one");
  }

  // With offload the devices leave the checksums unfinished.
  for (const char *machine : {"a", "b", "c"}) offload(machine, "eth0", true);
  expect(transfer(podA, podB, bulk, true).complete, "packets with unfinished checksums cross too");
  offload("a", "eth0", false);

  phonesMoveBetweenClusters(*a, *b, *c);
  joinFleet(*a, {&podA});
  joinFleet(*b, {&podB});
  joinFleet(*c, {&podC});

  // The balancer can be absent: host ingress then relays.
  ::close(b->balancerLink);
  const uint64_t before = counted(b->ingress, SWITCHBOARD_FLEET_RELAYED);
  expect(transfer(podA, podC, bulk, true).complete && counted(b->ingress, SWITCHBOARD_FLEET_RELAYED) > before + 1000,
         "host ingress relays when the gateway has no balancer");

  // The path shrinks under an open connection: Packet Too Big has to reach the
  // sending stack, or the connection stalls.
  const Transfer shrunk = transfer(podA, podB, bulk, false, 0, [&] { joinFleet(*a, {&podA}, 1300); });
  expect(shrunk.complete && shrunk.segment <= 1300 - 60, "a connection goes on after its path shrinks");
  joinFleet(*a, {&podA});

  // Ending the pairing.
  const flow_key ended = podA.grant(podB, false);
  std::vector<int> unused;
  for (BPFProgram *program : {&podA.primary, &podA.peer})
    program->openMap("ct_tcp_grants"_ctv, [&](int fd) { (void)bpf_map_delete_elem(fd, &ended); });
  expect(!transfer(podA, podB, 1000).complete, "no connection crosses after the pairing ended");
  pairUp(podA, podB);

  // Speed, with segments of the same size on both paths.
  constexpr int segment = int(innerMTU) - 60;
  double same = 0, other = 0;
  for (int turn = 0; turn < 3; ++turn)
  {
    const Transfer inside = transfer(podC, podB, 4 * bulk, false, segment), across = transfer(podA, podB, 4 * bulk, false, segment);
    if (!expect(inside.complete && across.complete, "a measured transfer completes")) return;
    same = std::max(same, inside.megabits(4 * bulk));
    other = std::max(other, across.megabits(4 * bulk));
  }
  auto packets = [](double megabits) { return megabits * 1e6 / 8 / segment; };
  std::printf("best of 3, %d-byte segments: same cluster %.0f Mbit/s %.0f packets/s, other cluster %.0f Mbit/s %.0f packets/s\n",
              segment, same, packets(same), other, packets(other));
}

} // namespace

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"phones"}) == false) return 2;
  if (const char *allow = std::getenv("PRODIGY_DEV_ALLOW_BPF_ATTACH"); allow == nullptr || std::strcmp(allow, "1") != 0)
  {
    std::fprintf(stderr, "SKIP: this unit attaches BPF programs in namespaces of its own; set PRODIGY_DEV_ALLOW_BPF_ATTACH=1 to allow it\n");
    return 77;
  }
  if (::access("/proc/sys/net/ipv6", F_OK) != 0)
  {
    std::fprintf(stderr, "SKIP: this kernel has no IPv6\n");
    return 77;
  }
  char before[64] = {}, after[64] = {};
  if (::readlink("/proc/self/ns/net", before, sizeof(before) - 1) < 0 || ::unshare(CLONE_NEWNET | CLONE_NEWNS) != 0 ||
      ::readlink("/proc/self/ns/net", after, sizeof(after) - 1) < 0 || std::strcmp(before, after) == 0 ||
      ::mount("", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 || ::mount("fleet", "/run", "tmpfs", 0, nullptr) != 0)
  {
    std::fprintf(stderr, "FAIL: no isolated namespace\n");
    return EXIT_FAILURE;
  }
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  std::fprintf(stderr, "network namespace %s, apart from %s\n", after, before);
  Ring::createRing(64, 128, 64, 16, -1, -1, 0);
  run();
  Ring::shutdownForExec();
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
