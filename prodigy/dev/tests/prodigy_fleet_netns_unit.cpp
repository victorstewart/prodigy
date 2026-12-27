// Two clusters in network namespaces of their own, joined by a router that
// stands for the internet. Containers of the two exchange real TCP through the
// programs a Neuron attaches, so this covers what BPF_PROG_TEST_RUN cannot:
// checksums left to the device, forwarding, delivery of Packet Too Big, and the
// source address the machine's own routes give. It enters namespaces of its own before
// it touches the network. It is not a test cluster: no Neuron and no Brain run.
//
//   machine a (cluster 1) -- net (router) -- bridge -- machine b (cluster 2, the gateway)
//                                                  \-- machine c (cluster 2, behind it)

#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/dev/tests/test_selector.h>
#include <prodigy/dev/tests/container_store_test_root.h>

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

void joinFleet(Machine& machine, std::initializer_list<Pod *> pods, uint32_t mtu = innerMTU)
{
  bool synced = false;
  uint32_t unreachable = 0;
  std::array<uint8_t, 16> source = {};
  in(machine.space, [&] {
    synced = machine.fleet.adopt(routingOf(machine.tag, mtu), machine.tag);
    machine.fleet.refresh(Time::now<TimeResolution::ms>());
    unreachable = machine.fleet.unreachable();
    if (unreachable == 0) std::memcpy(source.data(), machine.fleet.sendRows()[0].second.source6, 16);
    synced = machine.fleet.syncHost(&machine.ingress, &machine.balancer) && synced;
    for (Pod *pod : pods) synced = machine.fleet.syncContainer(&pod->peer) && synced;
  });
  expect(synced && unreachable == 0 && source == address6(machine.site), std::string("machine ") + machine.space + " wraps from the address its site routes");
}

// A client's packet of a QUIC connection to container `fragment` of `machine`,
// at an address both clusters serve with one connection-ID key.
struct SharedAddress {
  static constexpr const char *text = "2602:fac0:0:1::443";
  static constexpr uint16_t targetPort = 8443;
  static constexpr uint32_t slot = 7;
  uint8_t key[16] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01};

  void open(BPFProgram& program) const
  {
    portal_definition portal = {};
    std::memcpy(portal.addr6, address6(text).data(), 16);
    portal.port = htons(443);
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
    struct
    {
      uint32_t words[44];
    } schedule = {};
    if (!prodigyBuildQuicCidDecryptRoundKeys(key, schedule.words)) broken("connection-ID key");
    for (uint8_t index = 0; index < 2; ++index) set(program, "quic_cid_dec", uint32_t(quicCidPortalDecryptMapIndex(meta.slot, index)), schedule);
  }

  static std::array<uint8_t, 5> containerOf(const Machine& machine, uint8_t fragment)
  {
    return {machine.tag, 0x0b, 0x0b, machine.number, fragment};
  }

  // What the Neurons of the pod's cluster do when the pod serves the address.
  void serve(Pod& pod, std::initializer_list<BPFProgram *> gateway) const
  {
    const auto container = containerOf(pod.machine, pod.fragment);
    switchboard_wormhole_target_key target = {};
    target.slot = slot;
    std::memcpy(target.container, container.data(), container.size());
    for (BPFProgram *program : gateway) set(*program, "wh_targets", target, __be16(htons(targetPort)));
    switchboard_wormhole_egress_key exposed = {};
    std::memcpy(exposed.container, container.data(), container.size());
    exposed.port = htons(targetPort);
    exposed.proto = IPPROTO_UDP;
    switchboard_wormhole_egress_binding binding = {};
    std::memcpy(binding.addr6, address6(text).data(), 16);
    binding.port = htons(443);
    binding.proto = IPPROTO_UDP;
    binding.is_ipv6 = 1;
    binding.owner_generation = slot + 1;
    for (BPFProgram *program : {&pod.machine.ingress, &pod.primary, &pod.peer}) set(*program, "wh_egress", exposed, binding);
    // Only an unrestricted container may serve the public.
    pod.limitTo(CONTAINER_NETWORK_UNRESTRICTED);
  }

  // A phone with a connection to the pod sends `count` packets, each after the
  // answer to the one before. The number of answers, and the phone's port.
  std::pair<uint32_t, uint16_t> talk(Pod& pod, uint32_t count) const
  {
    std::atomic<bool> listening {false}, over {false};
    std::thread server([&] {
      enter(pod.space.c_str());
      const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      const sockaddr_in6 at = endpoint(pod.self, targetPort);
      const timeval wait = {0, 50'000};
      (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
      if (::bind(fd, reinterpret_cast<const sockaddr *>(&at), sizeof(at)) != 0) broken("serve the shared address");
      listening = true;
      while (!over)
      {
        uint8_t packet[1500];
        sockaddr_in6 from = {};
        socklen_t length = sizeof(from);
        const ssize_t bytes = ::recvfrom(fd, packet, sizeof(packet), 0, reinterpret_cast<sockaddr *>(&from), &length);
        if (bytes > 0) (void)::sendto(fd, packet, size_t(bytes), 0, reinterpret_cast<const sockaddr *>(&from), length);
      }
      ::close(fd);
    });
    while (!listening) usleep(1000);
    ProdigyQuicCidEncryptor encryptor = {};
    if (!encryptor.setKey(key)) broken("connection-ID key");
    const sockaddr_in6 to = endpoint(text, 443);
    uint32_t nonce = 77, answers = 0;
    uint16_t port = 0;
    in("net", [&] {
      const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      limitWait(fd, 2);
      // A connected socket takes answers from the shared address only.
      if (::connect(fd, reinterpret_cast<const sockaddr *>(&to), sizeof(to)) != 0) broken("reach the shared address");
      sockaddr_in6 self = {};
      socklen_t length = sizeof(self);
      (void)::getsockname(fd, reinterpret_cast<sockaddr *>(&self), &length);
      port = ntohs(self.sin6_port);
      const ProdigyQuicCID cid = prodigyGenerateQuicCID(encryptor, containerOf(pod.machine, pod.fragment).data(), &nonce, reinterpret_cast<const sockaddr *>(&to));
      for (uint32_t index = 0; index < count; ++index)
      {
        uint8_t packet[1200] = {0x40}, answer[1500];
        std::memcpy(packet + 1, cid.id, cid.id_len);
        packet[sizeof(packet) - 1] = uint8_t(index);
        if (::send(fd, packet, sizeof(packet), 0) != ssize_t(sizeof(packet)) || ::recv(fd, answer, sizeof(answer), 0) != ssize_t(sizeof(packet)) ||
            std::memcmp(packet, answer, sizeof(packet)) != 0) break;
        answers += 1;
      }
      ::close(fd);
    });
    over = true;
    server.join();
    return {answers, port};
  }

  // Whether `machine` holds a row for that phone and that pod in `map`.
  template <typename Row>
  static bool holds(Machine& machine, const char *map, const Pod& pod, uint16_t port, Row& row)
  {
    flow_key reply = {};
    std::memcpy(reply.srcv6, address6(pod.self).data(), 16);
    std::memcpy(reply.dstv6, address6("2001:db8:a::ff").data(), 16);
    reply.port16[0] = htons(targetPort);
    reply.port16[1] = htons(port);
    reply.proto = IPPROTO_UDP;
    const switchboard_wormhole_flow_key key = switchboardWormholeFlowMapKey(&reply, slot + 1);
    bool held = false;
    String name(map);
    machine.ingress.openMap(name, [&](int fd) { held = fd >= 0 && bpf_map_lookup_elem(fd, &key, &row) == 0; });
    return held;
  }

  bool send(const Machine& machine, uint8_t fragment, uint32_t count) const
  {
    ProdigyQuicCidEncryptor encryptor = {};
    if (!encryptor.setKey(key)) broken("connection-ID key");
    const sockaddr_in6 to = endpoint(text, 443);
    const auto container = containerOf(machine, fragment);
    uint32_t nonce = 11;
    bool sent = true;
    in("net", [&] {
      const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      for (uint32_t index = 0; index < count; ++index)
      {
        const ProdigyQuicCID cid = prodigyGenerateQuicCID(encryptor, container.data(), &nonce, reinterpret_cast<const sockaddr *>(&to));
        uint8_t packet[1200] = {0x40}; // a short header, then the connection ID
        std::memcpy(packet + 1, cid.id, cid.id_len);
        sent = ::sendto(fd, packet, sizeof(packet), 0, reinterpret_cast<const sockaddr *>(&to), sizeof(to)) == ssize_t(sizeof(packet)) && sent;
      }
      ::close(fd);
    });
    return sent;
  }
};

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

  // Anycast brings a client's packets to the cluster that does not have its
  // connection. This router prefers cluster 1 for the shared address.
  {
    const SharedAddress shared;
    ip("net", "-6 route add 2602:fac0:0:1::/64 via 2001:db8:a::10");
    for (BPFProgram *program : {&a->ingress, &b->balancer}) shared.open(*program);
    const uint64_t unwrapped = counted(b->balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED);
    Wire wire;
    const bool sent = shared.send(*b, 2, 20);
    wire.finish();
    expect(sent && wire.client == 20 && wire.wrongChecksum == 0, "a client's packets go on to the cluster their connection ID names");
    expect(counted(b->balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED) == unwrapped + 20, "and that cluster takes them");

    // There the packets have to find the connection's owner, as if the phone
    // had reached that cluster itself.
    // The phone fills in its checksums itself: a virtual device would leave them
    // to the next one, which cannot once XDP has sent the packet on.
    for (const char *port : {"wa", "wb", "wc", "br0"}) offload("net", port, false);
    for (BPFProgram *program : {&b->ingress, &c->ingress}) shared.open(*program);
    shared.serve(podB, {&b->balancer, &b->ingress});
    shared.serve(podC, {&b->balancer, &b->ingress, &c->ingress});
    for (Pod *pod : {&podB, &podC})
    {
      const std::string name = pod == &podB ? "a phone of the gateway machine's container: " : "a phone of a container behind the gateway: ";
      ip("net", "-6 route replace 2602:fac0:0:1::/64 via 2001:db8:b::1");
      expect(shared.talk(*pod, 8).first == 8, name + "it talks to its own cluster directly");
      ip("net", "-6 route replace 2602:fac0:0:1::/64 via 2001:db8:a::10");
      const uint64_t forwarded = counted(b->balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED);
      const auto [answers, port] = shared.talk(*pod, 8);
      expect(answers == 8 && counted(b->balancer, SWITCHBOARD_FLEET_CLIENT_UNWRAPPED) == forwarded + 8,
             name + "every packet is forwarded, delivered and answered");
      switchboard_quic_flow phone = {};
      switchboard_wormhole_flow pending = {};
      const auto container = SharedAddress::containerOf(pod->machine, pod->fragment);
      expect(SharedAddress::holds(pod->machine, "wh_quic", *pod, port, phone) && std::memcmp(phone.container, container.data(), container.size()) == 0 &&
                 phone.programs == SWITCHBOARD_QUIC_FLOW_CONTAINER_PROGRAMS,
             name + "it has its lasting row there");
      expect(!SharedAddress::holds(*a, "wh_quic", *pod, port, phone) && !SharedAddress::holds(*a, "wh_pending", *pod, port, pending),
             name + "and none in the cluster that forwarded it");
      pod->limitTo(CONTAINER_NETWORK_DECLARED_ONLY);
    }
  }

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
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {}) == false) return 2;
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
  run();
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
