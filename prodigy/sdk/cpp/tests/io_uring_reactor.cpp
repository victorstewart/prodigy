// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0

// The io_uring reactor against real AF_UNIX streams: re-attach through the
// Neuron listener after the stream is lost, frames after stop in one read,
// large sends written whole and in order, and a submission queue that fills.
// Also runs the mesh subscriber against two loopback listeners.
// Exits 77 where io_uring is off.

#include "../io_uring_reactor.h"

#define main meshMain
#include "../examples/io_uring_mesh_pingpong.cpp"
#undef main

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <pthread.h>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
using namespace ProdigySDK;
using ProdigySDK::IOUring::AttachedNeuron;
using ProdigySDK::IOUring::NeuronEvent;
using TestReactor = ProdigySDK::IOUring::Reactor<int>;

int failures = 0;

void expect(bool condition, const std::string& label)
{
  if (condition == false)
  {
    std::cerr << "FAIL: " << label << "\n";
    failures += 1;
  }
}

struct Listener {
  int fd = -1;
  sockaddr_un address {};
  socklen_t length = 0;
};

Listener makeListener(const char *name)
{
  Listener listener;
  listener.fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  listener.address.sun_family = AF_UNIX;
  const std::string path = std::string(name) + "-" + std::to_string(::getpid());
  // Abstract namespace: nothing on disk to clean up.
  std::memcpy(listener.address.sun_path + 1, path.data(), path.size());
  listener.length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + path.size());
  if (::bind(listener.fd, reinterpret_cast<sockaddr *>(&listener.address), listener.length) != 0 ||
      ::listen(listener.fd, 4) != 0)
  {
    std::cerr << "listener setup failed: " << std::strerror(errno) << "\n";
    std::exit(1);
  }
  return listener;
}

int connectTo(const Listener& listener)
{
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (::connect(fd, reinterpret_cast<const sockaddr *>(&listener.address), listener.length) != 0)
  {
    std::cerr << "connect failed: " << std::strerror(errno) << "\n";
    std::exit(1);
  }
  return fd;
}

bool readExact(int fd, std::uint8_t *data, std::size_t size)
{
  std::size_t done = 0;
  while (done < size)
  {
    pollfd waitFor {fd, POLLIN, 0};
    if (::poll(&waitFor, 1, 5000) <= 0)
    {
      return false;
    }
    const ssize_t got = ::read(fd, data + done, size - done);
    if (got <= 0)
    {
      return false;
    }
    done += static_cast<std::size_t>(got);
  }
  return true;
}

bool readFrame(int fd, MessageFrame& frame)
{
  std::uint8_t header[8] {};
  if (readExact(fd, header, sizeof(header)) == false)
  {
    return false;
  }
  const std::uint32_t size = static_cast<std::uint32_t>(header[0]) | (static_cast<std::uint32_t>(header[1]) << 8u) |
                             (static_cast<std::uint32_t>(header[2]) << 16u) | (static_cast<std::uint32_t>(header[3]) << 24u);
  Bytes bytes(header, header + sizeof(header));
  bytes.resize(size);
  return size >= sizeof(header) && readExact(fd, bytes.data() + sizeof(header), size - sizeof(header)) &&
         parseMessageFrame(bytes, frame) == Result::ok;
}

bool expectTopic(int fd, ContainerTopic topic)
{
  MessageFrame frame;
  return readFrame(fd, frame) && frame.topic == topic;
}

void writeFrames(int fd, std::initializer_list<ContainerTopic> topics)
{
  Bytes all;
  for (ContainerTopic topic : topics)
  {
    Bytes frame;
    (void)buildMessageFrame(frame, topic, Bytes {});
    all.insert(all.end(), frame.begin(), frame.end());
  }
  if (::write(fd, all.data(), all.size()) != static_cast<ssize_t>(all.size()))
  {
    std::exit(1);
  }
}

// Runs the reactor until an application event fires on a readable pipe, so
// every queued submission has reached the kernel. Neuron events seen on the
// way are returned through `seen`.
void pump(TestReactor& reactor, std::vector<NeuronEvent>& seen)
{
  int pipeFDs[2] {};
  (void)::pipe(pipeFDs);
  (void)::write(pipeFDs[1], "x", 1);
  (void)reactor.onceReadable(pipeFDs[0], 7);
  while (true)
  {
    IOUring::ReactorEvent<int> event;
    if (reactor.next(event) != Result::ok)
    {
      std::cerr << "FAIL: reactor error while pumping\n";
      failures += 1;
      break;
    }
    if (const int *app = std::get_if<int>(&event); app != nullptr && *app == 7)
    {
      break;
    }
    if (const auto *neuron = std::get_if<NeuronEvent>(&event))
    {
      seen.push_back(*neuron);
    }
  }
  (void)::close(pipeFDs[0]);
  (void)::close(pipeFDs[1]);
}

NeuronEvent nextNeuronEvent(TestReactor& reactor)
{
  IOUring::ReactorEvent<int> event;
  if (reactor.next(event) != Result::ok || std::holds_alternative<NeuronEvent>(event) == false)
  {
    return static_cast<NeuronEvent>(0);
  }
  return std::get<NeuronEvent>(event);
}

void reattachAfterNeuronRestart(void)
{
  Listener listener = makeListener("prodigy-sdk-reattach");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[0], listener.fd);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach");
  expect(handle.ready() == Result::ok && handle.runtimeReady() == Result::ok, "signal ready and runtime ready");
  std::vector<NeuronEvent> seen;
  pump(reactor, seen);
  expect(expectTopic(pair[1], ContainerTopic::healthy), "first stream gets healthy");
  expect(expectTopic(pair[1], ContainerTopic::runtimeReady), "first stream gets runtimeReady");

  // The Neuron dies, restarts and connects to the listener.
  (void)::close(pair[1]);
  const int restarted = connectTo(listener);
  expect(nextNeuronEvent(reactor) == NeuronEvent::reattached, "a lost stream re-attaches through the listener");
  // The fd number may be reused; the accepted stream carries the listener's
  // name where the socketpair half had none.
  sockaddr_un local {};
  socklen_t localLength = sizeof(local);
  expect(neuron.fd >= 0 && ::getsockname(neuron.fd, reinterpret_cast<sockaddr *>(&local), &localLength) == 0 &&
             localLength == listener.length,
         "the accepted stream replaces the lost one");
  seen.clear();
  pump(reactor, seen);
  expect(expectTopic(restarted, ContainerTopic::healthy), "new stream gets the latched healthy first");
  expect(expectTopic(restarted, ContainerTopic::runtimeReady), "then the latched runtimeReady");

  writeFrames(restarted, {ContainerTopic::ping});
  expect(nextNeuronEvent(reactor) == NeuronEvent::activity, "the new stream is read");
  pump(reactor, seen);
  expect(expectTopic(restarted, ContainerTopic::ping), "ping answered on the new stream");

  // Frames after stop in the same read are dropped, as on base and in C:
  // shutdown is the last Neuron event, the stream is not read after it, and
  // its end neither closes nor re-attaches.
  writeFrames(restarted, {ContainerTopic::ping, ContainerTopic::stop, ContainerTopic::ping});
  expect(nextNeuronEvent(reactor) == NeuronEvent::shutdown, "stop reports shutdown");
  seen.clear();
  pump(reactor, seen);
  expect(seen.empty(), "no Neuron event follows shutdown");
  expect(expectTopic(restarted, ContainerTopic::ping), "the ping ahead of stop is answered");
  {
    pollfd waitFor {restarted, POLLIN, 0};
    expect(::poll(&waitFor, 1, 200) == 0, "a frame behind stop in the same read is not dispatched");
  }
  writeFrames(restarted, {ContainerTopic::ping});
  (void)::close(restarted);
  const int late = connectTo(listener);
  pump(reactor, seen);
  pump(reactor, seen);
  expect(seen.empty(), "after shutdown the stream end is neither closed nor re-attached");
  (void)::close(late);
  (void)::close(listener.fd);
}

// Frames produced while no Neuron stream is open reach the next Neuron after
// the replay; the replay already carries healthy and runtimeReady.
void framesWhileDisconnectedFollowReplay(void)
{
  Listener listener = makeListener("prodigy-sdk-held");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[0], listener.fd);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach for held frames");
  expect(handle.ready() == Result::ok, "signal ready before the loss");
  std::vector<NeuronEvent> seen;
  pump(reactor, seen);
  expect(expectTopic(pair[1], ContainerTopic::healthy), "first stream gets healthy");

  (void)::close(pair[1]);
  for (int round = 0; round < 10 && neuron.fd >= 0; ++round)
  {
    pump(reactor, seen);
  }
  expect(neuron.fd < 0, "the lost stream is closed while waiting for the Neuron");

  // Drained through the reactor while disconnected, then left on the hub.
  neuron.hub.queueStatistics(std::vector<MetricPair> {{5, 6}});
  expect(handle.runtimeReady() == Result::ok, "signal runtime ready while disconnected");
  neuron.hub.queueCredentialsRefreshAck();

  const int restarted = connectTo(listener);
  expect(nextNeuronEvent(reactor) == NeuronEvent::reattached, "re-attach after frames were held");
  // Sends go out one frame per completion: read on a thread while the
  // reactor runs.
  int done[2] {};
  (void)::pipe(done);
  bool healthyFirst = false;
  bool runtimeReadySecond = false;
  bool statisticsThird = false;
  bool ackFourth = false;
  bool nothingTwice = false;
  std::thread reader([&] {
    MessageFrame statistics;
    std::vector<MetricPair> decoded;
    healthyFirst = expectTopic(restarted, ContainerTopic::healthy);
    runtimeReadySecond = expectTopic(restarted, ContainerTopic::runtimeReady);
    statisticsThird = readFrame(restarted, statistics) && statistics.topic == ContainerTopic::statistics &&
                      decodeMetricPairs(statistics.payload, decoded) == Result::ok && decoded.size() == 1 &&
                      decoded[0].key == 5;
    ackFourth = expectTopic(restarted, ContainerTopic::credentialsRefresh);
    pollfd waitFor {restarted, POLLIN, 0};
    nothingTwice = ::poll(&waitFor, 1, 200) == 0;
    (void)::write(done[1], "x", 1);
  });
  (void)reactor.onceReadable(done[0], 11);
  while (true)
  {
    IOUring::ReactorEvent<int> event;
    if (reactor.next(event) != Result::ok)
    {
      expect(false, "reactor error while sending held frames");
      break;
    }
    if (const int *app = std::get_if<int>(&event); app != nullptr && *app == 11)
    {
      break;
    }
  }
  reader.join();
  expect(healthyFirst, "replayed healthy first");
  expect(runtimeReadySecond, "then replayed runtimeReady");
  expect(statisticsThird, "then the statistics produced while disconnected");
  expect(ackFourth, "then the ack left on the hub");
  expect(nothingTwice, "nothing is sent twice");
  (void)::close(done[0]);
  (void)::close(done[1]);
  (void)::close(restarted);
  (void)::close(neuron.fd);
  (void)::close(listener.fd);
}

// The pairing handover declaration goes out after each Neuron's pong. A
// confirmation while no Neuron stream is open is not sent.
void pairingHandoverFollowsTheConnection(void)
{
  struct Subscriber : Dispatch {
    int notices = 0;
    void pairingHandover(NeuronHub&, U128, U128, std::uint32_t) override
    {
      notices += 1;
    }
  } subscriber;
  U128 retiring {};
  retiring.fill(1);
  Bytes notice(36, 1);
  std::fill(notice.begin() + 16, notice.begin() + 32, std::uint8_t(2)); // the replacement
  std::fill(notice.begin() + 34, notice.end(), std::uint8_t(0));        // 257 ms
  const auto writeFrame = [](int fd, ContainerTopic topic, const Bytes& payload) {
    Bytes frame;
    (void)buildMessageFrame(frame, topic, payload);
    expect(::write(fd, frame.data(), frame.size()) == static_cast<ssize_t>(frame.size()), "write a frame to the hub");
  };
  const auto nextFrame = [](int fd) {
    pollfd waitFor {fd, POLLIN, 0};
    MessageFrame frame;
    return ::poll(&waitFor, 1, 2000) == 1 && readFrame(fd, frame) ? frame : MessageFrame {ContainerTopic::none, {}};
  };

  Listener listener = makeListener("prodigy-sdk-handover");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(&subscriber, ContainerParameters {}), pair[0], listener.fd);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  std::vector<NeuronEvent> seen;
  expect(handle.declarePairingHandover() == Result::argument && handle.confirmPairingHandover(retiring) == Result::argument,
         "a detached handle refuses handover calls");
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach for the handover");
  expect(handle.declarePairingHandover() == Result::ok && handle.confirmPairingHandover(U128 {}) == Result::argument,
         "declare, and never confirm a zero secret");
  pump(reactor, seen);
  expect(nextFrame(pair[1]).topic == ContainerTopic::ping, "the Neuron is asked first");
  writeFrame(pair[1], ContainerTopic::pong, {7, 0, 0, 0, 0, 0, 0, 0});
  writeFrame(pair[1], ContainerTopic::pairingHandover, notice);
  for (int round = 0; round < 10 && subscriber.notices == 0; ++round)
  {
    pump(reactor, seen);
  }
  expect(subscriber.notices == 1, "the notice reaches the application");
  expect(handle.confirmPairingHandover(retiring) == Result::ok, "confirm the handover");
  for (int round = 0; round < 3; ++round)
  {
    pump(reactor, seen);
  }
  MessageFrame frame = nextFrame(pair[1]);
  expect(frame.topic == ContainerTopic::pairingHandover && frame.payload.empty(), "then the declaration");
  frame = nextFrame(pair[1]);
  expect(frame.topic == ContainerTopic::pairingHandover && frame.payload == Bytes(16, 1), "then the confirmation");

  (void)::close(pair[1]);
  for (int round = 0; round < 10 && neuron.fd >= 0; ++round)
  {
    pump(reactor, seen);
  }
  expect(neuron.fd < 0, "the lost stream is closed while waiting for the Neuron");
  expect(handle.confirmPairingHandover(retiring) == Result::ok, "a confirmation without a stream is no error");

  const int restarted = connectTo(listener);
  expect(nextNeuronEvent(reactor) == NeuronEvent::reattached, "re-attach after the handover");
  pump(reactor, seen);
  expect(nextFrame(restarted).topic == ContainerTopic::ping, "the next Neuron is asked again");
  writeFrame(restarted, ContainerTopic::pong, {7, 0, 0, 0, 0, 0, 0, 0});
  writeFrame(restarted, ContainerTopic::stop, {});
  // The read that was waiting can end with the pong alone.
  NeuronEvent event = nextNeuronEvent(reactor);
  if (event == NeuronEvent::activity)
  {
    event = nextNeuronEvent(reactor);
  }
  expect(event == NeuronEvent::shutdown, "stop after the handover");
  for (int round = 0; round < 3; ++round)
  {
    pump(reactor, seen);
  }
  frame = nextFrame(restarted);
  expect(frame.topic == ContainerTopic::pairingHandover && frame.payload.empty(), "the next Neuron hears the declaration");
  pollfd waitFor {restarted, POLLIN, 0};
  expect(::poll(&waitFor, 1, 100) == 0, "the next Neuron hears no old confirmation");
  (void)::close(restarted);
  (void)::close(neuron.fd);
  (void)::close(listener.fd);
}

// Cousin progress goes out only once this connection has carried a fleet
// notice, and never while no Neuron stream is open.
void cousinProgressFollowsTheFleetNotice(void)
{
  struct Store : Dispatch {
    int notices = 0;
    void fleetClusters(NeuronHub&, const FleetClusters&) override
    {
      notices += 1;
    }
  } store;
  // Two clusters: 7, which replicates, and this container's own, 23.
  Bytes notice(52, 0);
  notice[0] = 1;
  notice[1] = 23;
  notice[2] = 40;
  notice[3] = 2;
  notice[4] = 9;
  const Bytes entries {7, 2, 1, 1, 23, 2, 1, 0};
  std::copy(entries.begin(), entries.end(), notice.begin() + 44);
  const CousinProgress progress {23, 7, CousinStreamState::streaming, 4096, 1500};
  CousinProgress stray = progress;
  stray.state = CousinStreamState::waiting;
  Bytes expected;
  (void)buildCousinProgressPayload(expected, progress);
  const auto tellFleet = [&](int fd) {
    Bytes frame;
    (void)buildMessageFrame(frame, ContainerTopic::fleetClusters, notice);
    expect(::write(fd, frame.data(), frame.size()) == static_cast<ssize_t>(frame.size()), "write a fleet notice to the hub");
  };
  const auto nextFrame = [](int fd) {
    pollfd waitFor {fd, POLLIN, 0};
    MessageFrame frame;
    return ::poll(&waitFor, 1, 2000) == 1 && readFrame(fd, frame) ? frame : MessageFrame {ContainerTopic::none, {}};
  };

  Listener listener = makeListener("prodigy-sdk-fleet");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(&store, ContainerParameters {}), pair[0], listener.fd);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  std::vector<NeuronEvent> seen;
  const auto awaitNotice = [&](int count) {
    for (int round = 0; round < 10 && store.notices < count; ++round)
    {
      pump(reactor, seen);
    }
    expect(store.notices == count, "the fleet notice reaches the application");
  };
  expect(handle.reportCousinProgress(progress) == Result::argument, "a detached handle refuses cousin progress");
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach for the fleet notice");
  expect(handle.reportCousinProgress(CousinProgress {23, 23}) == Result::argument, "malformed cousin progress is refused");
  expect(handle.reportCousinProgress(stray) == Result::ok, "cousin progress before the notice is no error");
  tellFleet(pair[1]);
  awaitNotice(1);
  expect(handle.reportCousinProgress(progress) == Result::ok, "report cousin progress");
  pump(reactor, seen);
  MessageFrame frame = nextFrame(pair[1]);
  expect(frame.topic == ContainerTopic::cousinProgress && frame.payload == expected, "only the report after the notice is sent");

  (void)::close(pair[1]);
  for (int round = 0; round < 10 && neuron.fd >= 0; ++round)
  {
    pump(reactor, seen);
  }
  expect(neuron.fd < 0, "the lost stream is closed while waiting for the Neuron");
  expect(handle.reportCousinProgress(stray) == Result::ok, "cousin progress without a stream is no error");

  const int restarted = connectTo(listener);
  expect(nextNeuronEvent(reactor) == NeuronEvent::reattached, "re-attach after the fleet notice");
  expect(neuron.hub.fleetClusters().localTag == 23, "the fleet notice outlives the connection");
  expect(handle.reportCousinProgress(stray) == Result::ok, "cousin progress before the new notice is no error");
  tellFleet(restarted);
  awaitNotice(2);
  expect(handle.reportCousinProgress(progress) == Result::ok, "report cousin progress again");
  pump(reactor, seen);
  frame = nextFrame(restarted);
  expect(frame.topic == ContainerTopic::cousinProgress && frame.payload == expected, "the next Neuron hears no old cousin progress");
  (void)::close(restarted);
  (void)::close(neuron.fd);
  (void)::close(listener.fd);
}

void closeWithoutListener(void)
{
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[0]);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach without listener");
  (void)::close(pair[1]);
  expect(nextNeuronEvent(reactor) == NeuronEvent::closed, "without a listener the stream end closes");
  // Nothing will re-attach: a send fails, as on base, and nothing is held.
  neuron.hub.queueStatistics(std::vector<MetricPair> {{1, 2}});
  expect(handle.ready() == Result::io, "without a listener a send after the stream ends fails");
  (void)::close(pair[0]);
}

// After stop nothing re-attaches either: a send on a lost stream fails.
void sendAfterStopOnLostStreamFails(void)
{
  Listener listener = makeListener("prodigy-sdk-stopped");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[0], listener.fd);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach for send after stop");
  writeFrames(pair[1], {ContainerTopic::stop});
  expect(nextNeuronEvent(reactor) == NeuronEvent::shutdown, "stop before the lost stream");
  (void)::close(pair[1]);
  // This send finds the stream gone.
  expect(handle.ready() == Result::ok, "a send on the open stream is queued");
  std::vector<NeuronEvent> seen;
  pump(reactor, seen);
  pump(reactor, seen);
  neuron.hub.queueStatistics(std::vector<MetricPair> {{3, 4}});
  expect(handle.runtimeReady() == Result::io, "after stop a send on a lost stream fails");
  (void)::close(pair[0]);
  (void)::close(listener.fd);
}

// Reads the frames of one publish: 1024 pairs each, in order.
bool readStatistics(int fd, const std::vector<MetricPair>& metrics)
{
  for (std::size_t offset = 0; offset < metrics.size(); offset += MaxMetricPairsPerFrame)
  {
    const std::size_t count = std::min(metrics.size() - offset, MaxMetricPairsPerFrame);
    MessageFrame statistics;
    std::vector<MetricPair> decoded;
    if (readFrame(fd, statistics) == false || statistics.topic != ContainerTopic::statistics ||
        decodeMetricPairs(statistics.payload, decoded) != Result::ok || decoded.size() != count)
    {
      return false;
    }
    for (std::size_t index = 0; index < count; ++index)
    {
      if (decoded[index].key != metrics[offset + index].key || decoded[index].value != metrics[offset + index].value)
      {
        return false;
      }
    }
  }
  return true;
}

// Frames held while disconnected are bounded: a send that would pass
// maxHeldFrameBytes fails and holds nothing; what was held still follows the
// replay.
void heldFramesAreBounded(void)
{
  Listener listener = makeListener("prodigy-sdk-bound");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[0], listener.fd);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach for the bound");
  std::vector<NeuronEvent> seen;
  (void)::close(pair[1]);
  for (int round = 0; round < 10 && neuron.fd >= 0; ++round)
  {
    pump(reactor, seen);
  }
  expect(neuron.fd < 0, "waiting for the Neuron before the bound");

  // 600000 pairs are 9.6 MB of frames: they fit under 16 MiB once, not twice.
  std::vector<MetricPair> metrics;
  for (std::uint64_t index = 0; index < 600000; ++index)
  {
    metrics.push_back(MetricPair {index, index});
  }
  neuron.hub.queueStatistics(metrics);
  expect(handle.ready() == Result::ok, "frames under the bound are held");
  neuron.hub.queueStatistics(metrics);
  expect(handle.runtimeReady() == Result::io, "frames past the bound fail");

  const int restarted = connectTo(listener);
  expect(nextNeuronEvent(reactor) == NeuronEvent::reattached, "re-attach after the bound");
  int done[2] {};
  (void)::pipe(done);
  bool healthyFirst = false;
  bool runtimeReadySecond = false;
  bool oneStatistics = false;
  bool nothingElse = false;
  std::thread reader([&] {
    healthyFirst = expectTopic(restarted, ContainerTopic::healthy);
    runtimeReadySecond = expectTopic(restarted, ContainerTopic::runtimeReady);
    oneStatistics = readStatistics(restarted, metrics);
    pollfd waitFor {restarted, POLLIN, 0};
    nothingElse = ::poll(&waitFor, 1, 200) == 0;
    (void)::write(done[1], "x", 1);
  });
  (void)reactor.onceReadable(done[0], 13);
  while (true)
  {
    IOUring::ReactorEvent<int> event;
    if (reactor.next(event) != Result::ok)
    {
      expect(false, "reactor error while sending bounded held frames");
      break;
    }
    if (const int *app = std::get_if<int>(&event); app != nullptr && *app == 13)
    {
      break;
    }
  }
  reader.join();
  expect(healthyFirst && runtimeReadySecond, "the replay comes first after the bound");
  expect(oneStatistics, "the held frames under the bound follow the replay");
  expect(nothingElse, "no frame past the bound was held");
  (void)::close(done[0]);
  (void)::close(done[1]);
  (void)::close(restarted);
  (void)::close(neuron.fd);
  (void)::close(listener.fd);
}

void largeSendsAreWholeAndOrdered(void)
{
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  const int small = 4096;
  (void)::setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[0]);
  TestReactor reactor;
  TestReactor::NeuronHandle handle;
  expect(reactor.attachNeuron(neuron, handle) == Result::ok, "attach for large sends");

  std::vector<MetricPair> metrics;
  for (std::uint64_t index = 0; index < 20000; ++index)
  {
    metrics.push_back(MetricPair {index, index * 3});
  }
  neuron.hub.queueStatistics(metrics);
  expect(handle.ready() == Result::ok, "queue statistics then ready");

  int done[2] {};
  (void)::pipe(done);
  std::atomic<bool> intact {false};
  std::thread reader([&] {
    const bool first = readStatistics(pair[1], metrics);
    intact = first && expectTopic(pair[1], ContainerTopic::healthy);
    (void)::write(done[1], "x", 1);
  });
  (void)reactor.onceReadable(done[0], 9);
  while (true)
  {
    IOUring::ReactorEvent<int> event;
    if (reactor.next(event) != Result::ok)
    {
      expect(false, "reactor error during a large send");
      break;
    }
    if (const int *app = std::get_if<int>(&event); app != nullptr && *app == 9)
    {
      break;
    }
  }
  reader.join();
  expect(intact, "320 KB of frames and the frame after them arrive whole and in order");
  (void)::close(pair[0]);
  (void)::close(pair[1]);
  (void)::close(done[0]);
  (void)::close(done[1]);
}

void fullSubmissionQueue(void)
{
  TestReactor reactor;
  int pipeFDs[2] {};
  (void)::pipe(pipeFDs);
  (void)::write(pipeFDs[1], "x", 1);
  for (int round = 0; round < 2; ++round)
  {
    bool armed = true;
    for (int index = 0; index < 100; ++index)
    {
      armed = armed && reactor.onceReadable(pipeFDs[0], index) == Result::ok;
    }
    expect(armed, "100 watches fit a 64-entry submission queue");
    int fired = 0;
    while (armed && fired < 100)
    {
      IOUring::ReactorEvent<int> event;
      if (reactor.next(event) != Result::ok)
      {
        expect(false, "reactor error delivering watches");
        break;
      }
      fired += std::holds_alternative<int>(event) ? 1 : 0;
    }
    expect(fired == 100, "every watch fires");
  }
  expect(reactor.watchTableSize() == 100, "completed watch slots are reused");
  (void)::close(pipeFDs[0]);
  (void)::close(pipeFDs[1]);
}

// A signal the application handles interrupts the wait inside next(), and so
// does the freeze of a container whose cores the Neuron moves: neither ends
// the reactor.
void interruptedWaitGoesOn(void)
{
  struct sigaction action {};
  action.sa_handler = [](int) {};
  (void)::sigaction(SIGUSR1, &action, nullptr);
  int pipeFDs[2] {};
  (void)::pipe(pipeFDs);
  TestReactor reactor;
  expect(reactor.onceReadable(pipeFDs[0], 5) == Result::ok, "watch a silent pipe");
  const pthread_t waiting = ::pthread_self();
  std::thread interrupter([&] {
    for (int round = 0; round < 5; ++round)
    {
      (void)::usleep(20000);
      (void)::pthread_kill(waiting, SIGUSR1);
    }
    (void)::write(pipeFDs[1], "x", 1);
  });
  IOUring::ReactorEvent<int> event;
  const Result result = reactor.next(event);
  interrupter.join();
  const int *app = std::get_if<int>(&event);
  expect(result == Result::ok && app != nullptr && *app == 5, "a signal does not end the wait");
  (void)::close(pipeFDs[0]);
  (void)::close(pipeFDs[1]);
}

void subscriberDeadline()
{
  State state {ContainerParameters {}};
  Pairing pairing;
  pairing.activate = true;
  pairing.role = ServiceRole::clients;
  state.applySubscription(pairing);
  expect(state.deadline == Clock::time_point {}, "unrelated pairing started deadline");
  pairing.peerApplicationName = meshAdvertiserName;
  const auto start = Clock::now();
  state.applySubscription(pairing);
  const auto deadline = state.deadline;
  expect(deadline >= start + 45s && deadline <= Clock::now() + 45s, "first pairing starts deadline");
  ++pairing.port;
  state.applySubscription(pairing);
  expect(state.deadline == deadline, "replacement keeps deadline");
}

void subscriberChangesPeer(bool revoke, const char *wrongReply = nullptr)
{
  auto listenOnLoopback = [](Pairing& pairing, std::uint8_t id) {
    int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in6 local {};
    local.sin6_family = AF_INET6;
    local.sin6_addr = in6addr_loopback;
    socklen_t length = sizeof(local);
    if (::bind(fd, reinterpret_cast<sockaddr *>(&local), length) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr *>(&local), &length) != 0 ||
        ::listen(fd, 1) != 0)
    {
      std::cerr << "mesh listener setup failed: " << std::strerror(errno) << "\n";
      std::exit(1);
    }
    pairing.activate = true;
    pairing.peerApplicationName = meshAdvertiserName;
    pairing.role = ServiceRole::clients;
    pairing.secret.back() = id;
    pairing.address.back() = 1;
    pairing.port = ntohs(local.sin6_port);
    return fd;
  };
  Pairing first, second;
  const int silent = listenOnLoopback(first, 1);
  const int live = listenOnLoopback(second, 2);
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);

  // Empty startup parameters. Both subscriptions arrive on the Neuron stream.
  const auto& magic = Detail::containerParametersMagic;
  Bytes params(magic.begin(), magic.end());
  params.resize(params.size() + 16 + 4 + 4 + 2 + 1); // uuid, resources, no isolated cgroups
  Detail::appendU32LE(params, UINT32_MAX);
  Detail::appendU32LE(params, pair[0]);
  params.resize(params.size() + 8); // CPU range
  params.insert(params.end(), {1, 'x'});
  params.resize(params.size() + 9 + 12 + 18 + 2 + 4 + 1 + 12); // roles and groups through task attempt
  const int startup = ::memfd_create("mesh-params", MFD_CLOEXEC);
  expect(::write(startup, params.data(), params.size()) == static_cast<ssize_t>(params.size()), "mesh startup");
  ::setenv("PRODIGY_PARAMS_FD", std::to_string(startup).c_str(), 1);
  int status = -1;
  std::thread subscriber([&] { status = meshMain(0, nullptr); });

  auto announce = [&](const Pairing& pairing) {
    Bytes payload, frame;
    expect(encodePairingPayload(pairing, payload) == Result::ok &&
               buildMessageFrame(frame, ContainerTopic::subscriptionPairing, payload) == Result::ok &&
               ::write(pair[1], frame.data(), frame.size()) == static_cast<ssize_t>(frame.size()),
           "announce mesh pairing");
  };
  auto acceptWithin = [](int fd, int milliseconds) {
    pollfd waitFor {fd, POLLIN, 0};
    return ::poll(&waitFor, 1, milliseconds) > 0 ? ::accept(fd, nullptr, nullptr) : -1;
  };

  announce(first);
  const int stalled = acceptWithin(silent, 3000);
  std::uint8_t line[7];
  expect(stalled >= 0 && readExact(stalled, line, sizeof(line)), "silent peer gets first ping");
  announce(second);
  if (revoke)
  {
    first.activate = false;
    announce(first);
  }
  if (wrongReply)
  {
    const auto size = std::strlen(wrongReply);
    expect(::send(stalled, wrongReply, size, MSG_NOSIGNAL) == static_cast<ssize_t>(size), "send wrong reply");
  }
  const int connected = acceptWithin(live, revoke || wrongReply ? 1000 : 3500);
  expect(connected >= 0, wrongReply ? "wrong reply ends attempt" :
                         revoke ? "revocation cancels pending attempt" : "silent peer times out");
  if (connected >= 0)
  {
    pollfd closed {stalled, POLLIN, 0};
    expect(::poll(&closed, 1, 500) > 0 && ::recv(stalled, line, sizeof(line), MSG_DONTWAIT) == 0,
           "the subscriber closed the silent connection");
    for (unsigned round = 1; round <= requiredRounds; ++round)
    {
      expect(readExact(connected, line, sizeof(line)) && line[5] == '0' + round &&
                 sendLine(connected, "pong", round) == Result::ok, "replacement exchanges ping and pong");
    }
    MessageFrame frame;
    while (readFrame(pair[1], frame) && frame.topic != ContainerTopic::healthy)
    {
    }
    expect(frame.topic == ContainerTopic::healthy, "replacement reaches ready");
    (void)::close(connected);
  }
  (void)::shutdown(pair[1], SHUT_WR);
  subscriber.join();
  expect(status == 0, "subscriber exits cleanly");
  ::unsetenv("PRODIGY_PARAMS_FD");
  for (int fd : {stalled, silent, live, pair[0], pair[1]})
  {
    (void)::close(fd);
  }
}

void listenerFromEnvironment(void)
{
  int fd = 0;
  ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::ok && fd == -1, "unset: no listener");
  ::setenv("PRODIGY_NEURON_LISTENER_FD", "", 1);
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::ok && fd == -1, "empty: no listener");
  ::setenv("PRODIGY_NEURON_LISTENER_FD", "3x", 1);
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::argument, "not a number fails closed");
  ::setenv("PRODIGY_NEURON_LISTENER_FD", "99999999999", 1);
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::argument, "out of range fails closed");
  int pipeFDs[2] {};
  (void)::pipe(pipeFDs);
  ::setenv("PRODIGY_NEURON_LISTENER_FD", std::to_string(pipeFDs[0]).c_str(), 1);
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::argument, "a pipe fails closed");
  int pair[2] {};
  (void)::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair);
  ::setenv("PRODIGY_NEURON_LISTENER_FD", std::to_string(pair[0]).c_str(), 1);
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::argument, "a connected socket fails closed");
  Listener listener = makeListener("prodigy-sdk-env");
  ::setenv("PRODIGY_NEURON_LISTENER_FD", std::to_string(listener.fd).c_str(), 1);
  expect(IOUring::neuronListenerFDFromEnvironment(fd) == Result::ok && fd == listener.fd, "a listening unix socket is used");
  ::unsetenv("PRODIGY_NEURON_LISTENER_FD");

  // The blocking re-attach replays only what was signaled.
  AttachedNeuron neuron(NeuronHub(nullptr, ContainerParameters {}), pair[1], listener.fd);
  neuron.hub.queueReady();
  std::vector<Bytes> drained;
  (void)neuron.hub.drainQueuedResponseBytes(drained);
  neuron.hub.queueStatistics(std::vector<MetricPair> {{1, 2}});
  const int restarted = connectTo(listener);
  sockaddr_un local {};
  socklen_t localLength = sizeof(local);
  expect(neuron.reattach() == Result::ok && neuron.fd >= 0 &&
             ::getsockname(neuron.fd, reinterpret_cast<sockaddr *>(&local), &localLength) == 0 && localLength == listener.length,
         "blocking re-attach accepts");
  drained.clear();
  MessageFrame frame;
  expect(neuron.hub.drainQueuedResponseBytes(drained) == Result::ok && drained.size() == 1 &&
             parseMessageFrame(drained[0], frame) == Result::ok && frame.topic == ContainerTopic::healthy,
         "re-attach drops stale responses and replays healthy only");
  (void)::close(restarted);
  (void)::close(neuron.fd);
  (void)::close(listener.fd);
  (void)::close(pair[0]);
  (void)::close(pipeFDs[0]);
  (void)::close(pipeFDs[1]);
}
} // namespace

int main(void)
{
  // A hang (a frame never answered, a lost re-attach) fails the test.
  ::alarm(30);
  {
    TestReactor probe;
    if (probe.valid() == false)
    {
      std::cout << "SKIP: io_uring unavailable\n";
      return 77;
    }
  }

  listenerFromEnvironment();
  subscriberDeadline();
  subscriberChangesPeer(false);
  subscriberChangesPeer(true);
  subscriberChangesPeer(false, "oops 1\n");
  subscriberChangesPeer(false, "pong 3\n");
  subscriberChangesPeer(false, "pong 1\npong 2\n");
  subscriberChangesPeer(false, "invalid without a newline");
  closeWithoutListener();
  fullSubmissionQueue();
  interruptedWaitGoesOn();
  largeSendsAreWholeAndOrdered();
  reattachAfterNeuronRestart();
  framesWhileDisconnectedFollowReplay();
  pairingHandoverFollowsTheConnection();
  cousinProgressFollowsTheFleetNotice();
  sendAfterStopOnLostStreamFails();
  heldFramesAreBounded();

  if (failures != 0)
  {
    return 1;
  }

  std::cout << "cpp io_uring reactor test passed\n";
  return 0;
}
