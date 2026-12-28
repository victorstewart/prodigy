/* SPDX-License-Identifier: Apache-2.0 */

#include "../io_uring_reactor.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {
using ProdigySDK::AdvertisementPairing;
using ProdigySDK::applyCredentialDelta;
using ProdigySDK::ContainerParameters;
using ProdigySDK::CredentialBundle;
using ProdigySDK::CredentialDelta;
using ProdigySDK::Dispatch;
using ProdigySDK::IPAddress;
using ProdigySDK::MetricPair;
using ProdigySDK::NeuronHub;
using ProdigySDK::ResourceDelta;
using ProdigySDK::Result;
using ProdigySDK::SubscriptionPairing;
using ProdigySDK::U128;
using ProdigySDK::IOUring::AttachedNeuron;
using ProdigySDK::IOUring::NeuronEvent;
using ProdigySDK::IOUring::Reactor;
using ProdigySDK::IOUring::ReactorEvent;

constexpr unsigned requiredRounds = 3;
constexpr std::uint64_t statPairingActivity = 1;
// The subscriber dials the advertiser application's `clients` service.
constexpr char meshAdvertiserName[] = "CppMeshPingPongAdvertiser";
constexpr std::uint64_t statResourceActivity = 2;
constexpr std::uint64_t statCredentialActivity = 3;

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

struct Event {
  enum Kind { listenReadable, connectReady, sessionReadable, timer } kind;
  // A cancelled socket's completion may arrive after its fd is reused.
  std::uint64_t generation = 0;
};

bool isUnspecified(const U128& bytes)
{
  for (std::uint8_t byte : bytes)
  {
    if (byte != 0)
    {
      return false;
    }
  }

  return true;
}

bool sameSecret(const U128& left, const U128& right)
{
  return left == right;
}

// A peer that moved has its old address revoked under the same secret.
bool revokes(const ProdigySDK::Pairing& revoke, const ProdigySDK::Pairing& held)
{
  return sameSecret(revoke.secret, held.secret) && revoke.address == held.address;
}

Result private6Address(const ContainerParameters& parameters, IPAddress& address)
{
  if (parameters.private6.isIPv6 == false || isUnspecified(parameters.private6.address))
  {
    return Result::argument;
  }

  address.address = parameters.private6.address;
  address.isIPv6 = true;
  return Result::ok;
}

Result makeIPv6Address(const U128& bytes, std::uint16_t port, sockaddr_in6& address)
{
  if (isUnspecified(bytes))
  {
    return Result::argument;
  }

  address = {};
  address.sin6_family = AF_INET6;
  address.sin6_port = htons(port);
  std::memcpy(&address.sin6_addr, bytes.data(), bytes.size());
  return Result::ok;
}

Result sendLine(int fd, const char *label, unsigned value)
{
  char line[32];
  const int length = std::snprintf(line, sizeof(line), "%s %u\n", label, value);
  if (length <= 0 || static_cast<std::size_t>(length) >= sizeof(line))
  {
    return Result::argument;
  }

  const char *cursor = line;
  std::size_t remaining = static_cast<std::size_t>(length);
  while (remaining > 0)
  {
    const ssize_t bytesWritten = ::send(fd, cursor, remaining, MSG_NOSIGNAL);
    if (bytesWritten == 0)
    {
      return Result::io;
    }

    if (bytesWritten < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      return Result::io;
    }

    cursor += bytesWritten;
    remaining -= static_cast<std::size_t>(bytesWritten);
  }

  return Result::ok;
}

bool parseLine(const std::string& line, const char *label, unsigned& value)
{
  return std::sscanf(line.c_str(), label, &value) == 1;
}

MetricPair metric(std::uint64_t key, std::uint64_t value)
{
  return MetricPair {key, value};
}

MetricPair activityMetric(
    std::uint64_t slot,
    const ContainerParameters& parameters,
    std::uint64_t value)
{
  return metric(
      (slot << 8u) | static_cast<std::uint64_t>(parameters.datacenterUniqueTag),
      value);
}

void queueStats(ProdigySDK::NeuronHub& hub, std::initializer_list<MetricPair> metrics)
{
  hub.queueStatistics(metrics);
}

struct State {
  bool advertiser = false;
  bool ready = false;
  bool succeeded = false;
  std::uint64_t generation = 0;
  int timerFD = -1;
  Clock::time_point deadline {};
  Clock::time_point attemptEnd {};
  Clock::time_point retryAt {};
  int listenFD = -1;
  int sessionFD = -1;
  std::string readBuffer;
  unsigned expectedRound = 0;
  // Each pairing contains one address. Scan in activation order.
  std::vector<SubscriptionPairing> subscriptions;
  std::size_t next = 0;
  std::vector<AdvertisementPairing> advertisements;
  CredentialBundle credentials;
  std::uint64_t pairingEvents = 0;
  std::uint64_t resourceDeltaEvents = 0;
  std::uint64_t credentialRefreshEvents = 0;

  explicit State(const ContainerParameters& parameters)
      : advertiser(parameters.ownServices.empty() == false),
        credentials(parameters.credentialBundle.value_or(CredentialBundle {}))
  {
  }

  ~State()
  {
    if (timerFD >= 0)
    {
      (void)::close(timerFD);
    }
  }

  void closeSession(void)
  {
    if (sessionFD >= 0)
    {
      if (!advertiser)
      {
        // Wake any outstanding reactor poll before dropping our descriptor.
        (void)::shutdown(sessionFD, SHUT_RDWR);
      }
      (void)::close(sessionFD);
      ++generation;
      sessionFD = -1;
    }

    readBuffer.clear();
  }

  void note(NeuronHub& hub, std::uint64_t& counter, std::uint64_t slot)
  {
    counter += 1;
    queueStats(hub, {activityMetric(slot, hub.parameters, counter)});
  }

  // Advertisement and subscription pairings share one record type, so each
  // direction has its own name.
  void applySubscription(const SubscriptionPairing& pairing)
  {
    if (pairing.peerIs(meshAdvertiserName, ProdigySDK::ServiceRole::clients) == false)
    {
      return;
    }

    for (std::size_t i = 0; i < subscriptions.size(); ++i)
    {
      const auto& held = subscriptions[i];
      if (!sameSecret(held.secret, pairing.secret))
      {
        continue;
      }
      // Ignore replays and late revocations for a superseded address.
      if (held == pairing || (!pairing.activate && !revokes(pairing, held)))
      {
        return;
      }
      if (sessionFD >= 0 && i + 1 == next)
      {
        closeSession();
      }
      subscriptions.erase(subscriptions.begin() + i);
      if (i < next)
      {
        --next;
      }
      break;
    }
    if (pairing.activate)
    {
      subscriptions.push_back(pairing);
      if (deadline == Clock::time_point {})
      {
        deadline = Clock::now() + 45s;
      }
      retryAt = {};
    }
  }

  void applyAdvertisement(const AdvertisementPairing& pairing)
  {
    if (pairing.activate)
    {
      for (AdvertisementPairing& existing : advertisements)
      {
        if (sameSecret(existing.secret, pairing.secret))
        {
          existing = pairing;
          return;
        }
      }

      advertisements.push_back(pairing);
      return;
    }

    for (auto it = advertisements.begin(); it != advertisements.end(); ++it)
    {
      if (revokes(pairing, *it))
      {
        advertisements.erase(it);
        return;
      }
    }
  }

  void applySubscription(NeuronHub& hub, const SubscriptionPairing& pairing)
  {
    applySubscription(pairing);
    note(hub, pairingEvents, statPairingActivity);
  }

  void applyAdvertisement(NeuronHub& hub, const AdvertisementPairing& pairing)
  {
    applyAdvertisement(pairing);
    note(hub, pairingEvents, statPairingActivity);
  }

  void noteResourceDelta(NeuronHub& hub, const ResourceDelta& delta)
  {
    (void)delta;
    note(hub, resourceDeltaEvents, statResourceActivity);
  }

  void noteCredentialsRefresh(NeuronHub& hub, const CredentialDelta& delta)
  {
    applyCredentialDelta(credentials, delta);
    note(hub, credentialRefreshEvents, statCredentialActivity);
  }

  void prime(NeuronHub& hub, const ContainerParameters& parameters)
  {
    for (const SubscriptionPairing& pairing : parameters.subscriptionPairings)
    {
      applySubscription(hub, pairing);
    }

    for (const AdvertisementPairing& pairing : parameters.advertisementPairings)
    {
      applyAdvertisement(hub, pairing);
    }
  }

  bool allowsPeer(const sockaddr_in6& peer) const
  {
    if (advertisements.empty())
    {
      return false;
    }

    for (const AdvertisementPairing& pairing : advertisements)
    {
      if (std::memcmp(&peer.sin6_addr, pairing.address.data(), pairing.address.size()) == 0)
      {
        return true;
      }
    }

    return false;
  }
};

class MeshDispatch final : public Dispatch {
private:

  State& state;

public:

  explicit MeshDispatch(State& inputState)
      : state(inputState)
  {
  }

  void subscriptionPairing(NeuronHub& hub, const SubscriptionPairing& pairing) override
  {
    state.applySubscription(hub, pairing);
  }

  void advertisementPairing(NeuronHub& hub, const AdvertisementPairing& pairing) override
  {
    state.applyAdvertisement(hub, pairing);
  }

  void resourceDelta(NeuronHub& hub, const ResourceDelta& delta) override
  {
    state.noteResourceDelta(hub, delta);
  }

  void credentialsRefresh(NeuronHub& hub, const CredentialDelta& delta) override
  {
    state.noteCredentialsRefresh(hub, delta);
    hub.queueCredentialsRefreshAck();
  }
};

Result openAdvertiserListener(const ContainerParameters& parameters, int& fd)
{
  fd = -1;
  if (parameters.ownServices.empty())
  {
    return Result::argument;
  }

  IPAddress address;
  Result result = private6Address(parameters, address);
  if (result != Result::ok)
  {
    return result;
  }

  sockaddr_in6 local {};
  result = makeIPv6Address(address.address, parameters.ownServices.front().port, local);
  if (result != Result::ok)
  {
    return result;
  }

  const int socketFD = ::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
  if (socketFD < 0)
  {
    return Result::io;
  }

  const int reuse = 1;
  (void)::setsockopt(socketFD, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  if (::bind(socketFD, reinterpret_cast<const sockaddr *>(&local), sizeof(local)) != 0 ||
      ::listen(socketFD, 16) != 0)
  {
    (void)::close(socketFD);
    return Result::io;
  }

  fd = socketFD;
  return Result::ok;
}

Result maybeSignalReady(Reactor<Event>::NeuronHandle& neuron, State& state)
{
  if (state.ready)
  {
    return Result::ok;
  }

  state.ready = true;
  return neuron.ready();
}

Result armSessionReadable(Reactor<Event>& reactor, const State& state)
{
  if (state.sessionFD < 0)
  {
    return Result::argument;
  }

  return reactor.onceReadable(state.sessionFD, {Event::sessionReadable, state.generation});
}

Result schedule(Reactor<Event>& reactor, State& state, Clock::time_point when)
{
  if (state.timerFD < 0)
  {
    state.timerFD = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (state.timerFD < 0 || reactor.onceReadable(state.timerFD, {Event::timer}) != Result::ok)
    {
      return Result::io;
    }
  }

  const auto delay = std::max(1ns, std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::min(when, state.deadline) - Clock::now()));
  itimerspec timer {};
  timer.it_value.tv_sec = delay / 1s;
  timer.it_value.tv_nsec = (delay % 1s).count();
  return ::timerfd_settime(state.timerFD, 0, &timer, nullptr) == 0 ? Result::ok : Result::io;
}

Result dialNext(Reactor<Event>& reactor, State& state)
{
  if (Clock::now() >= state.deadline)
  {
    return Result::io;
  }
  if (state.sessionFD >= 0)
  {
    if (Clock::now() < state.attemptEnd)
    {
      return Result::ok;
    }
    state.closeSession();
  }
  if (Clock::now() < state.retryAt)
  {
    return Result::ok;
  }
  if (state.retryAt != Clock::time_point {})
  {
    state.next = 0;
    state.retryAt = {};
  }

  while (state.next < state.subscriptions.size() && Clock::now() < state.deadline)
  {
    const auto& pairing = state.subscriptions[state.next++];
    sockaddr_in6 remote {};
    if (makeIPv6Address(pairing.address, pairing.port, remote) != Result::ok)
    {
      continue;
    }

    state.sessionFD = ::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
    if (state.sessionFD < 0)
    {
      return Result::io;
    }
    state.attemptEnd = Clock::now() + 2s;
    if (::connect(state.sessionFD, reinterpret_cast<const sockaddr *>(&remote), sizeof(remote)) != 0 &&
        errno != EINPROGRESS)
    {
      state.closeSession();
      continue;
    }

    // Check SO_ERROR ourselves so a refused connection only ends this attempt.
    Result result = reactor.onceWritable(state.sessionFD, {Event::connectReady, state.generation});
    return result == Result::ok ? schedule(reactor, state, state.attemptEnd) : result;
  }

  state.retryAt = state.subscriptions.empty() ? state.deadline : Clock::now() + 250ms;
  return schedule(reactor, state, state.retryAt);
}

Result reconcile(
    Reactor<Event>& reactor,
    Reactor<Event>::NeuronHandle& neuron,
    const ContainerParameters& parameters,
    State& state)
{
  if (state.advertiser)
  {
    if (state.listenFD < 0)
    {
      Result result = openAdvertiserListener(parameters, state.listenFD);
      if (result != Result::ok)
      {
        return result;
      }

      result = maybeSignalReady(neuron, state);
      if (result != Result::ok)
      {
        return result;
      }

      return reactor.onceReadable(state.listenFD, {Event::listenReadable});
    }

    return Result::ok;
  }

  return state.succeeded || state.deadline == Clock::time_point {} ? Result::ok : dialNext(reactor, state);
}

Result handleAdvertiserReadable(
    Reactor<Event>& reactor,
    State& state)
{
  while (true)
  {
    sockaddr_in6 peer {};
    socklen_t peerSize = sizeof(peer);
    const int acceptedFD = ::accept4(
        state.listenFD,
        reinterpret_cast<sockaddr *>(&peer),
        &peerSize,
        SOCK_NONBLOCK);
    if (acceptedFD < 0)
    {
      if (errno == EAGAIN || errno == EWOULDBLOCK)
      {
        return reactor.onceReadable(state.listenFD, {Event::listenReadable});
      }

      if (errno == EINTR || errno == ECONNABORTED)
      {
        continue;
      }

      return Result::io;
    }

    if (state.sessionFD >= 0 || state.allowsPeer(peer) == false)
    {
      (void)::close(acceptedFD);
      continue;
    }

    state.sessionFD = acceptedFD;
    state.readBuffer.clear();

    Result result = reactor.onceReadable(state.listenFD, {Event::listenReadable});
    if (result != Result::ok)
    {
      return result;
    }

    return armSessionReadable(reactor, state);
  }
}

Result handleConnectReady(Reactor<Event>& reactor, State& state)
{
  int error = 0;
  socklen_t size = sizeof(error);
  if (::getsockopt(state.sessionFD, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0)
  {
    return Result::io;
  }
  state.expectedRound = 1;
  Result result = sendLine(state.sessionFD, "ping", state.expectedRound);
  if (result != Result::ok)
  {
    return result;
  }

  return armSessionReadable(reactor, state);
}

Result handleSessionReadable(
    Reactor<Event>& reactor,
    Reactor<Event>::NeuronHandle& neuron,
    State& state)
{
  char buffer[256];
  bool ended = false;
  while (true)
  {
    const ssize_t bytesRead = ::recv(state.sessionFD, buffer, sizeof(buffer), 0);
    if (bytesRead == 0)
    {
      // The peer closes right after its last line, which still counts.
      ended = true;
      break;
    }

    if (bytesRead < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      if (errno == EAGAIN || errno == EWOULDBLOCK)
      {
        break;
      }

      return Result::io;
    }

    state.readBuffer.append(buffer, buffer + bytesRead);
    if (!state.advertiser)
    {
      // Only one ping is outstanding. Return to the reactor between reads
      // so a busy peer cannot prevent a timeout or withdrawal.
      const std::string expected = "pong " + std::to_string(state.expectedRound) + "\n";
      if (!expected.starts_with(state.readBuffer))
      {
        return Result::protocol;
      }
      break;
    }
  }

  while (true)
  {
    const std::size_t newline = state.readBuffer.find('\n');
    if (newline == std::string::npos)
    {
      break;
    }

    const std::string line = state.readBuffer.substr(0, newline);
    state.readBuffer.erase(0, newline + 1);

    unsigned value = 0;
    if (state.advertiser)
    {
      if (parseLine(line, "ping %u", value) == false)
      {
        return Result::protocol;
      }

      Result result = sendLine(state.sessionFD, "pong", value);
      if (result != Result::ok)
      {
        return result;
      }

      if (value >= requiredRounds)
      {
        result = maybeSignalReady(neuron, state);
        state.closeSession();
        return result;
      }
    }
    else
    {
      if (state.expectedRound == requiredRounds)
      {
        Result result = maybeSignalReady(neuron, state);
        state.succeeded = true;
        state.closeSession();
        return result;
      }

      Result result = sendLine(state.sessionFD, "ping", ++state.expectedRound);
      if (result != Result::ok)
      {
        return result;
      }
    }
  }

  if (ended)
  {
    state.closeSession();
    return Result::ok;
  }

  return armSessionReadable(reactor, state);
}
} // namespace

int main(int argc, char *argv[])
{
  ContainerParameters parameters;
  Result result = ProdigySDK::IOUring::loadContainerParametersFromProcess(argc, argv, parameters);
  if (result != Result::ok)
  {
    return 1;
  }

  // The Neuron reconnects here after it restarts; the reactor re-attaches
  // and replays runtimeReady/ready on the new stream.
  int listenerFD = -1;
  result = ProdigySDK::IOUring::neuronListenerFDFromEnvironment(listenerFD);
  if (result != Result::ok)
  {
    return 1;
  }

  State state {parameters};
  MeshDispatch dispatch {state};
  AttachedNeuron neuron {ProdigySDK::NeuronHub(&dispatch, std::move(parameters)), -1, listenerFD};

  Reactor<Event> reactor;
  if (reactor.valid() == false)
  {
    return 1;
  }

  Reactor<Event>::NeuronHandle handle;
  result = reactor.attachNeuron(neuron, handle);
  if (result != Result::ok)
  {
    return 1;
  }

  result = handle.runtimeReady();
  if (result != Result::ok)
  {
    return 1;
  }

  state.prime(neuron.endpoint(), neuron.endpoint().parameters);
  result = reconcile(reactor, handle, neuron.endpoint().parameters, state);
  if (result != Result::ok)
  {
    return 1;
  }

  while (true)
  {
    ReactorEvent<Event> event;
    result = reactor.next(event);
    if (result != Result::ok)
    {
      break;
    }

    if (const auto *neuronEvent = std::get_if<NeuronEvent>(&event))
    {
      // closed: the stream ended after stop, or with no listener to
      // re-attach on. reattached falls through: the restarted Neuron
      // replays the pairings, which reconcile treats as already known.
      if (*neuronEvent == NeuronEvent::shutdown || *neuronEvent == NeuronEvent::closed)
      {
        result = Result::ok;
        break;
      }

      result = reconcile(reactor, handle, neuron.endpoint().parameters, state);
      if (result != Result::ok)
      {
        break;
      }

      continue;
    }

    const Event app = std::get<Event>(event);
    switch (app.kind)
    {
      case Event::timer:
      {
        // A pairing update may have reprogrammed the timer since it fired.
        std::uint64_t ticks;
        (void)::read(state.timerFD, &ticks, sizeof(ticks));
        result = reactor.onceReadable(state.timerFD, {Event::timer});
        break;
      }
      case Event::listenReadable:
        result = handleAdvertiserReadable(reactor, state);
        break;
      case Event::connectReady:
      case Event::sessionReadable:
        if (app.generation != state.generation ||
            (!state.advertiser && Clock::now() >= std::min(state.attemptEnd, state.deadline)))
        {
          break;
        }
        result = app.kind == Event::connectReady ? handleConnectReady(reactor, state)
                                                 : handleSessionReadable(reactor, handle, state);
        if (result == Result::io || result == Result::protocol)
        {
          // The session broke, not this process: an advertiser serves the
          // next subscriber, and a subscriber connects again.
          state.closeSession();
          result = Result::ok;
        }
        break;
    }

    if (result != Result::ok)
    {
      break;
    }

    result = reconcile(reactor, handle, neuron.endpoint().parameters, state);
    if (result != Result::ok)
    {
      break;
    }
  }

  state.closeSession();
  if (state.listenFD >= 0)
  {
    (void)::close(state.listenFD);
  }

  return result == Result::ok ? 0 : 1;
}
