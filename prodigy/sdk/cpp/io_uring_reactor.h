/* SPDX-License-Identifier: Apache-2.0 */

#pragma once

#include "neuron_hub.h"

#include <liburing.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <limits>
#include <map>
#include <memory>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <variant>
#include <vector>

namespace ProdigySDK::IOUring {
enum class NeuronEvent : std::uint8_t {
  activity = 1,
  shutdown = 2,
  // The stream ended with no listener to re-attach on (never after shutdown).
  closed = 3,
  // The Neuron restarted and connected to PRODIGY_NEURON_LISTENER_FD: the
  // new stream replaced the lost one and the latched ready/runtimeReady
  // frames were queued on it first.
  reattached = 4,
};

enum class Interest : std::uint16_t {
  readable = POLLIN | POLLERR | POLLHUP,
  writable = POLLOUT | POLLERR | POLLHUP,
};

template <typename AppEvent>
using ReactorEvent = std::variant<NeuronEvent, AppEvent>;

namespace Detail {
enum class Operation : std::uint8_t {
  neuronRecv = 1,
  neuronSend = 2,
  watchFD = 3,
  neuronAccept = 4,
};

// operation in bits 0-7, source index in bits 8-31, stream generation in
// bits 32-63, so a completion for a replaced Neuron stream is recognised.
inline std::uint64_t packUserData(Operation operation, std::size_t index, std::uint32_t generation = 0)
{
  return (static_cast<std::uint64_t>(generation) << 32u) |
         ((static_cast<std::uint64_t>(index) & 0xffffffu) << 8u) |
         static_cast<std::uint64_t>(operation);
}

inline Operation unpackOperation(std::uint64_t userData)
{
  return static_cast<Operation>(userData & 0xffu);
}

inline std::size_t unpackIndex(std::uint64_t userData)
{
  return static_cast<std::size_t>((userData >> 8u) & 0xffffffu);
}

inline std::uint32_t unpackGeneration(std::uint64_t userData)
{
  return static_cast<std::uint32_t>(userData >> 32u);
}

inline bool streamLost(int error)
{
  return error == ECONNRESET || error == EPIPE || error == ENOTCONN;
}

inline bool validNeuronListenerFD(int fd)
{
  if (fd < 0 || ::fcntl(fd, F_GETFD) < 0)
  {
    return false;
  }

  int domain = 0;
  int type = 0;
  int accepting = 0;
  socklen_t length = sizeof(int);
  if (::getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &length) != 0 || length != sizeof(int))
  {
    return false;
  }
  length = sizeof(int);
  if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0 || length != sizeof(int))
  {
    return false;
  }
  length = sizeof(int);
  if (::getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &length) != 0 || length != sizeof(int))
  {
    return false;
  }

  return domain == AF_UNIX && type == SOCK_STREAM && accepting == 1;
}

inline Result setNonBlocking(int fd)
{
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0)
  {
    return Result::io;
  }

  if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
  {
    return Result::io;
  }

  return Result::ok;
}

inline Result readAllFromFD(int fd, Bytes& output)
{
  output.clear();
  if (::lseek(fd, 0, SEEK_SET) < 0)
  {
    (void)::close(fd);
    return Result::io;
  }
  std::array<std::uint8_t, 65'536> buffer {};

  while (true)
  {
    const ssize_t bytesRead = ::read(fd, buffer.data(), buffer.size());
    if (bytesRead == 0)
    {
      (void)::close(fd);
      return Result::ok;
    }

    if (bytesRead < 0)
    {
      if (errno == EINTR)
      {
        continue;
      }

      (void)::close(fd);
      return Result::io;
    }

    if (static_cast<std::size_t>(bytesRead) > MaxMessageFrameBytes - output.size())
    {
      (void)::close(fd);
      output.clear();
      return Result::protocol;
    }

    output.insert(output.end(), buffer.begin(), buffer.begin() + bytesRead);
  }
}

inline short interestMask(Interest interest)
{
  return static_cast<short>(interest);
}

// The topic of an encoded frame (little-endian at bytes 4-5 of the header).
inline ContainerTopic frameTopic(const Bytes& frame)
{
  if (frame.size() < 6)
  {
    return ContainerTopic::none;
  }
  return static_cast<ContainerTopic>(static_cast<std::uint16_t>(frame[4]) | (static_cast<std::uint16_t>(frame[5]) << 8u));
}
} // namespace Detail

// The most encoded frame bytes a reactor holds for the next Neuron while no
// stream is open (the replay is not counted); a send past it fails.
constexpr std::size_t maxHeldFrameBytes = 16777216;

// The listener the Neuron reconnects to after a restart, as the native hub
// reads it. Unset or empty: fd is -1 and a lost stream cannot be re-attached.
// Set: it must be the decimal number of an open, listening AF_UNIX stream
// socket, or the result is Result::argument (fail closed).
inline Result neuronListenerFDFromEnvironment(int& fd)
{
  fd = -1;
  const char *value = std::getenv("PRODIGY_NEURON_LISTENER_FD");
  if (value == nullptr || *value == '\0')
  {
    return Result::ok;
  }

  std::int64_t parsed = 0;
  for (const char *cursor = value; *cursor != '\0'; ++cursor)
  {
    if (*cursor < '0' || *cursor > '9')
    {
      return Result::argument;
    }

    parsed = parsed * 10 + (*cursor - '0');
    if (parsed > std::numeric_limits<int>::max())
    {
      return Result::argument;
    }
  }

  if (Detail::validNeuronListenerFD(static_cast<int>(parsed)) == false)
  {
    return Result::argument;
  }

  fd = static_cast<int>(parsed);
  return Result::ok;
}

// Blocks until the Neuron connects to the listener; the new stream is
// close-on-exec.
inline Result acceptNeuronConnection(int listenerFD, int& fd)
{
  fd = -1;
  if (listenerFD < 0)
  {
    return Result::argument;
  }

  while (true)
  {
    const int accepted = ::accept4(listenerFD, nullptr, nullptr, SOCK_CLOEXEC);
    if (accepted >= 0)
    {
      fd = accepted;
      return Result::ok;
    }

    if (errno == EINTR || errno == ECONNABORTED)
    {
      continue;
    }

    if (errno == EAGAIN || errno == EWOULDBLOCK)
    {
      pollfd waitFor {listenerFD, POLLIN, 0};
      if (::poll(&waitFor, 1, -1) < 0 && errno != EINTR)
      {
        return Result::io;
      }
      continue;
    }

    return Result::io;
  }
}

inline Result loadContainerParametersFromProcess(
    int argc,
    char *argv[],
    ContainerParameters& parameters)
{
  return loadContainerParametersFromEnvOrArgv(argc, argv, parameters, Detail::readAllFromFD);
}

struct AttachedNeuron {
  NeuronHub hub;
  FrameDecoder decoder;
  int fd = -1;
  // PRODIGY_NEURON_LISTENER_FD, or -1 when the Neuron cannot reconnect.
  int listenerFD = -1;
  std::array<std::uint8_t, 4096> readBuffer {};

  AttachedNeuron(NeuronHub inputHub, int inputFD = -1, int inputListenerFD = -1)
      : hub(std::move(inputHub)),
        fd(inputFD >= 0 ? inputFD : hub.parameters.neuronFD),
        listenerFD(inputListenerFD)
  {
  }

  static Result fromProcess(
      Dispatch *dispatch,
      int argc,
      char *argv[],
      AttachedNeuron& output)
  {
    int listener = -1;
    Result result = neuronListenerFDFromEnvironment(listener);
    if (result != Result::ok)
    {
      return result;
    }

    ContainerParameters parameters;
    result = loadContainerParametersFromProcess(argc, argv, parameters);
    if (result != Result::ok)
    {
      return result;
    }

    output = AttachedNeuron(NeuronHub(dispatch, std::move(parameters)), -1, listener);
    return Result::ok;
  }

  // Blocking re-attach for callers that drive the stream themselves: wait
  // for the restarted Neuron on the listener, replace the lost stream, drop
  // its partial inbound bytes, and queue the latched ready/runtimeReady
  // replay on the hub. Write hub.drainQueuedResponseBytes() before anything
  // else. The Reactor does this asynchronously on its own.
  Result reattach(void)
  {
    int accepted = -1;
    Result result = acceptNeuronConnection(listenerFD, accepted);
    if (result != Result::ok)
    {
      return result;
    }

    if (fd >= 0)
    {
      (void)::close(fd);
    }
    fd = accepted;
    decoder.clear();
    hub.queueReplayForNewConnection();
    return Result::ok;
  }

  NeuronHub& endpoint(void)
  {
    return hub;
  }

  const NeuronHub& endpoint(void) const
  {
    return hub;
  }
};

template <typename AppEvent>
class Reactor {
private:

  // One attached Neuron stream. Sends to it go out one at a time in FIFO
  // order, each resubmitted until every byte is written. Decoded frames wait
  // here so an early return (shutdown) never drops the rest of a batch.
  struct NeuronSource {
    AttachedNeuron *neuron = nullptr;
    std::uint32_t generation = 0;
    bool connected = true;
    bool shutdownReported = false;
    std::deque<Bytes> sendQueue;
    // Frames produced while no stream is open; they follow the replay on the
    // next stream.
    std::deque<Bytes> heldFrames;
    std::size_t heldBytes = 0;
    std::size_t sendOffset = 0;
    bool sendInFlight = false;
    // A send still in flight on a replaced stream keeps its buffer until its
    // completion arrives.
    std::map<std::uint32_t, Bytes> retiredSends;
    std::deque<MessageFrame> pendingFrames;
  };

  struct WatchOperation {
    int fd = -1;
    short mask = 0;
    bool checkConnect = false;
    AppEvent event;
  };

  io_uring ring {};
  bool initialized = false;
  std::deque<AppEvent> immediateEvents;
  std::vector<std::unique_ptr<NeuronSource>> neurons;
  std::vector<std::unique_ptr<WatchOperation>> watches;
  std::vector<std::size_t> freeWatchSlots;

  // The submission queue holds 64 entries; when it is full, hand what it
  // holds to the kernel and take the freed entry.
  io_uring_sqe *getSQE(void)
  {
    io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    if (sqe == nullptr && io_uring_submit(&ring) >= 0)
    {
      sqe = io_uring_get_sqe(&ring);
    }

    return sqe;
  }

  Result queueReady(std::size_t neuronIndex)
  {
    neurons[neuronIndex]->neuron->hub.queueReady();
    return drainQueuedResponses(neuronIndex);
  }

  Result queueRuntimeReady(std::size_t neuronIndex)
  {
    neurons[neuronIndex]->neuron->hub.queueRuntimeReady();
    return drainQueuedResponses(neuronIndex);
  }

  Result submitSend(std::size_t neuronIndex)
  {
    NeuronSource& source = *neurons[neuronIndex];
    io_uring_sqe *sqe = getSQE();
    if (sqe == nullptr)
    {
      return Result::io;
    }

    const Bytes& frame = source.sendQueue.front();
    io_uring_prep_send(
        sqe,
        source.neuron->fd,
        frame.data() + source.sendOffset,
        static_cast<unsigned>(frame.size() - source.sendOffset),
        MSG_NOSIGNAL);
    io_uring_sqe_set_data64(sqe, Detail::packUserData(Detail::Operation::neuronSend, neuronIndex, source.generation));
    source.sendInFlight = true;
    return Result::ok;
  }

  Result queueFrames(std::size_t neuronIndex, std::vector<Bytes>& frames, bool bounded = true)
  {
    NeuronSource& source = *neurons[neuronIndex];
    if (source.connected == false)
    {
      // Without a listener, or after stop, no Neuron will re-attach: the
      // send fails, as it did before re-attach existed, and nothing is held.
      if (source.neuron->listenerFD < 0 || source.neuron->hub.shutdownRequested())
      {
        return frames.empty() ? Result::ok : Result::io;
      }

      // No stream yet: keep the frames for the next Neuron, as the native
      // hub does. Healthy, runtimeReady, credential failures and the pairing
      // handover declaration are latched and replayed instead; a handover
      // confirmation and cousin progress were for the connection that is gone.
      // Past maxHeldFrameBytes the send fails and holds none of them.
      auto held = [](const Bytes& frame) {
        const ContainerTopic topic = Detail::frameTopic(frame);
        return frame.empty() == false && topic != ContainerTopic::healthy && topic != ContainerTopic::runtimeReady &&
               topic != ContainerTopic::credentialFailing && topic != ContainerTopic::applicationMetrics &&
               topic != ContainerTopic::panel && topic != ContainerTopic::pairingHandover &&
               topic != ContainerTopic::cousinProgress;
      };
      std::size_t adding = 0;
      for (const Bytes& frame : frames)
      {
        if (held(frame))
        {
          adding += frame.size();
        }
      }
      if (bounded && adding > maxHeldFrameBytes - source.heldBytes)
      {
        return Result::io;
      }
      for (Bytes& frame : frames)
      {
        if (held(frame))
        {
          source.heldFrames.push_back(std::move(frame));
        }
      }
      source.heldBytes += adding;
      return Result::ok;
    }

    for (Bytes& frame : frames)
    {
      if (frame.empty() == false)
      {
        source.sendQueue.push_back(std::move(frame));
      }
    }

    if (source.sendInFlight || source.sendQueue.empty())
    {
      return Result::ok;
    }

    return submitSend(neuronIndex);
  }

  Result queueAutomaticResponses(std::size_t neuronIndex, std::vector<MessageFrame>& frames)
  {
    std::vector<Bytes> encoded;
    Result result = encodeMessageFrames(frames, encoded);
    if (result != Result::ok)
    {
      return result;
    }

    return queueFrames(neuronIndex, encoded);
  }

  Result drainQueuedResponses(std::size_t neuronIndex, bool bounded = true)
  {
    std::vector<Bytes> encoded;
    Result result = neurons[neuronIndex]->neuron->hub.drainQueuedResponseBytes(encoded);
    if (result != Result::ok)
    {
      return result;
    }

    return queueFrames(neuronIndex, encoded, bounded);
  }

  Result armWatch(std::size_t watchIndex)
  {
    if (watchIndex >= watches.size() || watches[watchIndex] == nullptr)
    {
      return Result::argument;
    }

    io_uring_sqe *sqe = getSQE();
    if (sqe == nullptr)
    {
      return Result::io;
    }

    WatchOperation& watch = *watches[watchIndex];
    io_uring_prep_poll_add(sqe, watch.fd, watch.mask);
    io_uring_sqe_set_data64(sqe, Detail::packUserData(Detail::Operation::watchFD, watchIndex));
    return Result::ok;
  }

  void releaseWatch(std::size_t watchIndex)
  {
    watches[watchIndex].reset();
    freeWatchSlots.push_back(watchIndex);
  }

  Result armNeuronRecv(std::size_t neuronIndex)
  {
    io_uring_sqe *sqe = getSQE();
    if (sqe == nullptr)
    {
      return Result::io;
    }

    NeuronSource& source = *neurons[neuronIndex];
    AttachedNeuron& neuron = *source.neuron;
    io_uring_prep_recv(
        sqe,
        neuron.fd,
        neuron.readBuffer.data(),
        static_cast<unsigned>(neuron.readBuffer.size()),
        0);
    io_uring_sqe_set_data64(sqe, Detail::packUserData(Detail::Operation::neuronRecv, neuronIndex, source.generation));
    return Result::ok;
  }

  Result armNeuronAccept(std::size_t neuronIndex)
  {
    io_uring_sqe *sqe = getSQE();
    if (sqe == nullptr)
    {
      return Result::io;
    }

    NeuronSource& source = *neurons[neuronIndex];
    io_uring_prep_accept(sqe, source.neuron->listenerFD, nullptr, nullptr, SOCK_CLOEXEC);
    io_uring_sqe_set_data64(sqe, Detail::packUserData(Detail::Operation::neuronAccept, neuronIndex, source.generation));
    return Result::ok;
  }

  // The Neuron stream is gone and the Neuron will reconnect to the listener.
  // Drop what was queued for the old stream, close it, and wait for the next
  // connection; the latched frames are replayed on it.
  Result beginReattach(std::size_t neuronIndex)
  {
    NeuronSource& source = *neurons[neuronIndex];
    AttachedNeuron& neuron = *source.neuron;
    if (source.sendInFlight)
    {
      source.retiredSends[source.generation] = std::move(source.sendQueue.front());
    }

    source.sendQueue.clear();
    source.sendOffset = 0;
    source.sendInFlight = false;
    source.connected = false;
    source.generation += 1;
    if (neuron.fd >= 0)
    {
      (void)::close(neuron.fd);
      neuron.fd = -1;
    }
    neuron.decoder.clear();
    return armNeuronAccept(neuronIndex);
  }

  // Runs decoded frames through the hub. True with event set when one should
  // be returned; frames decoded after a stop are dropped.
  Result processPendingFrames(std::size_t neuronIndex, ReactorEvent<AppEvent>& event, bool& produced)
  {
    produced = false;
    NeuronSource& source = *neurons[neuronIndex];
    AttachedNeuron& neuron = *source.neuron;
    bool processedFrame = false;
    while (source.pendingFrames.empty() == false)
    {
      if (neuron.hub.shutdownRequested())
      {
        // Frames decoded after stop are dropped unhandled, as the C reactor
        // does: no dispatch and no automatic response.
        source.pendingFrames.clear();
        break;
      }

      MessageFrame frame = std::move(source.pendingFrames.front());
      source.pendingFrames.pop_front();
      processedFrame = true;
      std::vector<MessageFrame> automaticResponses;
      Result result = neuron.hub.handleFrame(frame, automaticResponses);
      if (result != Result::ok)
      {
        return result;
      }

      result = queueAutomaticResponses(neuronIndex, automaticResponses);
      if (result != Result::ok)
      {
        return result;
      }

      result = drainQueuedResponses(neuronIndex);
      if (result != Result::ok)
      {
        return result;
      }

      if (neuron.hub.shutdownRequested() && source.shutdownReported == false)
      {
        source.shutdownReported = true;
        event = NeuronEvent::shutdown;
        produced = true;
        return Result::ok;
      }
    }

    // Shutdown is the last Neuron event.
    if (processedFrame && source.shutdownReported == false)
    {
      event = NeuronEvent::activity;
      produced = true;
    }

    return Result::ok;
  }

  Result handleSendCompletion(std::size_t neuronIndex, std::uint32_t generation, std::int32_t result)
  {
    NeuronSource& source = *neurons[neuronIndex];
    if (generation != source.generation)
    {
      source.retiredSends.erase(generation);
      return Result::ok;
    }

    source.sendInFlight = false;
    if (result == -EINTR || result == -EAGAIN)
    {
      return submitSend(neuronIndex);
    }

    if ((result < 0 && Detail::streamLost(-result)) || result == 0)
    {
      // The receive side sees the same loss and re-attaches or closes.
      source.sendQueue.clear();
      source.sendOffset = 0;
      source.connected = false;
      return Result::ok;
    }

    if (result < 0)
    {
      return Result::io;
    }

    source.sendOffset += static_cast<std::size_t>(result);
    if (source.sendOffset < source.sendQueue.front().size())
    {
      return submitSend(neuronIndex);
    }

    source.sendQueue.pop_front();
    source.sendOffset = 0;
    if (source.sendQueue.empty())
    {
      return Result::ok;
    }

    return submitSend(neuronIndex);
  }

public:

  class NeuronHandle {
  private:

    Reactor *reactor = nullptr;
    std::size_t index = 0;

    friend class Reactor<AppEvent>;

    NeuronHandle(Reactor *owner, std::size_t sourceIndex)
        : reactor(owner),
          index(sourceIndex)
    {
    }

  public:

    NeuronHandle(void) = default;

    Result ready(void)
    {
      if (reactor == nullptr || index >= reactor->neurons.size() || reactor->neurons[index]->neuron == nullptr)
      {
        return Result::argument;
      }

      return reactor->queueReady(index);
    }

    Result runtimeReady(void)
    {
      if (reactor == nullptr || index >= reactor->neurons.size() || reactor->neurons[index]->neuron == nullptr)
      {
        return Result::argument;
      }

      return reactor->queueRuntimeReady(index);
    }

    // See NeuronHub::reportCredentialFailing.
    Result reportCredentialFailing(CredentialKind kind, std::string_view name, std::uint64_t generation, std::string_view reason)
    {
      if (reactor == nullptr || index >= reactor->neurons.size() || reactor->neurons[index]->neuron == nullptr)
      {
        return Result::argument;
      }

      Result result = reactor->neurons[index]->neuron->hub.reportCredentialFailing(kind, name, generation, reason);
      return result == Result::ok ? reactor->drainQueuedResponses(index) : result;
    }

    // See NeuronHub::declarePairingHandover.
    Result declarePairingHandover(void)
    {
      if (reactor == nullptr || index >= reactor->neurons.size() || reactor->neurons[index]->neuron == nullptr)
      {
        return Result::argument;
      }

      reactor->neurons[index]->neuron->hub.declarePairingHandover();
      return reactor->drainQueuedResponses(index);
    }

    // See NeuronHub::confirmPairingHandover.
    Result confirmPairingHandover(const U128& retiring)
    {
      if (reactor == nullptr || index >= reactor->neurons.size() || reactor->neurons[index]->neuron == nullptr)
      {
        return Result::argument;
      }

      Result result = reactor->neurons[index]->neuron->hub.confirmPairingHandover(retiring);
      return result == Result::ok ? reactor->drainQueuedResponses(index) : result;
    }

    // See NeuronHub::reportCousinProgress.
    Result reportCousinProgress(const CousinProgress& progress)
    {
      if (reactor == nullptr || index >= reactor->neurons.size() || reactor->neurons[index]->neuron == nullptr)
      {
        return Result::argument;
      }

      Result result = reactor->neurons[index]->neuron->hub.reportCousinProgress(progress);
      return result == Result::ok ? reactor->drainQueuedResponses(index) : result;
    }
  };

  Reactor(void)
  {
    if (io_uring_queue_init(64, &ring, 0) == 0)
    {
      initialized = true;
    }
  }

  ~Reactor(void)
  {
    if (initialized)
    {
      io_uring_queue_exit(&ring);
    }
  }

  bool valid(void) const
  {
    return initialized;
  }

  Result emit(AppEvent event)
  {
    immediateEvents.push_back(std::move(event));
    return Result::ok;
  }

  Result attachNeuron(AttachedNeuron& neuron, NeuronHandle& handle)
  {
    if (initialized == false)
    {
      return Result::io;
    }

    if (neuron.fd < 0)
    {
      return Result::argument;
    }

    Result result = Detail::setNonBlocking(neuron.fd);
    if (result != Result::ok)
    {
      return result;
    }

    const std::size_t index = neurons.size();
    auto source = std::make_unique<NeuronSource>();
    source->neuron = &neuron;
    neurons.push_back(std::move(source));
    handle = NeuronHandle(this, index);
    return armNeuronRecv(index);
  }

  Result once(int fd, Interest interest, AppEvent event, bool checkConnect = false)
  {
    if (initialized == false || fd < 0)
    {
      return Result::argument;
    }

    auto operation = std::make_unique<WatchOperation>();
    operation->fd = fd;
    operation->mask = Detail::interestMask(interest);
    operation->checkConnect = checkConnect;
    operation->event = std::move(event);
    std::size_t index = watches.size();
    if (freeWatchSlots.empty() == false)
    {
      index = freeWatchSlots.back();
      freeWatchSlots.pop_back();
      watches[index] = std::move(operation);
    }
    else
    {
      watches.push_back(std::move(operation));
    }

    Result result = armWatch(index);
    if (result != Result::ok)
    {
      releaseWatch(index);
    }
    return result;
  }

  // Slots in use plus free slots; a completed watch's slot is reused.
  std::size_t watchTableSize(void) const
  {
    return watches.size();
  }

  Result onceReadable(int fd, AppEvent event)
  {
    return once(fd, Interest::readable, std::move(event), false);
  }

  Result onceWritable(int fd, AppEvent event)
  {
    return once(fd, Interest::writable, std::move(event), false);
  }

  Result onceConnect(int fd, AppEvent event)
  {
    return once(fd, Interest::writable, std::move(event), true);
  }

  Result next(ReactorEvent<AppEvent>& event)
  {
    if (initialized == false)
    {
      return Result::io;
    }

    while (true)
    {
      for (std::size_t index = 0; index < neurons.size(); ++index)
      {
        bool produced = false;
        Result result = processPendingFrames(index, event, produced);
        if (result != Result::ok)
        {
          return result;
        }

        if (produced)
        {
          return Result::ok;
        }
      }

      if (immediateEvents.empty() == false)
      {
        event = std::move(immediateEvents.front());
        immediateEvents.pop_front();
        return Result::ok;
      }

      // -EINTR is no failure: a signal the application handles ends the wait
      // with it, and so does the freeze while the Neuron moves this
      // container's cores.
      const int waited = io_uring_submit_and_wait(&ring, 1);
      if (waited < 0 && waited != -EINTR && waited != -EAGAIN && waited != -EBUSY)
      {
        return Result::io;
      }

      io_uring_cqe *cqe = nullptr;
      const int peeked = io_uring_peek_cqe(&ring, &cqe);
      if (peeked == -EAGAIN || peeked == -EINTR)
      {
        continue;
      }
      if (peeked < 0 || cqe == nullptr)
      {
        return Result::io;
      }

      const std::int32_t result = cqe->res;
      const std::uint64_t userData = io_uring_cqe_get_data64(cqe);
      io_uring_cqe_seen(&ring, cqe);

      const Detail::Operation operation = Detail::unpackOperation(userData);
      const std::size_t index = Detail::unpackIndex(userData);
      const std::uint32_t generation = Detail::unpackGeneration(userData);

      switch (operation)
      {
        case Detail::Operation::neuronRecv:
          {
            if (index >= neurons.size() || neurons[index]->neuron == nullptr)
            {
              return Result::protocol;
            }

            NeuronSource& source = *neurons[index];
            AttachedNeuron& neuron = *source.neuron;
            if (generation != source.generation)
            {
              break;
            }

            if (neuron.hub.shutdownRequested())
            {
              // After stop the stream is no longer read: what arrives, or its
              // end, is not reported and never re-attached.
              break;
            }

            if (result == -EAGAIN || result == -EINTR)
            {
              Result rearm = armNeuronRecv(index);
              if (rearm != Result::ok)
              {
                return rearm;
              }

              continue;
            }

            if (result == 0 || (result < 0 && Detail::streamLost(-result)))
            {
              source.connected = false;
              if (neuron.listenerFD < 0)
              {
                if (result < 0)
                {
                  return Result::io;
                }

                event = NeuronEvent::closed;
                return Result::ok;
              }

              Result reattach = beginReattach(index);
              if (reattach != Result::ok)
              {
                return reattach;
              }

              continue;
            }

            if (result < 0)
            {
              return Result::io;
            }

            std::vector<MessageFrame> frames;
            Result feedResult = neuron.decoder.feed(
                neuron.readBuffer.data(),
                static_cast<std::size_t>(result),
                frames);
            if (feedResult != Result::ok)
            {
              return feedResult;
            }

            for (MessageFrame& frame : frames)
            {
              source.pendingFrames.push_back(std::move(frame));
            }

            // The bytes are in the decoder: the buffer is free for the next read.
            Result rearm = armNeuronRecv(index);
            if (rearm != Result::ok)
            {
              return rearm;
            }
            break;
          }
        case Detail::Operation::neuronSend:
          {
            if (index >= neurons.size())
            {
              return Result::protocol;
            }

            Result sendResult = handleSendCompletion(index, generation, result);
            if (sendResult != Result::ok)
            {
              return sendResult;
            }
            break;
          }
        case Detail::Operation::neuronAccept:
          {
            if (index >= neurons.size())
            {
              return Result::protocol;
            }

            NeuronSource& source = *neurons[index];
            AttachedNeuron& neuron = *source.neuron;
            if (generation != source.generation)
            {
              if (result >= 0)
              {
                (void)::close(result);
              }
              break;
            }

            if (result == -EINTR || result == -EAGAIN || result == -ECONNABORTED)
            {
              Result rearm = armNeuronAccept(index);
              if (rearm != Result::ok)
              {
                return rearm;
              }
              break;
            }

            if (result < 0)
            {
              return Result::io;
            }

            // Responses still on the hub are held too: the replay below
            // replaces the hub's queue. They go out on this stream at once,
            // so the bound does not apply to them.
            Result replay = drainQueuedResponses(index, false);
            if (replay != Result::ok)
            {
              (void)::close(result);
              return replay;
            }

            neuron.fd = result;
            source.connected = true;
            neuron.hub.queueReplayForNewConnection();
            replay = drainQueuedResponses(index);
            if (replay != Result::ok)
            {
              return replay;
            }

            // What was produced while disconnected follows the replay. The
            // replayed ready frames carry the latest resize answer.
            const bool readyReplayed = neuron.hub.readySignaled();
            while (source.heldFrames.empty() == false)
            {
              Bytes frame = std::move(source.heldFrames.front());
              source.heldFrames.pop_front();
              if (readyReplayed && Detail::frameTopic(frame) == ContainerTopic::resourceDelta)
              {
                continue;
              }
              source.sendQueue.push_back(std::move(frame));
            }
            source.heldBytes = 0;

            if (source.sendInFlight == false && source.sendQueue.empty() == false)
            {
              replay = submitSend(index);
              if (replay != Result::ok)
              {
                return replay;
              }
            }

            replay = armNeuronRecv(index);
            if (replay != Result::ok)
            {
              return replay;
            }

            event = NeuronEvent::reattached;
            return Result::ok;
          }
        case Detail::Operation::watchFD:
          {
            if (index >= watches.size() || watches[index] == nullptr)
            {
              return Result::protocol;
            }

            std::unique_ptr<WatchOperation> watch = std::move(watches[index]);
            releaseWatch(index);
            if (result < 0)
            {
              return Result::io;
            }

            if (watch->checkConnect)
            {
              int socketError = 0;
              socklen_t socketErrorSize = sizeof(socketError);
              if (::getsockopt(watch->fd, SOL_SOCKET, SO_ERROR, &socketError, &socketErrorSize) != 0)
              {
                return Result::io;
              }

              if (socketError != 0)
              {
                errno = socketError;
                return Result::io;
              }
            }

            event = std::move(watch->event);
            return Result::ok;
          }
      }
    }
  }
};
} // namespace ProdigySDK::IOUring
