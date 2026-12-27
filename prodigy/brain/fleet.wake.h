#pragma once

#include <functional>
#include <utility>

#include <poll.h>

#include <networking/ring.h>

// Calls back on the Ring whenever a descriptor that another thread signals is
// readable. The callback has to consume the readiness. The descriptor stays
// its owner's, who stops this before closing it.
class ProdigyFleetWake final : public RingInterface {
private:

  std::function<void(void)> readable;
  int fd = -1;
  uint64_t generation = 0;
  uint64_t poll = Ring::invalidRawPollTicket;
  bool installed = false;
  bool quiescing = false;

public:

  explicit ProdigyFleetWake(std::function<void(void)> readable) : readable(std::move(readable)) {}
  ProdigyFleetWake(const ProdigyFleetWake&) = delete;
  ProdigyFleetWake& operator=(const ProdigyFleetWake&) = delete;

  ~ProdigyFleetWake()
  {
    stop();
    // The canceled completion may still arrive; its owner is unknown by then.
    if (installed) RingDispatcher::eraseMultiplexee(this);
  }

  void start(int watched)
  {
    stop();
    fd = watched;
    arm();
  }

  void stop(void)
  {
    fd = -1;
    ++generation;
    if (poll != Ring::invalidRawPollTicket) (void)Ring::cancelRawFDPoll(poll);
  }

  // Safe to repeat. Also watches again after quiesce().
  void arm(void)
  {
    quiescing = false;
    if (fd < 0 || poll != Ring::invalidRawPollTicket || Ring::getRingFD() <= 0) return;
    if (!installed)
    {
      RingDispatcher::installMultiplexee(this, this);
      installed = true;
    }
    poll = Ring::queueRawFDPoll(this, generation, fd, POLLIN);
  }

  // Before an exec no operation may be left in the kernel. True once none is;
  // until then repeat it from a later turn of the Ring.
  bool quiesce(void)
  {
    quiescing = true;
    if (poll == Ring::invalidRawPollTicket) return true;
    (void)Ring::cancelRawFDPoll(poll);
    return false;
  }

  void rawFDPollHandler(void *owner, uint64_t callbackGeneration, uint64_t ticket, int) override
  {
    if (owner != this || ticket != poll) return;
    poll = Ring::invalidRawPollTicket;
    if (quiescing) return;
    if (callbackGeneration == generation) readable();
    // It may have been stopped, or started on another descriptor.
    if (!quiescing) arm();
  }
};
