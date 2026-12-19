#pragma once

#include <prodigy/cluster.machine.helpers.h>

#include <poll.h>

// A non-blocking TCP probe of a freshly provisioned machine's SSH port.
// begin() starts a non-blocking connect and check() inspects it with a zero
// poll(2) timeout, so neither ever waits. Providers call check() between their
// own asynchronous delays; a readiness probe must never park the Brain thread
// in poll(2) for a whole connect timeout the way the blocking
// prodigyMachineSSHSocketAcceptingConnections() helper does.
class ProdigyAsyncSSHProbe
{
public:

  enum class State : uint8_t
  {
    connecting,
    accepted,
    refused
  };

  constexpr static uint32_t checkIntervalMs = 50;

private:

  TCPSocket probe = {};
  State current = State::refused;

  void finish(State state)
  {
    current = state;
    if (probe.fd >= 0)
    {
      probe.close();
      probe.fd = -1;
    }
  }

public:

  ProdigyAsyncSSHProbe() = default;
  ProdigyAsyncSSHProbe(const ProdigyAsyncSSHProbe&) = delete;
  ProdigyAsyncSSHProbe& operator=(const ProdigyAsyncSSHProbe&) = delete;

  ~ProdigyAsyncSSHProbe()
  {
    if (probe.fd >= 0)
    {
      probe.close();
      probe.fd = -1;
    }
  }

  State begin(const Machine& machine)
  {
    finish(State::refused);
    IPAddress sshAddress = {};
    uint16_t sshPort = 0;
    if (prodigyResolveMachineSSHSocketAddress(machine, sshAddress, sshPort) == false)
    {
      return current;
    }

    probe.setIPVersion(sshAddress.is6 ? AF_INET6 : AF_INET);
    if (probe.fd < 0)
    {
      return current;
    }
    probe.setNonBlocking();
    probe.setDatacenterCongestion();
    probe.setDaddr(sshAddress, sshPort);

    if (probe.connect() == 0)
    {
      finish(State::accepted);
      return current;
    }
    const int connectErrno = errno;
    if (connectErrno == EINPROGRESS || connectErrno == EALREADY || connectErrno == EWOULDBLOCK || connectErrno == EAGAIN)
    {
      current = State::connecting;
      return check();
    }
    finish(State::refused);
    return current;
  }

  State check(void)
  {
    if (current != State::connecting)
    {
      return current;
    }

    struct pollfd pollFD = {};
    pollFD.fd = probe.fd;
    pollFD.events = POLLOUT | POLLERR | POLLHUP;
    int pollResult = 0;
    do
    {
      pollResult = ::poll(&pollFD, 1, 0);
    } while (pollResult < 0 && errno == EINTR);

    if (pollResult == 0)
    {
      return current;
    }
    int socketError = 0;
    socklen_t socketErrorLen = sizeof(socketError);
    const bool accepted = pollResult > 0 &&
                          ::getsockopt(probe.fd, SOL_SOCKET, SO_ERROR, &socketError, &socketErrorLen) == 0 &&
                          socketError == 0;
    finish(accepted ? State::accepted : State::refused);
    return current;
  }

  State state(void) const
  {
    return current;
  }
};
