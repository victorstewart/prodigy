#pragma once

#include <networking/ip.h>
#include <prodigy/transport.tls.h>

// An address as this machine reaches it. Only a link-local one has a scope,
// the index of the interface that it is on.
class ScopedPeerAddress {
public:
  IPAddress address = {};
  uint32_t scope = 0;

  bool known() const { return address.isNull() == false; }
  bool equals(const ScopedPeerAddress& other) const { return address.equals(other.address) && scope == other.scope; }
};

// What a Brain has seen of where one other member answers, beside the
// addresses that the topology records for it.
class BrainPeerAddressProof {
public:
  // An unrecorded address from which the member proved its credential. It is
  // only looked up like a recorded one: each stream from it proves itself again.
  ScopedPeerAddress proven;
  // Where the current or last accepted stream came from.
  ScopedPeerAddress acceptedFrom;
  // An address that leads here, but whose last stream named another member.
  ScopedPeerAddress disputed;
  // The member proved itself here while its verified stream from elsewhere
  // was alive. If that stream still delivers later, two machines answer.
  ScopedPeerAddress rival;
  uint32_t rivalTransportEpoch = 0;
  int64_t rivalMs = 0;
  int64_t rivalReportedMs = 0;
  // Where this Brain dialed the member last, and where another member
  // answered instead.
  constexpr static int64_t misdialedForMs = 30'000;
  ScopedPeerAddress dialed, misdialed;
  int64_t misdialedMs = 0;
  // Dials since the member last registered, and where it answers on its own
  // network whatever its other addresses are.
  uint32_t dials = 0;
  Vector<IPAddress> linkLocal;
};

// A stream from an address that no member is known to use, held only until
// its handshake names a member. It carries no control message and never
// becomes that member's stream: once proven it is closed, and the member's
// next stream from there takes the ordinary path.
class ProvisionalBrainPeer : public ProdigyTransportTLSStream {
public:
  constexpr static uint32_t limit = 8;
  constexpr static int64_t deadlineMs = 10'000;

  ScopedPeerAddress source;
  int64_t acceptedMs = 0;

  ProvisionalBrainPeer()
  {
    rBuffer.reserve(8_KB);
    wBuffer.reserve(1_KB);
  }
};
