#pragma once

// How the parts of the master Brain use the fleet links (prodigy/fleet.link.h).
// Everything here runs on the Brain's Ring. The links themselves, the roster
// and the routing of machines belong to prodigy/brain/fleet.state.h.

#include <prodigy/fleet.link.h>

// One part of the Brain that exchanges some of the topics.
class ProdigyFleetLinkUser {
public:

  virtual ~ProdigyFleetLinkUser() = default;

  // The link to this cluster is authenticated, and both sides have agreed who
  // they are. Send whole sets again: nothing of an earlier link counts.
  virtual void fleetPeerUp(uint8_t tag) = 0;

  // The link is gone. Revoke nothing because of it.
  virtual void fleetPeerDown(uint8_t tag) = 0;

  // A message of a topic this user registered. False is a protocol error: it
  // closes the link, which then starts over. The body is only valid during the
  // call.
  virtual bool fleetMessage(uint8_t tag, ProdigyFleetTopic topic, const String& body) = 0;

  // The roster changed, this Brain became or stopped being the master, or the
  // cluster joined or left its fleet. After leaving there is no roster.
  virtual void fleetChanged(void) {}

  // About once a second.
  virtual void fleetTick(int64_t nowMs) { (void)nowMs; }

  // Fills in the numbers of pairings of each peer in the status.
  virtual void fleetPeerStatus(ProdigyFleetPeerStatus& peer) const { (void)peer; }

  // A machine now holds, or no longer is known to hold, the current routing.
  virtual void fleetMachineRouted(uint128_t machineUUID) { (void)machineUUID; }
};

// The newest word from the stores about one cousin stream.
struct ProdigyFleetReportedProgress {
  ProdigyFleetReplicationProgress progress;
  uint128_t containerUUID = 0; // who said it
  int64_t reportedAtMs = 0;    // Time::msSinceBoot of this Brain
};

class ProdigyFleetLinks {
public:

  virtual ~ProdigyFleetLinks() = default;

  // Null, and 0, while this cluster is in no fleet, has been removed from it,
  // or this Brain is not the master.
  virtual const ProdigyFleetRoster *fleetRoster(void) const = 0;
  virtual uint8_t fleetTag(void) const = 0;

  virtual bool fleetPeerConnected(uint8_t tag) const = 0;

  // Whether every other cluster has been reached, or tried and not reached,
  // since this Brain became the master. Until then this cluster may have been
  // removed without knowing it. It becomes true within seconds, whoever is
  // missing.
  virtual bool fleetPeersTried(void) const = 0;

  // Queues one message. False when the link is down or cannot take it; the user
  // starts over at the next fleetPeerUp and need not retry before.
  virtual bool sendFleetBody(uint8_t tag, ProdigyFleetTopic topic, const String& body) = 0;

  // Whether the host programs of this machine are known to reach that cluster.
  // Announce no pairing with it to a container there before.
  virtual bool fleetMachineReaches(uint128_t machineUUID, uint8_t tag) const = 0;

  // Null when no store has reported this stream to this Brain.
  virtual const ProdigyFleetReportedProgress *fleetProgress(uint16_t applicationID, uint32_t shardGroup, uint8_t fromTag,
                                                            uint8_t toTag) const = 0;

  // Hands every message of a topic to one user, and tells that user about the
  // links. Null takes the topic back.
  virtual void useFleetTopic(ProdigyFleetTopic topic, ProdigyFleetLinkUser *user) = 0;

  template <typename Body>
  bool sendFleet(uint8_t tag, ProdigyFleetTopic topic, Body& body)
  {
    String bytes = {};
    BitseryEngine::serialize(bytes, body);
    return sendFleetBody(tag, topic, bytes);
  }

  // Reads a body that sendFleet wrote.
  template <typename Body>
  static bool readFleet(const String& bytes, Body& body)
  {
    return BitseryEngine::deserializeSafe(bytes, body);
  }
};
