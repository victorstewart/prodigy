#pragma once

// What prodigy/brain/fleet.client.control.h implements, for the Brain to hold.

#include <functional>
#include <memory>

#include <prodigy/brain/fleet.links.h>
#include <prodigy/fleet.client.h>

class Brain;
class ContainerView;
class DeploymentPlan;
class RoutableResourceLease;
struct Wormhole;

class BrainFleetClients final : public ProdigyFleetLinkUser {
public:

  // Uses the links of the Brain it is a part of.
  explicit BrainFleetClients(Brain& owner);

  // The rule by which this cluster advertises the shared prefixes.
  ProdigyFleetClientControl control;

  // `resend` asks for the routing of every machine to be sent again.
  void attach(ProdigyFleetLinks& fleetLinks, std::function<void()> resend);

  void fleetPeerUp(uint8_t tag) override;
  void fleetPeerDown(uint8_t tag) override;
  bool fleetMessage(uint8_t tag, ProdigyFleetTopic topic, const String& body) override;
  void fleetChanged(void) override;
  void fleetTick(int64_t nowMs) override;

  // NeuronTopic::fleetAnnouncing.
  void machineAnnounces(uint128_t machineUUID, ProdigyFleetAnnouncing&& value);

  void fillStatus(ProdigyFleetStatus& status) const;

  // What keeps a shared prefix out of this cluster, or empty.
  const String& problem(void) const { return prefixProblem; }

  bool admits(const DeploymentPlan& plan, String& failure) const;
  bool usesSharedAddress(const DeploymentPlan& plan) const;
  // Gives a QUIC wormhole at a shared address the connection ID keys that the
  // clusters of the fleet share. `live` and `proposed` are the wormholes that
  // must have the same keys (Brain::quicKeyGroup). False when the keys are this
  // cluster's own; it then did nothing.
  bool shareQuicKeys(const DeploymentPlan& plan, Wormhole& wormhole, const Vector<const Wormhole *>& live,
                     const Vector<const Wormhole *>& proposed, int64_t wallMs, bool allowRotation, bool& changed);

  enum class OwnValue { wait, present, absent };
  OwnValue ownValue(void) const;
  void retiredValuesFailed(String& failure);

  ProdigyFleetSharedDNS retirement(const RoutableResourceLease& lease, int64_t nowMs) const;

private:

  static constexpr int64_t dnsReviewMs = 5'000;
  // How long a new master waits for its machines to say what they run before it
  // judges by those that have: for one that does not connect, and for one that
  // is connected. A crashed one may stay away for much longer.
  static constexpr int64_t absencePatienceMs = 5'000;
  static constexpr int64_t inventoryPatienceMs = 30'000;

  Brain& brain;
  ProdigyFleetLinks *links = nullptr;
  std::function<void()> resendRouting;
  std::shared_ptr<uint8_t> lifetime = std::make_shared<uint8_t>(0);
  bool master = false;
  uint64_t masterEpoch = 0;
  bool peersMissed = true;
  int64_t recoveringSinceMs = -1;
  bool knewAll = false; // this term, once
  bool rosterGiven = false;
  uint8_t rosterTag = 0;
  uint64_t rosterGeneration = 0;
  bool prefixesUsable = false;
  bool prefixCommitPending = false;
  bool prefixCommitAgain = false;
  String prefixProblem;
  int64_t nextDNSReviewMs = 0;
  static constexpr int64_t hourMs = 3'600'000;
  OwnValue lastOwnValue = OwnValue::wait;
  int64_t nextOwnReviewMs = 0;
  uint64_t retiredGeneration = 0;
  size_t retiredLeasesLeft = 0;
  int64_t nextRetiredReviewMs = 0;
  int64_t retiredReviewMs = 0;
  ProdigyFleetClientReason saidReason = ProdigyFleetClientReason::notInFleet;
  bytell_hash_map<uint128_t, ProdigyFleetAnnouncing> announcing; // by machine
  Vector<ProdigyFleetClientLocalApplication> applications;
  Vector<ProdigyFleetClientControl::Outgoing> outgoing;

  void reset(void);
  void refreshRoster(void);
  void reconcilePrefixes(void);
  bool leftovers(void) const;
  const DistributableExternalSubnet *sharedPrefix(uint128_t uuid) const;
  bool sharedAddress(const Wormhole& wormhole) const;
  void refreshQuicKeys(void);
  bool routed(const ContainerView *container) const;
  bool toldHealthy(const ContainerView *container) const;
  bool answersHere(const ContainerView *container) const;
  void collectApplications(void);
  bool knowsEnough(int64_t nowMs);
  void collectProgress(void);
  template <typename Announces> bool anyMachine(Announces&& announces) const;
  bool announcesShared(void) const;
  void reviewDNS(int64_t nowMs);
};
