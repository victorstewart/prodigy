#pragma once

// Joins the fleet's releases to the Brain: ProdigyFleetReleases decides,
// ProdigyFleetReleaseKeeper stores, and this carries out what they ask.
//
// A release is applied by sending the Brain the requests that Mothership would
// send for one cluster, over a Mothership stream that ends in this process. All
// that an operator's deployment is checked for is therefore checked here too.
//
// Included at the end of prodigy/brain/brain.h.

#include <prodigy/brain/fleet.releases.keeper.h>

class ProdigyFleetBrainReleases final : public ProdigyFleetReleasesHost, public ProdigyFleetReleaseKeeperHost, public TimeoutDispatcher {
private:

  struct Request {
    MothershipTopic topic = MothershipTopic::configure;
    Vector<String> arguments;
  };

  ::Brain& brain;
  std::shared_ptr<bool> alive = std::make_shared<bool>(true);

  // The stream. It is active only while a request is in flight, so that an
  // answer which comes later than that finds nobody.
  Mothership stream;
  bool lost = false;
  bool inFlight = false;
  MothershipTopic topic = MothershipTopic::configure;
  std::unique_ptr<Request> queued;
  TimeoutPacket pumpTimer;
  bool pumpArmed = false;
  bool pumping = false;

  bool wasInFleet = false;
  uint128_t lastFleet = 0;
  int64_t lastTickMs = 0;
  bytell_hash_map<uint128_t, uint64_t> met; // the connection on which each Brain was greeted
  bytell_hash_set<uint16_t> clientsRefused;
  std::map<uint16_t, DeploymentFleet> told; // what containers were last told of whom they share with

  void armPump(void)
  {
    if (pumpArmed || RingDispatcher::dispatcher == nullptr || Ring::getRingFD() <= 0) return;
    pumpTimer.clear();
    pumpTimer.setTimeoutMs(1);
    pumpArmed = true;
    Ring::queueTimeout(&pumpTimer);
  }

  void endRequest(void)
  {
    brain.clearSpinApplicationMothershipsForStream(&stream);
    brain.activeMotherships.erase(&stream);
    if (brain.mothership == &stream) brain.mothership = brain.activeMotherships.empty() ? nullptr : *brain.activeMotherships.begin();
    stream.wBuffer.clear();
    inFlight = false;
    lost = false;
  }

  static String text(Message *message, uint8_t *cursor)
  {
    String value = {};
    if (message->terminal() - cursor < ptrdiff_t(sizeof(uint32_t))) return value;
    String view = {};
    Message::extractToStringView(cursor, view);
    if (cursor <= message->terminal()) value.assign(view.data(), view.size());
    return value;
  }

  // Ends the request in flight and hands its answer on. `frame` is the message
  // that answers it, or empty when there is none.
  void answer(const String& frame)
  {
    const MothershipTopic answered = topic;
    endRequest();
    Message *message = frame.empty() ? nullptr : reinterpret_cast<Message *>(const_cast<uint8_t *>(frame.data()));
    uint8_t *args = message == nullptr ? nullptr : message->args;
    const uint64_t size = message == nullptr ? 0 : uint64_t(message->terminal() - args);
    if (answered == MothershipTopic::measureApplication)
    {
      uint32_t nBase = 0, nSurge = 0, nFit = 0;
      String failure = {};
      if (size < 3 * sizeof(uint32_t)) failure.assign("the master Brain did not answer"_ctv);
      else
      {
        Message::extractArg<ArgumentNature::fixed>(args, nBase);
        Message::extractArg<ArgumentNature::fixed>(args, nSurge);
        Message::extractArg<ArgumentNature::fixed>(args, nFit);
        failure = text(message, args);
      }
      releases.measured(nBase, nSurge, nFit, failure);
    }
    else if (answered == MothershipTopic::spinApplication)
    {
      if (size == 0) return releases.admitted(SpinApplicationResponseCode::invalidPlan, {});
      const auto code = SpinApplicationResponseCode(*args++);
      const bool started = code == SpinApplicationResponseCode::okay || code == SpinApplicationResponseCode::finished;
      releases.admitted(started ? SpinApplicationResponseCode::okay : SpinApplicationResponseCode::invalidPlan, started ? String() : text(message, args));
    }
    else releases.reply(answered, size == 0 ? String() : text(message, args));
  }

  // Reads what the Brain wrote. Returns whether the request has its answer.
  bool readAnswer(void)
  {
    if (!inFlight) return false;
    for (uint64_t offset = 0; offset + sizeof(Message) <= stream.wBuffer.size();)
    {
      Message *message = reinterpret_cast<Message *>(stream.wBuffer.data() + offset);
      if (message->size < sizeof(Message) || message->size > stream.wBuffer.size() - offset) break;
      const uint8_t *start = stream.wBuffer.data() + offset;
      offset += message->size;
      if (MothershipTopic(message->topic) != topic) continue;
      // The rollout's course is read from the deployment, not from here.
      if (topic == MothershipTopic::spinApplication && message->terminal() > message->args &&
          SpinApplicationResponseCode(message->args[0]) == SpinApplicationResponseCode::progress) continue;
      String frame = {};
      frame.append(start, message->size);
      answer(frame);
      return true;
    }
    if (!lost) return false;
    answer({});
    return true;
  }

  void send(Request& request)
  {
    if (!brain.isActiveMaster() || !brain.activateMothershipConnection(&stream))
    {
      topic = request.topic;
      answer({});
      return;
    }
    inFlight = true;
    topic = request.topic;
    String frame = {};
    if (topic == MothershipTopic::spinApplication)
    {
      DeploymentPlan plan = {};
      if (!BitseryEngine::deserializeSafe(request.arguments[0], plan)) return answer({});
      const uint16_t applicationID = plan.config.applicationID;
      Message::construct(frame, topic, applicationID, request.arguments[0], request.arguments[1]);
    }
    else Message::construct(frame, topic, request.arguments[0]);
    request.arguments.clear();
    brain.mothershipHandler(&stream, reinterpret_cast<Message *>(frame.data()));
    // These two carry private keys.
    if (topic == MothershipTopic::upsertApiCredentialSet || topic == MothershipTopic::upsertTlsVaultFactory) Vault::secureClearString(frame);
  }

  static bool stores(uint64_t deploymentID, const DeploymentPlan& plan, const String& sha256, uint64_t bytes)
  {
    return plan.config.containerBlobBytes == bytes && plan.config.containerBlobSHA256.equals(sha256) && ContainerStore::contains(deploymentID);
  }

  // The deployment that stores an image here, or 0.
  uint64_t deploymentWithImage(const String& sha256, uint64_t bytes) const
  {
    // A follower has plans, and the master made deployments of its own.
    for (const auto& [deploymentID, plan] : brain.deploymentPlans)
      if (stores(deploymentID, plan, sha256, bytes)) return deploymentID;
    for (const auto& [deploymentID, deployment] : brain.deployments)
      if (deployment != nullptr && stores(deploymentID, deployment->plan, sha256, bytes)) return deploymentID;
    return 0;
  }

  // Containers are told again when an application is shared with others than
  // before.
  void tellContainers(void)
  {
    if (!brain.isActiveMaster()) return;
    bool changed = false;
    std::map<uint16_t, DeploymentFleet> now;
    for (const auto& [applicationID, deployment] : brain.deploymentsByApp)
      if (deployment != nullptr && !deployment->plan.fleet.absent())
      {
        const DeploymentFleet fleet = releases.current(deployment->plan);
        auto before = told.find(applicationID);
        changed = changed || before == told.end() || !(before->second == fleet);
        now.emplace(applicationID, fleet);
      }
    told = std::move(now);
    if (changed) brain.fleet.fleetContainersOutdated();
  }

  bool inFleet(void)
  {
    uint128_t uuid = 0;
    std::array<uint8_t, 32> key = {};
    return fleetIdentity(uuid, key);
  }

public:

  ProdigyFleetReleases releases;
  ProdigyFleetReleaseKeeper keeper;

  ProdigyFleetBrainReleases(::Brain& owner, std::shared_ptr<ProdigyFleetReleaseStore> store)
      : brain(owner), releases(*this, owner.fleet.control), keeper(*this, releases, std::move(store))
  {
    pumpTimer.dispatcher = this;
    stream.inProcess = [this](bool closed) {
      lost = lost || closed;
      armPump();
    };
  }

  ~ProdigyFleetBrainReleases()
  {
    endRequest();
    if (pumpArmed) Ring::abandonTimeout(&pumpTimer);
  }

  void start(ProdigyFleetReleaseStore::Contents&& contents)
  {
    releases.fleetChanged();
    std::array<uint8_t, 32> key = {};
    wasInFleet = fleetIdentity(lastFleet, key);
    keeper.start(std::move(contents), wasInFleet);
  }

  // Hands answers on and sends what they lead to, until it has to wait.
  void pump(void)
  {
    if (pumping) return;
    pumping = true;
    while (true)
    {
      if (readAnswer()) continue;
      if (queued == nullptr) break;
      const std::unique_ptr<Request> next = std::move(queued);
      send(*next);
    }
    pumping = false;
  }

  void dispatchTimeout(TimeoutPacket *) override
  {
    pumpArmed = false;
    pump();
  }

  // About once a second, on every Brain.
  void tick(void)
  {
    const int64_t now = nowMs();
    if (lastTickMs != 0 && now - lastTickMs < 1'000) return;
    lastTickMs = now;
    noteFleet();
    greetBrains();
    keeper.tick();
    tellContainers();
    // The timer is only the short way.
    pump();
  }

  // The fleet state changed, or may have.
  void noteFleet(void)
  {
    uint128_t uuid = 0;
    std::array<uint8_t, 32> key = {};
    const bool now = fleetIdentity(uuid, key);
    if (now == wasInFleet && uuid == lastFleet) return;
    wasInFleet = now;
    lastFleet = uuid;
    releases.fleetChanged();
    keeper.fleetChanged(now);
  }

  void greetBrains(void)
  {
    std::vector<ProdigyFleetReleaseKeeperHost::Brain> others;
    brains(others);
    for (const auto& other : others)
      if (!other.capable && met.erase(other.uuid) != 0) keeper.brainGone(other.uuid);
    for (BrainView *peer : brain.brains)
      if (reaches(peer)) (void)meet(peer);
  }

  bool reaches(BrainView *peer) const
  {
    return peer != nullptr && peer->uuid != 0 && !peer->retired && peer->registrationFresh && peer->fleetCapabilityAcknowledged && brain.peerSocketActive(peer);
  }

  // Greets a Brain once on each connection. What it was told on an earlier one
  // may be lost.
  bool meet(BrainView *peer)
  {
    auto before = met.find(peer->uuid);
    if (before != met.end() && before->second == peer->ioGeneration) return false;
    if (before != met.end()) keeper.brainGone(peer->uuid);
    met.insert_or_assign(peer->uuid, peer->ioGeneration);
    keeper.brainReady(peer->uuid);
    return true;
  }

  void receive(BrainView *peer, const String& body)
  {
    if (peer == nullptr || peer->uuid == 0 || peer->retired || !peer->registrationFresh) return;
    noteFleet();
    if (reaches(peer)) (void)meet(peer);
    if (!keeper.receive(peer->uuid, body)) basics_log("fleet catalogue: a Brain sent what cannot be read\n");
  }

  // ---- Mothership ----

  void publish(const String& serialized, std::function<void(ProdigyFleetPublishReply&)> done)
  {
    ProdigyFleetPublishReply refusal = {};
    auto request = std::make_shared<ProdigyFleetPublish>();
    if (!BitseryEngine::deserializeSafe(serialized, *request))
    {
      refusal.failure.assign("invalid fleet release payload"_ctv);
      return done(refusal);
    }
    noteFleet();
    auto shared = std::make_shared<std::function<void(ProdigyFleetPublishReply&)>>(std::move(done));
    auto take = [this, shared](const Vector<ProdigySignedFleetEntry>& entries) {
      ProdigyFleetPublishReply reply = {};
      if (!releases.publish(entries, reply.failure)) return (*shared)(reply);
      keeper.confirm([shared](bool confirmed) {
        ProdigyFleetPublishReply reply = {};
        reply.success = confirmed;
        if (!confirmed) reply.failure.assign("the release is stored, but not yet by a majority of this cluster's Brains"_ctv);
        (*shared)(reply);
      });
    };
    if (request->artifact.empty()) return take(request->entries);

    String sha256 = {};
    uint128_t fleetUUID = 0;
    std::array<uint8_t, 32> key = {};
    if (fleetIdentity(fleetUUID, key))
      for (const ProdigySignedFleetEntry& sealed : request->entries)
      {
        ProdigyFleetEntry entry = {};
        ProdigyFleetRelease release = {};
        if (prodigyVerifyFleetEntry(sealed, fleetUUID, key, entry) && entry.kind == ProdigyFleetEntryKind::release &&
            prodigyReadFleetEntry(entry, release) && release.artifactBytes == request->artifact.size()) sha256.assign(release.artifactSHA256);
      }
    if (sha256.empty())
    {
      refusal.failure.assign("no signed release of this fleet names the container image"_ctv);
      return (*shared)(refusal);
    }
    auto entries = std::make_shared<Vector<ProdigySignedFleetEntry>>();
    for (const ProdigySignedFleetEntry& sealed : request->entries)
    {
      ProdigySignedFleetEntry& copy = entries->emplace_back();
      copy.bytes.assign(sealed.bytes.data(), sealed.bytes.size());
      copy.signature = sealed.signature;
    }
    String image = {};
    image.reserve(request->artifact.size());
    image.append(request->artifact.data(), request->artifact.size());
    keeper.keepImage(sha256, std::move(image), [this, lifetime = std::weak_ptr<bool>(alive), shared, entries, take](bool kept, const String& failure) {
      if (lifetime.expired()) return;
      if (kept) return take(*entries);
      ProdigyFleetPublishReply reply = {};
      reply.failure.assign("could not store the container image: "_ctv);
      reply.failure.append(failure);
      (*shared)(reply);
    });
  }

  void pull(const String& serialized, ProdigyFleetPullReply& reply)
  {
    ProdigyFleetPull request = {};
    if (!BitseryEngine::deserializeSafe(serialized, request))
    {
      reply.failure.assign("invalid fleet release request"_ctv);
      return;
    }
    noteFleet();
    if (!inFleet())
    {
      reply.failure.assign("this cluster is in no fleet"_ctv);
      return;
    }
    releases.pull(request, reply);
    if (const ProdigyFleetRoster *roster = brain.fleet.control.fleetRoster(); roster != nullptr) reply.rosterGeneration = roster->generation;
  }

  // Why this plan may not be deployed by whoever sent it. Empty when it may.
  String refusal(const DeploymentPlan& plan, const Mothership *from) const
  {
    if (from == &stream) return {};
    if (releases.owns(plan.config.applicationID)) return String("invalid plan: the fleet deploys this application, so deploy it with the target fleet"_ctv);
    return {};
  }

  String materialRefusal(ProdigyFleetEntryKind kind, uint16_t applicationID, const Mothership *from) const
  {
    if (from == &stream || !releases.owns(applicationID) || releases.catalogue.find(kind, applicationID) == nullptr) return {};
    if (kind == ProdigyFleetEntryKind::credentials)
      return String("the fleet holds the credentials of this application, so change them with the target fleet"_ctv);
    return String("the fleet holds the certificate authority of this application, so change it with the target fleet"_ctv);
  }

  bool refusesClients(uint16_t applicationID) const
  {
    return clientsRefused.contains(applicationID);
  }

  // ---- ProdigyFleetReleasesHost and ProdigyFleetReleaseKeeperHost ----

  int64_t nowMs(void) override { return Time::msSinceBoot(); }
  bool master(void) override { return brain.fleet.fleetMaster(); }

  bool fleetIdentity(uint128_t& fleetUUID, std::array<uint8_t, 32>& fleetPublicKey) override
  {
    fleetUUID = 0;
    const ProdigyFleetControl& control = brain.fleet.control;
    if (!control.member()) return false;
    fleetUUID = control.known().fleetUUID;
    fleetPublicKey = control.held().fleetPublicKey;
    return true;
  }

  void request(MothershipTopic next, Vector<String>&& arguments) override
  {
    // Whoever asks again has given the last one up.
    if (inFlight) endRequest();
    queued = std::make_unique<Request>();
    queued->topic = next;
    queued->arguments = std::move(arguments);
    armPump();
  }

  void changed(void) override
  {
    keeper.changed();
    tellContainers();
  }

  Outcome outcome(uint64_t deploymentID, String& detail) override
  {
    if (auto failed = brain.failedDeployments.find(deploymentID); failed != brain.failedDeployments.end())
    {
      detail.assign(failed->second.reason);
      return Outcome::failed;
    }
    auto held = brain.deployments.find(deploymentID);
    if (held == brain.deployments.end() || held->second == nullptr)
      return brain.deploymentAdmissionPending(deploymentID) || brain.copiesLackedAtPromotion.contains(deploymentID) ? Outcome::rolling : Outcome::unknown;
    if (held->second->state == DeploymentState::failed) return Outcome::failed;
    return brain.servedDeploymentIDs.contains(deploymentID) ? Outcome::healthy : Outcome::rolling;
  }

  Running running(uint16_t applicationID) override
  {
    Running found = {};
    for (const auto& [deploymentID, deployment] : brain.deployments)
      if (deployment != nullptr && ApplicationConfig::extractApplicationID(deploymentID) == applicationID)
      {
        found.runs = true;
        if (deployment->plan.isStateful) found.shardGroups = std::max(found.shardGroups, std::max(deployment->nShardGroups, brain.desiredStatefulShardGroupCount(deploymentID)));
      }
    return found;
  }

  bool knowsWhatRuns(uint16_t applicationID) override
  {
    // A plan that a newer version replaced may stay lacked for the whole term.
    return !brain.deploymentLifecycleRecoveryPending() &&
           std::none_of(brain.copiesLackedAtPromotion.begin(), brain.copiesLackedAtPromotion.end(), [&](uint64_t deploymentID) {
             return ApplicationConfig::extractApplicationID(deploymentID) == applicationID && !brain.lackedVersionSuperseded(deploymentID);
           });
  }

  const ApplicationApiCredentialSet *credentials(uint16_t applicationID) override
  {
    auto held = brain.apiCredentialSetsByApp.find(applicationID);
    return held == brain.apiCredentialSetsByApp.end() ? nullptr : &held->second;
  }

  bool holdsImage(const String& sha256, uint64_t bytes) override { return keeper.holdsImage(sha256, bytes); }

  void readImage(const String& sha256, uint64_t offset, uint64_t bytes, std::function<void(bool, String&&)> completion) override
  {
    uint64_t size = 0;
    for (const auto& [key, held] : releases.catalogue.entries)
      if (held->release != nullptr && held->release->artifactSHA256.equals(sha256)) size = held->release->artifactBytes;
    keeper.readImage(sha256, size, offset, bytes, std::move(completion));
  }

  void keepImage(const String& sha256, String&& image, std::function<void(bool, const String&)> completion) override
  {
    keeper.keepImage(sha256, std::move(image), std::move(completion));
  }

  void keepOnlyImages(const Vector<String>& sha256) override { keeper.keepOnlyImages(sha256); }

  void serveClients(uint16_t applicationID, bool serve) override
  {
    if (serve ? clientsRefused.erase(applicationID) == 0 : !clientsRefused.insert(applicationID).second) return;
    if (!brain.isActiveMaster() || brain.mesh == nullptr) return;
    Vector<ContainerView *> members;
    for (const auto& [uuid, container] : brain.containers)
      if (container != nullptr && container->isStateful && container->applicationID == applicationID) members.push_back(container);
    for (ContainerView *member : members)
    {
      if (serve) prodigyOfferSingleHolderAdvertisements(brain.mesh, member);
      else brain.mesh->revokeGatedPairings(member);
      if (member->wormholes.empty() || member->state != ContainerState::healthy) continue;
      if (serve) brain.sendNeuronOpenSwitchboardWormholes(member, member->wormholes);
      else brain.sendNeuronCloseSwitchboardWormholesToContainer(member);
    }
  }

  void stopApplication(uint16_t applicationID) override { (void)brain.removeApplication(applicationID); }

  void brains(std::vector<ProdigyFleetReleaseKeeperHost::Brain>& others) override
  {
    for (BrainView *peer : brain.brains)
      if (peer != nullptr && !peer->retired) others.push_back({peer->uuid, reaches(peer)});
  }

  void sendCatalogue(uint128_t brainUUID, const String& body) override
  {
    for (BrainView *peer : brain.brains)
    {
      if (!reaches(peer) || peer->uuid != brainUUID) continue;
      Message::construct(peer->wBuffer, BrainTopic::replicateFleetCatalogue, body);
      Ring::queueSend(peer);
      return;
    }
  }

  bool work(uint64_t bytes, std::function<void(void)> job, std::function<void(bool ran)> completion) override
  {
    if (!brain.ensureArtifactIO()) return false;
    auto shared = std::make_shared<std::function<void(bool)>>(std::move(completion));
    return brain.artifactIO->submit(bytes, std::move(job), [shared] { (*shared)(true); }, [shared](std::exception_ptr) { (*shared)(false); });
  }

  bool deployedImage(const String& sha256, uint64_t bytes, String& path) override
  {
    const uint64_t deploymentID = deploymentWithImage(sha256, bytes);
    if (deploymentID != 0) path = ContainerStore::pathForContainerImage(deploymentID);
    return deploymentID != 0;
  }

  // This master stores the artifact before any other Brain is sent it.
  bool deployedImageOutlivesMaster(const String& sha256, uint64_t bytes) override
  {
    return std::any_of(brain.deployments.begin(), brain.deployments.end(), [&](const auto& entry) {
      const auto& [deploymentID, deployment] = entry;
      return deployment != nullptr && stores(deploymentID, deployment->plan, sha256, bytes) && !brain.deploymentAdmissionPending(deploymentID) &&
             (deployment->recoveredFromEarlierMaster || brain.deploymentReplicationSuffices(deployment));
    });
  }
};

inline void Brain::startFleetReleases(const String& entriesDirectory, const String& imagesDirectory)
{
  auto store = std::make_shared<ProdigyFleetReleaseStore>(entriesDirectory, imagesDirectory);
  ProdigyFleetReleaseStore::Contents contents = {};
  String failure = {};
  if (!store->load(contents, &failure)) basics_log("fleet catalogue could not be loaded: %s\n", failure.c_str());
  fleetReleases = std::make_shared<ProdigyFleetBrainReleases>(*this, std::move(store));
  fleetReleases->start(std::move(contents));
}

inline void Brain::tickFleetReleases(void)
{
  if (fleetReleases != nullptr) fleetReleases->tick();
}

inline void Brain::greetFleetBrains(void)
{
  if (fleetReleases != nullptr) fleetReleases->greetBrains();
}

inline void Brain::receiveFleetCatalogue(BrainView *peer, const String& body)
{
  if (fleetReleases != nullptr) fleetReleases->receive(peer, body);
}

inline void Brain::publishFleetRelease(Mothership *stream, const String& serialized)
{
  auto answer = [this, lifetime = std::weak_ptr<uint8_t>(persistenceLifetime), stream, incarnation = stream->connectionIncarnation](ProdigyFleetPublishReply& reply) {
    if (lifetime.expired() || !activeMotherships.contains(stream) || stream->connectionIncarnation != incarnation || !streamIsActive(stream) ||
        Ring::socketIsClosing(stream)) return;
    String body = {};
    BitseryEngine::serialize(body, reply);
    Message::construct(stream->wBuffer, MothershipTopic::publishFleetRelease, body);
    (void)flushActiveMothershipSendBuffer(stream, "fleet-release-published");
  };
  if (fleetReleases != nullptr) return fleetReleases->publish(serialized, std::move(answer));
  ProdigyFleetPublishReply reply = {};
  reply.failure.assign("this Brain keeps no fleet releases"_ctv);
  answer(reply);
}

inline void Brain::pullFleetReleases(Mothership *stream, const String& serialized)
{
  ProdigyFleetPullReply reply = {};
  if (fleetReleases != nullptr) fleetReleases->pull(serialized, reply);
  else reply.failure.assign("this Brain keeps no fleet releases"_ctv);
  String body = {};
  BitseryEngine::serialize(body, reply);
  Message::construct(stream->wBuffer, MothershipTopic::pullFleetReleases, body);
}

inline String Brain::fleetAdmissionRefusal(const DeploymentPlan& plan, const Mothership *stream) const
{
  if (applicationBeingRemoved(plan.config.applicationID)) return String("invalid plan: the application is being removed from this cluster"_ctv);
  if (!plan.fleet.absent() && stream != nullptr && stream->inProcess == nullptr)
    return String("invalid plan: a plan with a fleet section is deployed with the target fleet"_ctv);
  return fleetReleases == nullptr ? String() : fleetReleases->refusal(plan, stream);
}

inline String Brain::fleetMaterialRefusal(ProdigyFleetEntryKind kind, uint16_t applicationID, const Mothership *stream) const
{
  return fleetReleases == nullptr ? String() : fleetReleases->materialRefusal(kind, applicationID, stream);
}

inline DeploymentFleet Brain::currentFleet(const DeploymentPlan& plan) const
{
  return fleetReleases == nullptr ? plan.fleet : fleetReleases->releases.current(plan);
}

inline bool Brain::applicationStopping(uint16_t applicationID) const
{
  return fleetReleases != nullptr && fleetReleases->releases.stopping(applicationID);
}

inline bool Brain::fleetBringsStore(uint16_t applicationID, uint8_t tag) const
{
  const ProdigyFleetRelease *release = fleetReleases == nullptr || tag == 0 ? nullptr : fleetReleases->releases.catalogue.release(applicationID);
  return release != nullptr && release->plan.isStateful && release->runsIn(tag);
}

inline bool Brain::clientsRefused(uint16_t applicationID) const
{
  return fleetReleases != nullptr && fleetReleases->refusesClients(applicationID);
}

inline bool Brain::fleetAuthorityReachedPeers(uint16_t applicationID) const
{
  return fleetReleases == nullptr || fleetReleases->releases.authorityReachedPeers(applicationID);
}
