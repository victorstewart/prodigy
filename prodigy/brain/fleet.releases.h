#pragma once

// How the master Brain keeps this cluster's applications at the releases the
// fleet's catalogue names (prodigy/fleet.release.h).
//
// It takes entries from Mothership, from other clusters and from its own Brains,
// applies them through the same admission an operator's request goes through, and
// says how far it got. It holds no truth of its own: the catalogue and one
// progress row per application are durable on every Brain, and what a deployment
// has come to is read from the Brain each time. A new master therefore goes on
// where the last one stopped.
//
// One admission is in flight at a time, one image is fetched at a time, and any
// number of rollouts run. Everything here is on the Ring thread. The Brain is
// reached through ProdigyFleetReleasesHost, which tests replace.

#include <functional>
#include <map>
#include <memory>

#include <prodigy/brain/fleet.links.h>
#include <prodigy/fleet.release.h>

class ProdigyFleetReleasesHost {
public:

  enum class Outcome : uint8_t {
    unknown = 0, // no record of the deployment
    rolling = 1,
    healthy = 2, // it has finished a rollout
    failed = 3
  };

  struct Running {
    bool runs = false;
    uint32_t shardGroups = 0; // of a stateful application, otherwise 0
  };

  virtual ~ProdigyFleetReleasesHost() = default;

  virtual int64_t nowMs(void) = 0;
  // The fleet this cluster belongs to, known to every Brain of it. False
  // outside a fleet.
  virtual bool fleetIdentity(uint128_t& fleetUUID, std::array<uint8_t, 32>& fleetPublicKey) = 0;
  // Sends the Brain a request as Mothership would. The answer arrives at
  // ProdigyFleetReleases::reply, also when the request is lost, with no body.
  virtual void request(MothershipTopic topic, Vector<String>&& arguments) = 0;
  // The catalogue or a progress row changed: make both durable here and on the
  // other Brains.
  virtual void changed(void) = 0;

  virtual Outcome outcome(uint64_t deploymentID, String& detail) = 0;
  virtual Running running(uint16_t applicationID) = 0;
  // False while a new master still learns what runs here, so that nothing can
  // be concluded from what running() lacks.
  virtual bool knowsWhatRuns(uint16_t applicationID) = 0;
  virtual const ApplicationApiCredentialSet *credentials(uint16_t applicationID) = 0;

  // Images are addressed by digest. An image counts as held when any Brain
  // deployment stores it or when it was kept with keepImage.
  virtual bool holdsImage(const String& sha256, uint64_t bytes) = 0;
  virtual void readImage(const String& sha256, uint64_t offset, uint64_t bytes, std::function<void(bool, String&&)> completion) = 0;
  virtual void keepImage(const String& sha256, String&& image, std::function<void(bool, const String&)> completion) = 0;
  // Drops what keepImage stored, except the images named.
  virtual void keepOnlyImages(const Vector<String>& sha256) = 0;

  // Whether the application takes client work here. Its pairings with other
  // clusters stay either way.
  virtual void serveClients(uint16_t applicationID, bool serve) = 0;
  // Goes on stopping every container of the application and forgets its
  // deployments when they are gone. Called until the application no longer runs;
  // nothing of it may start meanwhile, on this master or the next.
  virtual void stopApplication(uint16_t applicationID) = 0;
};

class ProdigyFleetReleases final : public ProdigyFleetLinkUser {
public:

  static constexpr int64_t retryFirstMs = 15'000;
  static constexpr int64_t retryMaximumMs = 10 * 60'000;
  static constexpr int64_t requestTimeoutMs = 10 * 60'000;
  static constexpr int64_t chunkTimeoutMs = 20'000;
  // How long after clients were turned away a store's word that it owes
  // nothing covers the last write it accepted.
  static constexpr int64_t lastWritesMs = 5'000;

  struct Peer {
    bool reachable = false;
    int64_t sinceMs = 0; // when it became reachable or unreachable
    // The last whole word heard. It outlives the link.
    std::map<uint16_t, ProdigyFleetReleaseProgress> progress;
    ProdigyFleetMirror<ProdigyFleetReleaseProgress> incoming;
    ProdigyFleetPublisher<ProdigyFleetReleaseProgress> outgoing;
  };

  // What the Brains of this cluster share and keep.
  ProdigyFleetCatalogue catalogue;
  std::map<uint16_t, ProdigyFleetReleaseProgress> progress;

private:

  enum class Step : uint8_t { none, name, credentials, authority, measure, version, admit, forget };

  struct Retry {
    uint64_t generation = 0;
    int64_t atMs = 0;
    int64_t waitMs = 0;
  };

  struct Fetch {
    String sha256;
    uint64_t bytes = 0;
    String image;
    uint8_t from = 0;
    int64_t deadlineMs = 0;
    bool storing = false;
    std::map<uint8_t, int64_t> lacking; // peers that did not have it or did not answer, and when to ask again
  };

  // Since when this cluster has waited for each other one, for one release.
  struct Waits {
    uint64_t generation = 0;
    std::map<uint8_t, int64_t> sinceMs;
  };

  ProdigyFleetReleasesHost& host;
  ProdigyFleetLinks& links;
  uint128_t catalogueFleet = 0; // whose entries the catalogue holds
  uint8_t localTag = 0; // 0 unless this Brain is the master of a cluster in a fleet
  std::map<uint8_t, Peer> peers;
  std::map<uint32_t, Retry> retries; // by entry key
  std::map<uint16_t, Waits> waits;
  std::map<uint16_t, int64_t> clientsRefusedAtMs;

  Step step = Step::none;
  // What the step in flight is for. The catalogue may move on meanwhile; the
  // step then finishes and the newer entry follows.
  ProdigyFleetCatalogue::Shared work;
  String workImage;
  uint64_t workDeploymentID = 0;
  bool loading = false;
  int64_t stepDeadlineMs = 0;
  uint64_t stepSerial = 0;
  uint16_t lastApplication = 0;
  Fetch fetch;
  std::shared_ptr<bool> alive = std::make_shared<bool>(true);
  bool dirty = false;

  void note(uint16_t applicationID, const ProdigyFleetReleaseProgress& next)
  {
    ProdigyFleetReleaseProgress owned = next;
    owned.applicationID = applicationID;
    if (owned.detail.size() > ProdigyFleetReleaseProgress::detailLimit) owned.detail.resize(ProdigyFleetReleaseProgress::detailLimit);
    auto current = progress.find(applicationID);
    if (current != progress.end() && current->second == owned) return;
    progress.insert_or_assign(applicationID, owned);
    dirty = true;
  }

  void state(uint16_t applicationID, uint64_t generation, ProdigyFleetReleaseState value, const String& detail)
  {
    ProdigyFleetReleaseProgress next = row(applicationID);
    if (next.generation != generation) next.deploymentID = 0;
    next.generation = generation;
    next.state = value;
    next.detail.assign(detail);
    if (value == ProdigyFleetReleaseState::healthy) next.runningGeneration = generation;
    note(applicationID, next);
  }

  static uint32_t credentialsKey(uint16_t applicationID)
  {
    return (uint32_t(ProdigyFleetEntryKind::credentials) << 16) | applicationID;
  }

  bool due(uint32_t key, uint64_t generation, int64_t nowMs) const
  {
    auto it = retries.find(key);
    return it == retries.end() || it->second.generation != generation || nowMs >= it->second.atMs;
  }

  void later(uint32_t key, uint64_t generation)
  {
    Retry& retry = retries[key];
    if (retry.generation != generation) retry = {};
    retry.generation = generation;
    retry.waitMs = retry.waitMs == 0 ? retryFirstMs : std::min(retry.waitMs * 2, retryMaximumMs);
    retry.atMs = host.nowMs() + retry.waitMs;
  }

  void refuse(const String& reason)
  {
    const uint16_t applicationID = work->entry.applicationID;
    if (step == Step::forget)
    {
      later(credentialsKey(applicationID), work->entry.generation);
      ProdigyFleetReleaseProgress next = row(applicationID);
      next.detail.assign("removing its credentials: "_ctv);
      next.detail.append(reason);
      note(applicationID, next);
      finish();
      return;
    }
    later(work->entry.key(), work->entry.generation);
    if (work->entry.kind == ProdigyFleetEntryKind::release)
      state(applicationID, work->entry.generation, ProdigyFleetReleaseState::refused, reason);
    else
    {
      // The release that needs it is not started; one that runs goes on.
      ProdigyFleetReleaseProgress next = row(applicationID);
      next.detail.assign(work->entry.kind == ProdigyFleetEntryKind::credentials ? "credentials: " : "TLS authority: ");
      next.detail.append(reason);
      note(applicationID, next);
    }
    finish();
  }

  void finish(void)
  {
    step = Step::none;
    work = {};
    workImage.clear();
    workDeploymentID = 0;
    loading = false;
    ++stepSerial;
  }

  template <typename Request>
  void ask(Step next, MothershipTopic topic, Request& request)
  {
    Vector<String> arguments;
    BitseryEngine::serialize(arguments.emplace_back(), request);
    begin(next, topic, std::move(arguments));
  }

  void begin(Step next, MothershipTopic topic, Vector<String>&& arguments)
  {
    step = next;
    stepDeadlineMs = host.nowMs() + requestTimeoutMs;
    host.request(topic, std::move(arguments));
  }

  void askName(const ProdigyFleetCatalogue::Shared& held, const String& applicationName)
  {
    work = held;
    ApplicationIDReserveRequest request = {};
    request.applicationName.assign(applicationName);
    request.requestedApplicationID = held->entry.applicationID;
    ask(Step::name, MothershipTopic::reserveApplicationID, request);
  }

  template <typename Response>
  static bool read(const String& bytes, Response& response)
  {
    response = {};
    return !bytes.empty() && BitseryEngine::deserializeSafe(bytes, response);
  }

  static String unanswered(void)
  {
    return String("the master Brain did not answer"_ctv);
  }

  static bool sameCredential(const ApiCredential& left, const ApiCredential& right)
  {
    return left.generation == right.generation && left.material.equals(right.material);
  }

  void applied(ProdigyFleetEntryKind kind)
  {
    ProdigyFleetReleaseProgress next = row(work->entry.applicationID);
    if (kind == ProdigyFleetEntryKind::credentials) next.credentialsGeneration = work->entry.generation;
    else next.authorityGeneration = work->entry.generation;
    if (next.state == ProdigyFleetReleaseState::healthy) next.detail.clear();
    note(work->entry.applicationID, next);
    retries.erase(work->entry.key());
    finish();
  }

  void applyCredentials(void)
  {
    ProdigyFleetCredentials wanted = {};
    if (!prodigyReadFleetEntry(work->entry, wanted))
    {
      refuse("the entry could not be read"_ctv);
      return;
    }
    // Only what differs, so that an entry this cluster already has changes
    // nothing and a retired generation keeps its time.
    ApiCredentialSetUpsertRequest request = {};
    request.applicationID = work->entry.applicationID;
    request.reason.assign("fleet"_ctv);
    const ApplicationApiCredentialSet *held = host.credentials(work->entry.applicationID);
    auto heldNamed = [&](const String& name) -> const ApiCredential * {
      if (held != nullptr)
        for (const ApiCredential& credential : held->credentials)
          if (credential.name.equals(name)) return &credential;
      return nullptr;
    };
    for (const ApiCredential& credential : wanted.credentials)
    {
      const ApiCredential *existing = heldNamed(credential.name);
      if (existing == nullptr || !sameCredential(*existing, credential)) request.upsertCredentials.push_back(credential);
    }
    if (held != nullptr)
      for (const ApiCredential& credential : held->credentials)
      {
        if (prodigyApiCredentialNameIsPreviousGeneration(credential.name)) continue;
        bool kept = false;
        for (const ApiCredential& other : wanted.credentials) kept = kept || other.name.equals(credential.name);
        if (!kept) request.removeCredentialNames.push_back(credential.name);
      }
    if (request.upsertCredentials.empty() && request.removeCredentialNames.empty())
    {
      applied(ProdigyFleetEntryKind::credentials);
      return;
    }
    ask(Step::credentials, MothershipTopic::upsertApiCredentialSet, request);
  }

  void applyAuthority(void)
  {
    ProdigyFleetAuthority authority = {};
    if (!prodigyReadFleetEntry(work->entry, authority))
    {
      refuse("the entry could not be read"_ctv);
      return;
    }
    TlsVaultFactoryUpsertRequest request = {};
    request.applicationID = work->entry.applicationID;
    request.mode = prodigyTlsVaultImport;
    request.scheme = authority.scheme;
    request.importRootCertPem.assign(authority.rootCertPem);
    request.importRootKeyPem.assign(authority.rootKeyPem);
    request.importIntermediateCertPem.assign(authority.intermediateCertPem);
    request.importIntermediateKeyPem.assign(authority.intermediateKeyPem);
    request.defaultLeafValidityDays = authority.defaultLeafValidityDays;
    ask(Step::authority, MothershipTopic::upsertTlsVaultFactory, request);
  }

  void loadImage(void)
  {
    loading = true;
    const uint64_t serial = ++stepSerial;
    const std::weak_ptr<bool> lifetime = alive;
    // The deadline covers a worker that never answers.
    step = Step::measure;
    stepDeadlineMs = host.nowMs() + requestTimeoutMs;
    host.readImage(work->release->artifactSHA256, 0, work->release->artifactBytes, [this, lifetime, serial](bool ok, String&& image) {
      if (lifetime.expired() || serial != stepSerial || !loading) return;
      loading = false;
      if (!ok || image.size() != work->release->artifactBytes)
      {
        refuse("the container image could not be read"_ctv);
        settle();
        return;
      }
      workImage = std::move(image);
      DeploymentPlan plan = work->release->plan;
      ask(Step::measure, MothershipTopic::measureApplication, plan);
      settle();
    });
  }

  // The clusters as the turn sees them.
  void observe(uint16_t applicationID, uint64_t generation, Vector<ProdigyFleetPeerRelease>& output)
  {
    output.clear();
    const int64_t nowMs = host.nowMs();
    const auto waited = waits.find(applicationID);
    for (const auto& [tag, peer] : peers)
    {
      ProdigyFleetPeerRelease& seen = output.emplace_back();
      seen.tag = tag;
      seen.reachable = peer.reachable;
      seen.unreachableForMs = peer.reachable ? 0 : nowMs - peer.sinceMs;
      if (waited != waits.end() && waited->second.generation == generation)
        if (auto since = waited->second.sinceMs.find(tag); since != waited->second.sinceMs.end()) seen.waitedForMs = nowMs - since->second;
      if (auto it = peer.progress.find(applicationID); it != peer.progress.end())
      {
        seen.known = true;
        seen.progress = it->second;
      }
    }
  }

  // Starts the clock on the cluster waited for. One at a time, so that each gets
  // its whole time after the one before it.
  void waitFor(uint16_t applicationID, uint64_t generation, uint8_t tag)
  {
    Waits& waiting = waits[applicationID];
    if (waiting.generation != generation) waiting = {};
    waiting.generation = generation;
    if (tag != 0) waiting.sinceMs.try_emplace(tag, host.nowMs());
  }

  static String about(const char *text, uint8_t tag)
  {
    String detail = {};
    detail.snprintf<"{} {itoa}"_ctv>(String(text), uint64_t(tag));
    return detail;
  }

  // Whether one cluster of the scope that can be reached has every write this
  // one accepted.
  bool writesReached(uint16_t applicationID, uint32_t shardGroups, int64_t refusedAtMs, const ProdigyFleetRelease& release,
                     const Vector<ProdigyFleetPeerRelease>& seen) const
  {
    for (const ProdigyFleetPeerRelease& peer : seen)
    {
      if (!peer.reachable || !release.runsIn(peer.tag)) continue;
      bool all = true;
      for (uint32_t shardGroup = 0; all && shardGroup < shardGroups; ++shardGroup)
      {
        const ProdigyFleetReportedProgress *reported = links.fleetProgress(applicationID, shardGroup, localTag, peer.tag);
        const int64_t agoMs = reported == nullptr ? -1 : reported->reportedAtMs - refusedAtMs - lastWritesMs;
        all = agoMs >= 0 && reported->progress.confirmedUntil(uint64_t(agoMs));
      }
      if (all) return true;
    }
    return false;
  }

  void serveClientsAgain(uint16_t applicationID)
  {
    if (clientsRefusedAtMs.erase(applicationID) != 0) host.serveClients(applicationID, true);
  }

  void forgetRow(uint16_t applicationID)
  {
    if (progress.erase(applicationID) != 0) dirty = true;
    clientsRefusedAtMs.erase(applicationID);
    waits.erase(applicationID);
    retries.erase(credentialsKey(applicationID));
  }

  // Leaves an application that no longer belongs here. Nothing waits for this,
  // so it takes as long as it takes, and until the end the application can go
  // back to serving if the clusters that were to take over are lost.
  // Returns true when it began a step.
  bool leave(uint16_t applicationID, const ProdigyFleetCatalogue::Shared& held, int64_t nowMs)
  {
    const ProdigyFleetRelease& release = *held->release;
    const uint64_t generation = held->entry.generation;
    const ProdigyFleetReleaseProgress current = row(applicationID);
    if (!host.knowsWhatRuns(applicationID)) return false;
    const ProdigyFleetReleasesHost::Running running = host.running(applicationID);
    if (!running.runs)
    {
      const ApplicationApiCredentialSet *credentials = host.credentials(applicationID);
      if (current.credentialsGeneration == 0 || credentials == nullptr || credentials->credentials.empty())
      {
        forgetRow(applicationID);
        return false;
      }
      // The secrets go with the application.
      state(applicationID, generation, ProdigyFleetReleaseState::stopping, current.detail);
      if (step != Step::none || !due(credentialsKey(applicationID), generation, nowMs)) return false;
      work = held;
      ApiCredentialSetUpsertRequest request = {};
      request.applicationID = applicationID;
      request.reason.assign("fleet"_ctv);
      for (const ApiCredential& credential : credentials->credentials) request.removeCredentialNames.push_back(credential.name);
      ask(Step::forget, MothershipTopic::upsertApiCredentialSet, request);
      return true;
    }
    // Only what the fleet deployed here is the fleet's to stop.
    if (current.runningGeneration == 0 && current.deploymentID == 0)
    {
      forgetRow(applicationID);
      return false;
    }
    if (current.state == ProdigyFleetReleaseState::stopping)
    {
      host.stopApplication(applicationID);
      return false;
    }
    auto leaving = [&](const String& detail) { state(applicationID, generation, ProdigyFleetReleaseState::leaving, detail); };
    Vector<ProdigyFleetPeerRelease> seen;
    observe(applicationID, generation, seen);
    uint8_t blocker = 0;
    if (!prodigyFleetMayLeave(release, generation, localTag, seen, blocker))
    {
      serveClientsAgain(applicationID);
      waitFor(applicationID, generation, blocker);
      leaving(blocker == 0 ? String("no cluster that is to keep it can be reached"_ctv) : about("waiting for the release to run in cluster", blocker));
      return false;
    }
    if (!release.withdrawn && running.shardGroups != 0 && !release.discardsData)
    {
      if (!release.plan.fleet.replicate)
      {
        leaving("kept: no other cluster has its data"_ctv);
        return false;
      }
      auto refused = clientsRefusedAtMs.find(applicationID);
      if (refused == clientsRefusedAtMs.end())
      {
        refused = clientsRefusedAtMs.emplace(applicationID, host.nowMs()).first;
        host.serveClients(applicationID, false);
      }
      if (!writesReached(applicationID, running.shardGroups, refused->second, release, seen))
      {
        leaving("waiting for another cluster to have its last writes"_ctv);
        return false;
      }
    }
    state(applicationID, generation, ProdigyFleetReleaseState::stopping, {});
    host.stopApplication(applicationID);
    return false;
  }

  // Moves one application forward. Returns true when it began a step.
  bool advance(uint16_t applicationID, const ProdigyFleetCatalogue::Shared& held, int64_t nowMs)
  {
    const ProdigyFleetRelease& release = *held->release;
    const uint64_t generation = held->entry.generation;
    if (!release.runsIn(localTag))
    {
      if ((step == Step::none || work->entry.applicationID != applicationID) && leave(applicationID, held, nowMs)) return true;
      // One that is leaving still takes a rotation until it is being stopped.
      if (!progress.contains(applicationID) || row(applicationID).state == ProdigyFleetReleaseState::stopping) return false;
    }
    ProdigyFleetReleaseProgress current = row(applicationID);
    if (current.state == ProdigyFleetReleaseState::stopping)
    {
      // It belongs here again, but part of it is gone. It starts afresh.
      if (!host.knowsWhatRuns(applicationID)) return false;
      if (host.running(applicationID).runs)
      {
        host.stopApplication(applicationID);
        return false;
      }
      current.state = ProdigyFleetReleaseState::waiting;
      current.generation = 0;
      current.runningGeneration = 0;
      current.deploymentID = 0;
      current.detail.clear();
      note(applicationID, current);
    }
    if (step == Step::none)
    {
      const ProdigyFleetCatalogue::Shared credentials = catalogue.find(ProdigyFleetEntryKind::credentials, applicationID);
      if (credentials != nullptr && credentials->entry.generation > current.credentialsGeneration &&
          due(credentials->entry.key(), credentials->entry.generation, nowMs))
      {
        askName(credentials, release.applicationName);
        return true;
      }
      const ProdigyFleetCatalogue::Shared authority = catalogue.find(ProdigyFleetEntryKind::authority, applicationID);
      if (authority != nullptr && authority->entry.generation > current.authorityGeneration &&
          due(authority->entry.key(), authority->entry.generation, nowMs))
      {
        askName(authority, release.applicationName);
        return true;
      }
    }
    if (!release.runsIn(localTag)) return false;

    serveClientsAgain(applicationID);
    if (current.generation != generation)
    {
      // Only the choice of clusters changed since what this one runs or began.
      const bool runs = current.runningGeneration >= release.contentGeneration;
      const bool began = current.generation >= release.contentGeneration && current.deploymentID != 0;
      if (runs || began)
      {
        current.generation = generation;
        if (runs)
        {
          current.runningGeneration = generation;
          current.state = ProdigyFleetReleaseState::healthy;
          current.detail.clear();
        }
        else if (current.state != ProdigyFleetReleaseState::unhealthy) current.state = ProdigyFleetReleaseState::rolling;
        note(applicationID, current);
      }
    }
    if (current.generation == generation)
    {
      if (current.state == ProdigyFleetReleaseState::healthy) return false;
      if (current.state == ProdigyFleetReleaseState::rolling || current.state == ProdigyFleetReleaseState::unhealthy)
      {
        String detail = {};
        const ProdigyFleetReleasesHost::Outcome outcome = host.outcome(current.deploymentID, detail);
        if (outcome == ProdigyFleetReleasesHost::Outcome::healthy) state(applicationID, generation, ProdigyFleetReleaseState::healthy, {});
        else if (outcome == ProdigyFleetReleasesHost::Outcome::failed) state(applicationID, generation, ProdigyFleetReleaseState::unhealthy, detail);
        if (outcome != ProdigyFleetReleasesHost::Outcome::unknown || current.state == ProdigyFleetReleaseState::unhealthy) return false;
        // The Brain that admitted it was lost before any other had it.
        current.deploymentID = 0;
        current.state = ProdigyFleetReleaseState::waiting;
        note(applicationID, current);
        later(held->entry.key(), generation);
      }
    }
    if (step != Step::none && work->entry.applicationID == applicationID) return false;

    const bool holdsImage = host.holdsImage(release.artifactSHA256, release.artifactBytes);
    Vector<ProdigyFleetPeerRelease> seen;
    observe(applicationID, generation, seen);
    uint8_t blocker = 0;
    const ProdigyFleetTurn turn = prodigyFleetReleaseTurn(release, generation, localTag, seen, blocker);
    if (turn == ProdigyFleetTurn::stop)
    {
      state(applicationID, generation, ProdigyFleetReleaseState::waiting, about("stopped: the release is unhealthy in cluster", blocker));
      return false;
    }
    // Copied before its turn, while the cluster that got it is there.
    if (!holdsImage && fetch.sha256.empty())
    {
      fetch = {};
      fetch.sha256.assign(release.artifactSHA256);
      fetch.bytes = release.artifactBytes;
    }
    if (turn == ProdigyFleetTurn::wait)
    {
      waitFor(applicationID, generation, blocker);
      state(applicationID, generation, ProdigyFleetReleaseState::waiting, about("waiting for cluster", blocker));
      return false;
    }
    if (!holdsImage)
    {
      state(applicationID, generation, ProdigyFleetReleaseState::fetching, {});
      return false;
    }
    if (!due(held->entry.key(), generation, nowMs)) return false;
    for (const ProdigyFleetEntryKind kind : {ProdigyFleetEntryKind::credentials, ProdigyFleetEntryKind::authority})
    {
      const bool credentials = kind == ProdigyFleetEntryKind::credentials;
      const uint64_t needed = std::max(catalogue.generation(kind, applicationID), credentials ? release.credentialsGeneration : release.authorityGeneration);
      if ((credentials ? current.credentialsGeneration : current.authorityGeneration) >= needed) continue;
      // One that this cluster could not take holds up nobody else.
      auto retry = retries.find((uint32_t(kind) << 16) | applicationID);
      if (retry != retries.end()) state(applicationID, generation, ProdigyFleetReleaseState::refused, current.detail);
      else state(applicationID, generation, ProdigyFleetReleaseState::waiting,
                 credentials ? String("waiting for its credentials"_ctv) : String("waiting for its TLS authority"_ctv));
      return false;
    }
    if (step != Step::none) return false;
    askName(held, release.applicationName);
    return true;
  }

  bool wantsImage(const String& sha256) const
  {
    for (const auto& [key, held] : catalogue.entries)
      if (held->release != nullptr && held->release->runsIn(localTag) && held->release->artifactSHA256.equals(sha256)) return true;
    return false;
  }

  void advanceFetch(int64_t nowMs)
  {
    if (fetch.sha256.empty() || fetch.storing) return;
    if (!wantsImage(fetch.sha256) || host.holdsImage(fetch.sha256, fetch.bytes))
    {
      fetch = {};
      return;
    }
    if (fetch.from != 0)
    {
      auto peer = peers.find(fetch.from);
      if (peer != peers.end() && peer->second.reachable && nowMs < fetch.deadlineMs) return;
      fetch.lacking[fetch.from] = nowMs + retryFirstMs;
      fetch.from = 0;
    }
    // Any cluster may have it, in or out of the scope. What was received stays
    // valid, whoever sends the rest: the digest covers the whole.
    for (const auto& [tag, peer] : peers)
    {
      if (!peer.reachable) continue;
      if (auto it = fetch.lacking.find(tag); it != fetch.lacking.end() && nowMs < it->second) continue;
      fetch.from = tag;
      requestChunk();
      return;
    }
  }

  void requestChunk(void)
  {
    ProdigyFleetArtifactRequest request = {};
    request.sha256.assign(fetch.sha256);
    request.offset = fetch.image.size();
    fetch.deadlineMs = host.nowMs() + chunkTimeoutMs;
    // One that could not be sent is asked again when its time is up.
    (void)links.sendFleet(fetch.from, ProdigyFleetTopic::artifactRequest, request);
  }

  void storeFetched(void)
  {
    fetch.storing = true;
    const std::weak_ptr<bool> lifetime = alive;
    String sha256 = {};
    sha256.assign(fetch.sha256);
    host.keepImage(sha256, std::move(fetch.image), [this, lifetime](bool, const String&) {
      if (lifetime.expired()) return;
      // Whatever went wrong, start over from nothing after a while.
      const uint8_t from = fetch.from;
      String wanted = {};
      wanted.assign(fetch.sha256);
      const uint64_t bytes = fetch.bytes;
      fetch = {};
      if (host.holdsImage(wanted, bytes) == false)
      {
        fetch.sha256.assign(wanted);
        fetch.bytes = bytes;
        fetch.lacking[from] = host.nowMs() + retryFirstMs;
      }
      settle();
    });
  }

  void sendHave(uint8_t tag)
  {
    ProdigyFleetCatalogueHave have = {};
    catalogue.versions(have.versions);
    (void)links.sendFleet(tag, ProdigyFleetTopic::catalogueHave, have);
  }

  void sendProgress(uint8_t tag, Peer& peer)
  {
    Vector<ProdigyFleetReleaseProgress> rows;
    for (const auto& [applicationID, item] : progress) rows.push_back(item);
    peer.outgoing.publish(rows, [&](ProdigyFleetDelta<ProdigyFleetReleaseProgress>& delta) {
      (void)links.sendFleet(tag, ProdigyFleetTopic::releaseProgress, delta);
    });
  }

  // Makes what changed durable and tells the other clusters.
  void settle(void)
  {
    if (!dirty) return;
    dirty = false;
    host.changed();
    for (auto& [tag, peer] : peers)
      if (peer.reachable) sendProgress(tag, peer);
  }

  bool mayHoldSecrets(uint16_t applicationID) const
  {
    const ProdigyFleetRelease *release = catalogue.release(applicationID);
    return release != nullptr && (release->runsIn(localTag) || (release->leaves(localTag) && progress.contains(applicationID)));
  }

  // `ownBrain`: from a Brain of this cluster, which has decided what may be here.
  bool takeAll(const Vector<ProdigySignedFleetEntry>& entries, bool ownBrain, String *failure = nullptr)
  {
    uint128_t fleetUUID = 0;
    std::array<uint8_t, 32> fleetPublicKey = {};
    if (!host.fleetIdentity(fleetUUID, fleetPublicKey))
    {
      if (failure != nullptr) failure->assign("this cluster is in no fleet"_ctv);
      return false;
    }
    catalogueFleet = fleetUUID;
    bool took = false;
    String first = {};
    // Releases first: they say whether this cluster may hold the secrets.
    for (const bool releases : {true, false})
      for (const ProdigySignedFleetEntry& sealed : entries)
      {
        ProdigyFleetEntry entry = {};
        String reason = {};
        if (!prodigyVerifyFleetEntry(sealed, fleetUUID, fleetPublicKey, entry)) reason.assign("the fleet entry is not signed by this fleet's Mothership"_ctv);
        else if ((entry.kind == ProdigyFleetEntryKind::release) != releases) continue;
        else if (!releases && !ownBrain && !mayHoldSecrets(entry.applicationID)) reason.assign("the application's credentials do not belong in this cluster"_ctv);
        else took = catalogue.take(sealed, fleetUUID, fleetPublicKey, &reason) || took;
        if (first.empty()) first.assign(reason);
      }
    if (failure != nullptr) failure->assign(first);
    if (took) dirty = true;
    return took;
  }

  void offerCatalogue(uint8_t except)
  {
    for (const auto& [tag, peer] : peers)
      if (peer.reachable && tag != except) sendHave(tag);
  }

public:

  static constexpr ProdigyFleetTopic topics[] = {ProdigyFleetTopic::catalogueHave, ProdigyFleetTopic::catalogueEntries,
                                                 ProdigyFleetTopic::releaseProgress, ProdigyFleetTopic::artifactRequest,
                                                 ProdigyFleetTopic::artifactChunk};

  ProdigyFleetReleases(ProdigyFleetReleasesHost& brain, ProdigyFleetLinks& fleet) : host(brain), links(fleet)
  {
    for (ProdigyFleetTopic topic : topics) links.useFleetTopic(topic, this);
  }

  ~ProdigyFleetReleases()
  {
    for (ProdigyFleetTopic topic : topics) links.useFleetTopic(topic, nullptr);
  }

  ProdigyFleetReleases(const ProdigyFleetReleases&) = delete;
  ProdigyFleetReleases& operator=(const ProdigyFleetReleases&) = delete;

  ProdigyFleetReleaseProgress row(uint16_t applicationID) const
  {
    auto it = progress.find(applicationID);
    if (it != progress.end()) return it->second;
    ProdigyFleetReleaseProgress fresh = {};
    fresh.applicationID = applicationID;
    return fresh;
  }

  void fleetChanged(void) override
  {
    // The catalogue is one fleet's. A cluster that left keeps its applications,
    // which are its own from then on.
    uint128_t fleetUUID = 0;
    std::array<uint8_t, 32> fleetPublicKey = {};
    if (!host.fleetIdentity(fleetUUID, fleetPublicKey)) fleetUUID = 0;
    if (fleetUUID != catalogueFleet)
    {
      dirty = dirty || !catalogue.entries.empty() || !progress.empty();
      catalogue.entries.clear();
      progress.clear();
      catalogueFleet = fleetUUID;
      while (!clientsRefusedAtMs.empty()) serveClientsAgain(clientsRefusedAtMs.begin()->first);
    }
    const ProdigyFleetRoster *roster = links.fleetRoster();
    const uint8_t tag = roster == nullptr ? 0 : links.fleetTag();
    if (tag != localTag)
    {
      peers.clear();
      waits.clear();
      retries.clear();
      fetch = {};
      finish();
      while (!clientsRefusedAtMs.empty()) serveClientsAgain(clientsRefusedAtMs.begin()->first);
    }
    localTag = tag;
    if (tag == 0)
    {
      settle();
      return;
    }
    const int64_t nowMs = host.nowMs();
    for (const ProdigyFleetCluster& cluster : roster->clusters)
      if (cluster.tag != tag && !peers.contains(cluster.tag)) peers[cluster.tag].sinceMs = nowMs;
    // A cluster that was removed holds up nothing and is told nothing.
    for (auto it = peers.begin(); it != peers.end();) it = roster->find(it->first) == nullptr ? peers.erase(it) : std::next(it);
    settle();
  }

  void fleetPeerUp(uint8_t tag) override
  {
    auto it = peers.find(tag);
    if (it == peers.end()) return;
    it->second.reachable = true;
    it->second.sinceMs = host.nowMs();
    it->second.incoming = {};
    it->second.outgoing = ProdigyFleetPublisher<ProdigyFleetReleaseProgress>();
    fetch.lacking.erase(tag);
    sendHave(tag);
    sendProgress(tag, it->second);
  }

  void fleetPeerDown(uint8_t tag) override
  {
    auto it = peers.find(tag);
    if (it == peers.end() || !it->second.reachable) return;
    it->second.reachable = false;
    it->second.sinceMs = host.nowMs();
  }

  bool fleetMessage(uint8_t tag, ProdigyFleetTopic topic, const String& bytes) override
  {
    auto peer = peers.find(tag);
    if (peer == peers.end()) return true;
    switch (topic)
    {
      case ProdigyFleetTopic::catalogueHave:
        {
          ProdigyFleetCatalogueHave have = {};
          if (!ProdigyFleetLinks::readFleet(bytes, have)) return false;
          Vector<ProdigySignedFleetEntry> missing;
          catalogue.missing(have.versions, tag, missing);
          ProdigyFleetCatalogueEntries part = {};
          uint64_t size = 0;
          auto flush = [&] {
            if (part.entries.empty()) return;
            (void)links.sendFleet(tag, ProdigyFleetTopic::catalogueEntries, part);
            part = {};
            size = 0;
          };
          for (const ProdigySignedFleetEntry& entry : missing)
          {
            if (size + entry.bytes.size() > ProdigyFleetCatalogueEntries::softBytes) flush();
            size += entry.bytes.size();
            part.entries.push_back(entry);
          }
          flush();
          // It has news: ask for it in the same way.
          for (const ProdigyFleetEntryVersion& version : have.versions)
          {
            auto held = catalogue.entries.find(version.key);
            if (held != catalogue.entries.end() && held->second->entry.generation >= version.generation) continue;
            if (version.key >> 16 != uint32_t(ProdigyFleetEntryKind::release) && !mayHoldSecrets(uint16_t(version.key))) continue;
            sendHave(tag);
            break;
          }
          return true;
        }
      case ProdigyFleetTopic::catalogueEntries:
        {
          ProdigyFleetCatalogueEntries entries = {};
          if (!ProdigyFleetLinks::readFleet(bytes, entries)) return false;
          if (takeAll(entries.entries, false))
          {
            settle();
            // A cluster that cannot reach the one that had it learns it here.
            offerCatalogue(tag);
          }
          return true;
        }
      case ProdigyFleetTopic::releaseProgress:
        {
          ProdigyFleetDelta<ProdigyFleetReleaseProgress> delta = {};
          if (!ProdigyFleetLinks::readFleet(bytes, delta) || !peer->second.incoming.apply(delta)) return false;
          if (!peer->second.incoming.complete) return true;
          peer->second.progress.clear();
          for (const auto& [key, item] : peer->second.incoming.entries) peer->second.progress.insert_or_assign(item.applicationID, item);
          return true;
        }
      case ProdigyFleetTopic::artifactRequest:
        {
          ProdigyFleetArtifactRequest request = {};
          if (!ProdigyFleetLinks::readFleet(bytes, request) || !prodigyIsSHA256HexDigest(request.sha256)) return false;
          // Only an image of the catalogue, whose size it states.
          uint64_t size = 0;
          for (const auto& [key, held] : catalogue.entries)
            if (held->release != nullptr && !held->release->withdrawn && held->release->artifactSHA256.equals(request.sha256)) size = held->release->artifactBytes;
          auto answer = [this, tag, sha256 = String(request.sha256.data(), request.sha256.size(), Copy::yes, request.sha256.size()), offset = request.offset](String&& part) {
            ProdigyFleetArtifactChunk chunk = {};
            chunk.sha256.assign(sha256);
            chunk.offset = offset;
            chunk.bytes = std::move(part);
            (void)links.sendFleet(tag, ProdigyFleetTopic::artifactChunk, chunk);
          };
          if (request.offset >= size || !host.holdsImage(request.sha256, size))
          {
            answer({});
            return true;
          }
          const std::weak_ptr<bool> lifetime = alive;
          host.readImage(request.sha256, request.offset, std::min<uint64_t>(ProdigyFleetArtifactChunk::maximumBytes, size - request.offset),
                         [this, tag, lifetime, answer](bool ok, String&& part) {
                           if (lifetime.expired()) return;
                           auto current = peers.find(tag);
                           if (current == peers.end() || !current->second.reachable) return;
                           if (!ok) part.clear();
                           answer(std::move(part));
                         });
          return true;
        }
      case ProdigyFleetTopic::artifactChunk:
        {
          ProdigyFleetArtifactChunk chunk = {};
          if (!ProdigyFleetLinks::readFleet(bytes, chunk)) return false;
          // An answer that came after its deadline, or to an earlier fetch.
          if (fetch.storing || fetch.from != tag || !chunk.sha256.equals(fetch.sha256) || chunk.offset != fetch.image.size()) return true;
          if (chunk.bytes.empty() || chunk.bytes.size() > fetch.bytes - fetch.image.size())
          {
            fetch.lacking[tag] = host.nowMs() + retryFirstMs;
            fetch.from = 0;
            advanceFetch(host.nowMs());
            return true;
          }
          if (fetch.image.empty()) fetch.image.reserve(fetch.bytes);
          fetch.image.append(chunk.bytes);
          if (fetch.image.size() < fetch.bytes) requestChunk();
          else storeFetched();
          return true;
        }
      default: return false;
    }
  }

  // MothershipTopic::publishFleetRelease. False when an entry could not be
  // taken; one that is already held is no failure.
  bool publish(const Vector<ProdigySignedFleetEntry>& entries, String& failure)
  {
    const bool took = takeAll(entries, false, &failure);
    if (took)
    {
      settle();
      offerCatalogue(0);
    }
    return failure.empty();
  }

  // MothershipTopic::pullFleetReleases.
  void pull(const ProdigyFleetPull& request, ProdigyFleetPullReply& reply) const
  {
    reply.tag = localTag;
    for (const auto& [key, held] : catalogue.entries)
    {
      if (request.applicationID != 0 && held->entry.applicationID != request.applicationID) continue;
      reply.versions.push_back(ProdigyFleetEntryVersion {key, held->entry.generation});
      if (request.includeEntries) reply.entries.push_back(held->sealed);
    }
    auto report = [&](uint8_t tag, bool reachable, const std::map<uint16_t, ProdigyFleetReleaseProgress>& rows) {
      ProdigyFleetClusterReleases& cluster = reply.clusters.emplace_back();
      cluster.tag = tag;
      cluster.reachable = reachable;
      for (const auto& [applicationID, item] : rows)
        if (request.applicationID == 0 || request.applicationID == applicationID) cluster.applications.push_back(item);
    };
    report(localTag, true, progress);
    for (const auto& [tag, peer] : peers) report(tag, peer.reachable, peer.progress);
    reply.success = true;
  }

  // What another Brain of this cluster holds. Entries merge like any others; the
  // progress rows are the master's, so only a follower takes them.
  bool mergeFromBrain(const Vector<ProdigySignedFleetEntry>& entries, const Vector<ProdigyFleetReleaseProgress> *rows)
  {
    bool changed = takeAll(entries, true);
    if (rows != nullptr)
    {
      std::map<uint16_t, ProdigyFleetReleaseProgress> next;
      for (const ProdigyFleetReleaseProgress& item : *rows) next.insert_or_assign(item.applicationID, item);
      changed = changed || !(next == progress);
      progress = std::move(next);
    }
    dirty = false;
    if (changed) offerCatalogue(0);
    return changed;
  }

  // The secrets of applications that have left this cluster, as its master says.
  bool forgetWithMaster(const Vector<uint32_t>& keys)
  {
    bool forgot = false;
    for (uint32_t key : keys)
      if (key >> 16 != uint32_t(ProdigyFleetEntryKind::release)) forgot = catalogue.entries.erase(key) != 0 || forgot;
    return forgot;
  }

  // The body of the Brain's answer to the request in flight; empty when it was
  // lost.
  void reply(MothershipTopic topic, const String& body)
  {
    auto expects = [&](Step expected, MothershipTopic answer) { return step == expected && topic == answer && !loading; };
    const bool lost = body.empty();
    if (expects(Step::name, MothershipTopic::reserveApplicationID))
    {
      ApplicationIDReserveResponse response = {};
      if (lost || !read(body, response)) refuse(unanswered());
      else if (!response.success || response.applicationID != work->entry.applicationID)
        refuse(response.failure.empty() ? String("another application has its ID in this cluster"_ctv) : response.failure);
      else if (work->entry.kind == ProdigyFleetEntryKind::credentials) applyCredentials();
      else if (work->entry.kind == ProdigyFleetEntryKind::authority) applyAuthority();
      else loadImage();
    }
    else if (expects(Step::credentials, MothershipTopic::upsertApiCredentialSet))
    {
      ApiCredentialSetUpsertResponse response = {};
      if (lost || !read(body, response)) refuse(unanswered());
      else if (!response.success) refuse(response.failure);
      else applied(ProdigyFleetEntryKind::credentials);
    }
    else if (expects(Step::forget, MothershipTopic::upsertApiCredentialSet))
    {
      ApiCredentialSetUpsertResponse response = {};
      if (lost || !read(body, response)) refuse(unanswered());
      else if (!response.success) refuse(response.failure);
      else
      {
        ProdigyFleetReleaseProgress next = row(work->entry.applicationID);
        next.credentialsGeneration = 0;
        next.detail.clear();
        note(work->entry.applicationID, next);
        finish();
      }
    }
    else if (expects(Step::authority, MothershipTopic::upsertTlsVaultFactory))
    {
      TlsVaultFactoryUpsertResponse response = {};
      if (lost || !read(body, response)) refuse(unanswered());
      else if (!response.success) refuse(response.failure);
      else applied(ProdigyFleetEntryKind::authority);
    }
    else if (expects(Step::version, MothershipTopic::reserveDeploymentVersionID))
    {
      DeploymentVersionReserveResponse response = {};
      if (lost || !read(body, response)) refuse(unanswered());
      else if (!response.success || response.versionID == 0) refuse(response.failure);
      else
      {
        DeploymentPlan plan = work->release->plan;
        plan.config.versionID = response.versionID;
        workDeploymentID = plan.config.deploymentID();
        Vector<String> arguments;
        BitseryEngine::serialize(arguments.emplace_back(), plan);
        arguments.push_back(std::move(workImage));
        begin(Step::admit, MothershipTopic::spinApplication, std::move(arguments));
      }
    }
    settle();
  }

  // The answer to measureApplication, which has no body to decode.
  void measured(uint32_t nBase, uint32_t nSurge, uint32_t nFit, const String& failure)
  {
    if (step != Step::measure || loading) return;
    if (!failure.empty()) refuse(failure);
    else if (nFit < uint64_t(nBase) + nSurge)
    {
      String reason = {};
      reason.snprintf<"no room: it needs {itoa} instances and {itoa} fit"_ctv>(uint64_t(nBase) + nSurge, uint64_t(nFit));
      refuse(reason);
    }
    else
    {
      DeploymentVersionReserveRequest request = {};
      request.applicationID = work->entry.applicationID;
      request.artifactSHA256.assign(work->release->artifactSHA256);
      String failure = {};
      if (!mothershipDeploymentPlanReleaseSHA256(work->release->plan, request.planSHA256, &failure)) refuse(failure);
      else ask(Step::version, MothershipTopic::reserveDeploymentVersionID, request);
    }
    settle();
  }

  // The first answer to spinApplication.
  void admitted(SpinApplicationResponseCode code, const String& message)
  {
    if (step != Step::admit) return;
    // A Brain that already has the deployment admitted this very release: its
    // version ID was reserved for exactly this plan and image.
    if (code == SpinApplicationResponseCode::okay || message.equals(String(prodigyDeploymentIDAlreadyExistsFailure)))
    {
      ProdigyFleetReleaseProgress next = row(work->entry.applicationID);
      next.generation = work->entry.generation;
      next.state = ProdigyFleetReleaseState::rolling;
      next.deploymentID = workDeploymentID;
      next.detail.clear();
      note(work->entry.applicationID, next);
      retries.erase(work->entry.key());
      finish();
    }
    else refuse(message.empty() ? unanswered() : message);
    settle();
  }

  // Whether cluster `tag` takes part in an application's pairings, beyond what
  // the plan running here says while clusters join or leave its scope.
  bool sharedWith(uint16_t applicationID, uint8_t tag) const
  {
    const ProdigyFleetRelease *release = catalogue.release(applicationID);
    return release != nullptr && release->sharedWith(tag);
  }

  // The fleet section to act on for a plan that runs here: the clusters it
  // shares with now, which the plan itself may state no longer or not yet. One
  // that is leaving still replicates with the scope until it has stopped.
  DeploymentFleet current(const DeploymentPlan& plan) const
  {
    DeploymentFleet fleet = plan.fleet;
    const ProdigyFleetRelease *release = catalogue.release(plan.config.applicationID);
    if (release == nullptr || fleet.scope == DeploymentFleetScope::cluster) return fleet;
    fleet.replicate = fleet.replicate && release->plan.fleet.replicate;
    if (release->withdrawn) return fleet;
    fleet.scope = release->plan.fleet.scope;
    fleet.tags = release->plan.fleet.tags;
    if (fleet.scope == DeploymentFleetScope::every) return fleet;
    for (uint8_t tag : release->leaving) fleet.tags.push_back(tag);
    std::sort(fleet.tags.begin(), fleet.tags.end());
    return fleet;
  }

  // Whether every cluster that shares the application and can be reached trusts
  // the authority this one last took, so that a certificate it signs is accepted
  // everywhere.
  bool authorityReachedPeers(uint16_t applicationID) const
  {
    const uint64_t generation = catalogue.generation(ProdigyFleetEntryKind::authority, applicationID);
    if (generation == 0) return true;
    const int64_t nowMs = host.nowMs();
    for (const auto& [tag, peer] : peers)
    {
      if (!sharedWith(applicationID, tag) || (!peer.reachable && nowMs - peer.sinceMs >= prodigyFleetPassOverMs)) continue;
      auto it = peer.progress.find(applicationID);
      if (it != peer.progress.end() && it->second.runningGeneration != 0 && it->second.authorityGeneration < generation) return false;
    }
    return true;
  }

  // Whether the application is being stopped, so that nothing of it may start.
  bool stopping(uint16_t applicationID) const
  {
    auto it = progress.find(applicationID);
    return it != progress.end() && it->second.state == ProdigyFleetReleaseState::stopping;
  }

  // The fleet deploys this application here, so no single cluster's command may.
  bool owns(uint16_t applicationID) const
  {
    const ProdigyFleetRelease *release = catalogue.release(applicationID);
    return release != nullptr && (release->runsIn(localTag) || progress.contains(applicationID));
  }

  void fleetTick(int64_t) override
  {
    if (localTag == 0) return;
    const int64_t nowMs = host.nowMs();
    if (step != Step::none && nowMs >= stepDeadlineMs) refuse(unanswered());
    Vector<uint16_t> applications;
    for (const auto& [key, held] : catalogue.entries)
      if (held->release != nullptr) applications.push_back(held->entry.applicationID);
    // Resume behind the last one that began a step, so that one which is always
    // refused starves nobody.
    uint32_t first = 0;
    while (first < applications.size() && applications[first] <= lastApplication) ++first;
    Vector<String> images;
    for (uint32_t index = 0; index < applications.size(); ++index)
    {
      const uint16_t applicationID = applications[(first + index) % applications.size()];
      const ProdigyFleetCatalogue::Shared held = catalogue.find(ProdigyFleetEntryKind::release, applicationID);
      if (advance(applicationID, held, nowMs)) lastApplication = applicationID;
      if (held->release->runsIn(localTag)) images.push_back(held->release->artifactSHA256);
      else if (!progress.contains(applicationID) && catalogue.forgetSecrets(applicationID)) dirty = true;
    }
    host.keepOnlyImages(images);
    advanceFetch(nowMs);
    settle();
  }
};
