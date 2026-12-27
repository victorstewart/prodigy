#pragma once

// Whole clusters, simulated: several ProdigyFleetReleases talk over links that a
// test cuts and joins, each to a stand-in for its Brain. Time is the test's.

#include <prodigy/brain/fleet.releases.h>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

static constexpr uint16_t app = 40;

struct Operator {
  ProdigyFleetRoster roster;
  std::array<uint8_t, 32> signingKey = {}, publicKey = {};

  Operator()
  {
    prodigyFleetGenerateSigningKey(signingKey, publicKey);
    roster.fleetUUID = 77;
    roster.generation = 1;
  }

  void add(uint8_t tag)
  {
    ProdigyFleetCluster cluster = {};
    cluster.tag = tag;
    cluster.clusterUUID = 1000 + tag;
    cluster.name.snprintf<"c{itoa}"_ctv>(uint32_t(tag));
    roster.clusters.push_back(cluster);
    ++roster.generation;
  }

  template <typename Payload>
  ProdigySignedFleetEntry sign(ProdigyFleetEntryKind kind, uint64_t generation, Payload payload, uint16_t applicationID = app) const
  {
    ProdigySignedFleetEntry output = {};
    if (!prodigySignFleetEntry(roster.fleetUUID, kind, applicationID, generation, payload, signingKey, output))
      expect(false, "an_entry_is_signed");
    return output;
  }
};

static String image(char letter, uint64_t bytes = 2'500'000)
{
  String value = {};
  value.reserve(bytes);
  for (uint64_t index = 0; index < bytes; ++index) value.append(uint8_t(letter + index % 7));
  return value;
}

static ProdigyFleetRelease release(const String& blob, std::initializer_list<uint8_t> tags, uint64_t content, bool stateful = false)
{
  ProdigyFleetRelease value = {};
  value.applicationName.assign("Store"_ctv);
  value.plan.config.applicationID = app;
  value.plan.isStateful = stateful;
  value.plan.config.type = stateful ? ApplicationType::stateful : ApplicationType::stateless;
  value.plan.fleet.scope = tags.size() == 0 ? DeploymentFleetScope::every : DeploymentFleetScope::named;
  value.plan.fleet.replicate = stateful;
  for (uint8_t tag : tags) value.plan.fleet.tags.push_back(tag);
  prodigyComputeSHA256Hex(blob, value.artifactSHA256);
  value.artifactBytes = blob.size();
  value.contentGeneration = content;
  return value;
}

struct World;

struct Cluster final : public ProdigyFleetReleasesHost, public ProdigyFleetLinks {
  World& world;
  uint8_t tag;
  std::unique_ptr<ProdigyFleetReleases> releases;

  // The Brain. What it holds survives a new master.
  struct Deployment {
    uint64_t id = 0;
    int64_t startedMs = 0;
    String sha256;
    bool fails = false;
    bool never = false;
  };
  bool inFleet = true;
  bool master = true;
  bool learning = false; // a new master that has not found its deployments yet
  uint32_t fits = 9;
  bool silent = false; // loses every request
  bool breaks = false; // releases fail here
  bool hangs = false;  // releases never finish here
  bool credentialsRefused = false;
  uint32_t shardGroups = 0;
  int64_t stopsTakeMs = 0, stoppingSinceMs = 0;
  uint64_t versions = 0;
  String reservedPlan, reservedImage;
  Vector<Deployment> deployments;
  uint32_t admissions = 0, stops = 0, changes = 0, credentialUpdates = 0, authorityUpdates = 0;
  bool servesClients = true;
  ApplicationApiCredentialSet credentialSet;
  std::map<std::string, String> images;
  std::map<uint32_t, ProdigyFleetReportedProgress> written; // by shard group and receiving tag

  // What is durable on its Brains.
  Vector<ProdigySignedFleetEntry> storedEntries;
  Vector<ProdigyFleetReleaseProgress> storedRows;

  Cluster(World& owner, uint8_t local);

  static std::string text(const String& value) { return std::string(reinterpret_cast<const char *>(value.data()), value.size()); }

  void newMaster(void)
  {
    releases.reset();
    releases = std::make_unique<ProdigyFleetReleases>(*this, *this);
    releases->mergeFromBrain(storedEntries, &storedRows);
    releases->fleetChanged();
  }

  // Links.
  const ProdigyFleetRoster *fleetRoster(void) const override;
  uint8_t fleetTag(void) const override { return tag; }
  bool fleetPeerConnected(uint8_t peer) const override;
  bool fleetPeersTried(void) const override { return true; }
  bool sendFleetBody(uint8_t peer, ProdigyFleetTopic topic, const String& body) override;
  bool fleetMachineReaches(uint128_t, uint8_t) const override { return true; }
  const ProdigyFleetReportedProgress *fleetProgress(uint16_t, uint32_t shardGroup, uint8_t, uint8_t toTag) const override
  {
    auto it = written.find((shardGroup << 8) | toTag);
    return it == written.end() ? nullptr : &it->second;
  }
  void useFleetTopic(ProdigyFleetTopic, ProdigyFleetLinkUser *) override {}

  // Brain.
  int64_t nowMs(void) override;
  bool fleetIdentity(uint128_t& uuid, std::array<uint8_t, 32>& key) override;
  void request(MothershipTopic topic, Vector<String>&& arguments) override;
  void changed(void) override
  {
    ++changes;
    storedEntries.clear();
    storedRows.clear();
    for (const auto& [key, held] : releases->catalogue.entries) storedEntries.push_back(held->sealed);
    for (const auto& [id, row] : releases->progress) storedRows.push_back(row);
  }
  Outcome outcome(uint64_t deploymentID, String& detail) override
  {
    for (const Deployment& deployment : deployments)
      if (deployment.id == deploymentID)
      {
        if (deployment.never || nowMs() - deployment.startedMs < 20'000) return Outcome::rolling;
        if (deployment.fails) detail.assign("crashed"_ctv);
        return deployment.fails ? Outcome::failed : Outcome::healthy;
      }
    return Outcome::unknown;
  }
  Running running(uint16_t) override { return learning ? Running {} : Running {!deployments.empty(), shardGroups}; }
  bool knowsWhatRuns(uint16_t) override { return !learning; }
  const ApplicationApiCredentialSet *credentials(uint16_t) override { return credentialSet.credentials.empty() ? nullptr : &credentialSet; }
  bool holdsImage(const String& sha256, uint64_t) override { return images.contains(text(sha256)); }
  void readImage(const String& sha256, uint64_t offset, uint64_t bytes, std::function<void(bool, String&&)> completion) override;
  void keepImage(const String& sha256, String&& blob, std::function<void(bool, const String&)> completion) override;
  void keepOnlyImages(const Vector<String>& sha256) override
  {
    for (auto it = images.begin(); it != images.end();)
    {
      bool kept = false;
      for (const String& name : sha256) kept = kept || text(name) == it->first;
      for (const Deployment& deployment : deployments) kept = kept || text(deployment.sha256) == it->first;
      it = kept ? std::next(it) : images.erase(it);
    }
  }
  void serveClients(uint16_t, bool serve) override { servesClients = serve; }
  void stopApplication(uint16_t) override
  {
    if (deployments.empty()) return;
    if (stoppingSinceMs == 0)
    {
      ++stops;
      stoppingSinceMs = nowMs();
    }
    if (nowMs() - stoppingSinceMs < stopsTakeMs) return;
    stoppingSinceMs = 0;
    deployments.clear();
  }

  // What the test reads.
  ProdigyFleetReleaseProgress row(void) const { return releases->row(app); }
  bool healthy(uint64_t generation) const
  {
    return row().state == ProdigyFleetReleaseState::healthy && row().runningGeneration == generation;
  }
  bool is(ProdigyFleetReleaseState state) const { return releases->progress.contains(app) && row().state == state; }
  bool publish(std::initializer_list<ProdigySignedFleetEntry> entries)
  {
    Vector<ProdigySignedFleetEntry> list;
    for (const ProdigySignedFleetEntry& entry : entries) list.push_back(entry);
    String failure = {};
    return releases->publish(list, failure);
  }
  void hold(const String& blob)
  {
    String sha256 = {};
    prodigyComputeSHA256Hex(blob, sha256);
    images[text(sha256)] = blob;
  }
  void wrote(uint8_t toTag, uint64_t behind, uint64_t oldestMs = 0)
  {
    for (uint32_t group = 0; group < shardGroups; ++group)
    {
      ProdigyFleetReportedProgress& report = written[(group << 8) | toTag];
      report.progress.state = ProdigyCousinStreamState::streaming;
      report.progress.bytesBehind = behind;
      report.progress.oldestWaitingMs = oldestMs;
      report.reportedAtMs = nowMs();
    }
  }
};

struct World {
  Operator mothership;
  int64_t nowMs = 1'000'000;
  std::map<uint8_t, std::unique_ptr<Cluster>> clusters;
  std::map<std::pair<uint8_t, uint8_t>, bool> cut;
  std::deque<std::function<void(void)>> events;
  uint32_t largestFrame = 0;
  uint32_t protocolErrors = 0;

  explicit World(uint8_t count)
  {
    for (uint8_t tag = 1; tag <= count; ++tag) mothership.add(tag);
    for (uint8_t tag = 1; tag <= count; ++tag) clusters[tag] = std::make_unique<Cluster>(*this, tag);
    for (auto& [tag, cluster] : clusters) cluster->newMaster();
    for (auto& [tag, cluster] : clusters) connect(tag);
  }

  Cluster& operator[](uint8_t tag) { return *clusters.at(tag); }

  bool joined(uint8_t left, uint8_t right) const
  {
    return left != right && clusters.contains(left) && clusters.contains(right) && !cut.contains({std::min(left, right), std::max(left, right)});
  }

  void join(uint8_t left, uint8_t right)
  {
    cut.erase({std::min(left, right), std::max(left, right)});
    (*this)[left].releases->fleetPeerUp(right);
    (*this)[right].releases->fleetPeerUp(left);
  }

  void part(uint8_t left, uint8_t right)
  {
    cut[{std::min(left, right), std::max(left, right)}] = true;
    (*this)[left].releases->fleetPeerDown(right);
    (*this)[right].releases->fleetPeerDown(left);
  }

  void isolate(uint8_t tag)
  {
    for (auto& [other, _] : clusters)
      if (other != tag && joined(tag, other)) part(tag, other);
  }

  void connect(uint8_t tag)
  {
    for (auto& [other, _] : clusters)
      if (other != tag) join(tag, other);
  }

  void join(uint8_t tag)
  {
    mothership.add(tag);
    clusters[tag] = std::make_unique<Cluster>(*this, tag);
    clusters[tag]->newMaster();
    for (auto& [other, cluster] : clusters) cluster->releases->fleetChanged();
    connect(tag);
  }

  void drain(void)
  {
    while (!events.empty())
    {
      auto event = std::move(events.front());
      events.pop_front();
      event();
    }
  }

  void run(int64_t seconds, const std::function<void(void)>& each = {})
  {
    for (int64_t second = 0; second < seconds; ++second)
    {
      for (auto& [tag, cluster] : clusters) cluster->releases->fleetTick(nowMs);
      drain();
      nowMs += 1'000;
      if (each) each();
    }
  }

  // Seconds until it is so, or -1.
  int64_t until(int64_t seconds, const std::function<bool(void)>& so)
  {
    for (int64_t second = 0; second < seconds; ++second)
    {
      if (so()) return second;
      run(1);
    }
    return so() ? seconds : -1;
  }
};

Cluster::Cluster(World& owner, uint8_t local) : world(owner), tag(local) {}
const ProdigyFleetRoster *Cluster::fleetRoster(void) const { return inFleet && master ? &world.mothership.roster : nullptr; }
bool Cluster::fleetPeerConnected(uint8_t peer) const { return world.joined(tag, peer); }
int64_t Cluster::nowMs(void) { return world.nowMs; }

bool Cluster::fleetIdentity(uint128_t& uuid, std::array<uint8_t, 32>& key)
{
  uuid = world.mothership.roster.fleetUUID;
  key = world.mothership.publicKey;
  return inFleet;
}

bool Cluster::sendFleetBody(uint8_t peer, ProdigyFleetTopic topic, const String& body)
{
  if (!world.joined(tag, peer)) return false;
  world.largestFrame = std::max(world.largestFrame, uint32_t(body.size()));
  world.events.push_back([&world = world, from = tag, peer, topic, body] {
    if (!world.joined(from, peer)) return;
    if (!world[peer].releases->fleetMessage(from, topic, body)) ++world.protocolErrors;
  });
  return true;
}

void Cluster::readImage(const String& sha256, uint64_t offset, uint64_t bytes, std::function<void(bool, String&&)> completion)
{
  world.events.push_back([this, name = text(sha256), offset, bytes, completion] {
    String part = {};
    auto it = images.find(name);
    const bool ok = it != images.end() && offset + bytes <= it->second.size();
    if (ok) part.append(it->second.data() + offset, bytes);
    completion(ok, std::move(part));
  });
}

void Cluster::keepImage(const String& sha256, String&& blob, std::function<void(bool, const String&)> completion)
{
  auto held = std::make_shared<String>(std::move(blob));
  world.events.push_back([this, name = text(sha256), held, completion] {
    String actual = {};
    prodigyComputeSHA256Hex(*held, actual);
    const bool ok = text(actual) == name;
    if (ok) images[name] = *held;
    completion(ok, ok ? String() : String("wrong digest"_ctv));
  });
}

void Cluster::request(MothershipTopic topic, Vector<String>&& arguments)
{
  if (silent) return;
  auto held = std::make_shared<Vector<String>>(std::move(arguments));
  world.events.push_back([this, topic, held] {
    const String& body = (*held)[0];
    auto answer = [&](auto& response) {
      String bytes = {};
      BitseryEngine::serialize(bytes, response);
      releases->reply(topic, bytes);
    };
    if (topic == MothershipTopic::reserveApplicationID)
    {
      ApplicationIDReserveRequest request = {};
      ApplicationIDReserveResponse response = {};
      response.success = BitseryEngine::deserializeSafe(body, request) && request.applicationName.equals("Store"_ctv);
      response.applicationID = request.requestedApplicationID;
      answer(response);
    }
    else if (topic == MothershipTopic::upsertApiCredentialSet)
    {
      ApiCredentialSetUpsertRequest request = {};
      ApiCredentialSetUpsertResponse response = {};
      response.success = BitseryEngine::deserializeSafe(body, request) && !credentialsRefused;
      if (!response.success) response.failure.assign("not now"_ctv);
      else
      {
        ++credentialUpdates;
        credentialSet.applicationID = request.applicationID;
        for (const String& name : request.removeCredentialNames)
          for (uint32_t index = 0; index < credentialSet.credentials.size(); ++index)
            if (credentialSet.credentials[index].name.equals(name))
            {
              credentialSet.credentials.erase(credentialSet.credentials.begin() + index);
              break;
            }
        for (const ApiCredential& credential : request.upsertCredentials)
        {
          bool replaced = false;
          for (ApiCredential& existing : credentialSet.credentials)
            if (existing.name.equals(credential.name)) { existing = credential; replaced = true; }
          if (!replaced) credentialSet.credentials.push_back(credential);
        }
      }
      answer(response);
    }
    else if (topic == MothershipTopic::upsertTlsVaultFactory)
    {
      TlsVaultFactoryUpsertResponse response = {};
      response.success = true;
      ++authorityUpdates;
      answer(response);
    }
    else if (topic == MothershipTopic::measureApplication) releases->measured(3, 1, fits, {});
    else if (topic == MothershipTopic::reserveDeploymentVersionID)
    {
      DeploymentVersionReserveRequest request = {};
      DeploymentVersionReserveResponse response = {};
      response.success = BitseryEngine::deserializeSafe(body, request);
      if (!reservedPlan.equals(request.planSHA256) || !reservedImage.equals(request.artifactSHA256)) ++versions;
      reservedPlan.assign(request.planSHA256);
      reservedImage.assign(request.artifactSHA256);
      response.versionID = versions;
      answer(response);
    }
    else if (topic == MothershipTopic::spinApplication)
    {
      DeploymentPlan plan = {};
      String sha256 = {};
      if (!BitseryEngine::deserializeSafe(body, plan) || !prodigyComputeSHA256Hex((*held)[1], sha256))
      {
        releases->admitted(SpinApplicationResponseCode::invalidPlan, "unreadable"_ctv);
        return;
      }
      for (const Deployment& deployment : deployments)
        if (deployment.id == plan.config.deploymentID())
        {
          releases->admitted(SpinApplicationResponseCode::invalidPlan, String(prodigyDeploymentIDAlreadyExistsFailure));
          return;
        }
      ++admissions;
      deployments.push_back(Deployment {plan.config.deploymentID(), world.nowMs, sha256, breaks, hangs});
      releases->admitted(SpinApplicationResponseCode::okay, {});
    }
  });
}
