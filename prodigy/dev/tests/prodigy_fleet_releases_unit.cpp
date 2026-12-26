// How a release reaches the clusters of a fleet, with whole clusters simulated:
// several ProdigyFleetReleases talk over links that the test cuts and joins,
// each to a stand-in for its Brain. Nothing here is Mothership once an entry is
// published to one cluster.

#include <prodigy/brain/fleet.releases.h>
#include <cstdio>
#include <deque>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

static constexpr uint16_t app = 40;

struct Mothership {
  ProdigyFleetRoster roster;
  std::array<uint8_t, 32> signingKey = {}, publicKey = {};

  Mothership()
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
  bool room = true;
  bool silent = false; // loses every request
  bool breaks = false; // releases fail here
  bool hangs = false;  // releases never finish here
  bool credentialsRefused = false;
  uint32_t shardGroups = 0;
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
  Running running(uint16_t) override { return Running {!deployments.empty(), shardGroups}; }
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
    ++stops;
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
  void wrote(uint8_t toTag, uint64_t behind)
  {
    for (uint32_t group = 0; group < shardGroups; ++group)
    {
      ProdigyFleetReportedProgress& report = written[(group << 8) | toTag];
      report.progress.state = ProdigyCousinStreamState::streaming;
      report.progress.bytesBehind = behind;
      report.reportedAtMs = nowMs();
    }
  }
};

struct World {
  Mothership mothership;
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
    else if (topic == MothershipTopic::measureApplication) releases->measured(3, 1, room ? 9 : 2, {});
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

static void spreads(void)
{
  World world(3);
  const String blob = image('a');
  world[1].hold(blob);
  expect(world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))}), "a_cluster_takes_a_signed_release");
  bool together = false;
  const int64_t took = world.until(300, [&] {
    int rolling = 0;
    for (auto& [tag, cluster] : world.clusters) rolling += cluster->is(ProdigyFleetReleaseState::rolling);
    together = together || rolling > 1;
    return world[1].healthy(10) && world[2].healthy(10) && world[3].healthy(10);
  });
  expect(took > 0, "a_release_given_to_one_cluster_reaches_all");
  expect(!together, "one_cluster_rolls_out_at_a_time");
  expect(world[1].deployments[0].startedMs < world[2].deployments[0].startedMs && world[2].deployments[0].startedMs < world[3].deployments[0].startedMs,
         "clusters_go_in_order");
  expect(world.largestFrame <= ProdigyFleetArtifactChunk::maximumBytes + 256, "an_image_travels_in_small_pieces");
  expect(world.protocolErrors == 0 && world[1].admissions == 1 && world[2].admissions == 1 && world[3].admissions == 1, "each_cluster_admits_it_once");
  const uint32_t changes = world[2].changes;
  world.run(120);
  expect(world[2].changes == changes, "a_finished_release_writes_nothing_more");

  world.join(7);
  expect(world.until(300, [&] { return world[7].healthy(10); }) > 0, "a_cluster_that_joins_gets_what_runs_everywhere");
  expect(world[1].admissions == 1, "a_cluster_that_joins_changes_nothing_for_the_others");
}

static void ordered(void)
{
  World world(3);
  const String blob = image('b', 1000);
  ProdigyFleetRelease wanted = release(blob, {}, 10);
  for (uint8_t tag : {3, 1, 2}) wanted.order.push_back(tag);
  world[2].hold(blob);
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, wanted)});
  world.until(300, [&] { return world[1].healthy(10) && world[2].healthy(10) && world[3].healthy(10); });
  expect(world[3].deployments.size() == 1 && world[1].deployments.size() == 1 && world[2].deployments.size() == 1 &&
         world[3].deployments[0].startedMs < world[1].deployments[0].startedMs &&
         world[1].deployments[0].startedMs < world[2].deployments[0].startedMs, "the_signed_order_decides_who_goes_first");
}

static void stops(void)
{
  World world(3);
  const String blob = image('c', 1000), good = image('d', 1000);
  world[2].breaks = true;
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  expect(world.until(300, [&] { return world[2].is(ProdigyFleetReleaseState::unhealthy); }) > 0, "a_failed_rollout_is_reported");
  world.run(3 * 3600);
  expect(world[3].admissions == 0 && world[3].is(ProdigyFleetReleaseState::waiting) && world[1].healthy(10), "an_unhealthy_release_goes_no_further");
  // Its word outlives its link, and reaches a new master through the others.
  world.isolate(2);
  world.run(3600);
  expect(world[3].admissions == 0, "an_unhealthy_release_stays_stopped_when_that_cluster_is_lost");
  world.connect(2);
  world[2].breaks = false;
  world[3].hold(good);
  world[3].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 11, release(good, {}, 11))});
  expect(world.until(600, [&] { return world[1].healthy(11) && world[2].healthy(11) && world[3].healthy(11); }) > 0, "a_newer_release_takes_over_from_a_failed_one");
}

static void awayAndBack(void)
{
  World world(3);
  const String first = image('e'), second = image('f');
  world[1].hold(first);
  world.isolate(2);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(first, {}, 10))});
  expect(world.until(300, [&] { return world[1].healthy(10) && world[3].healthy(10); }) > 60, "a_lost_cluster_holds_up_nobody");
  world[3].hold(second);
  world[3].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 12, release(second, {}, 12))});
  expect(world.until(300, [&] { return world[1].healthy(12) && world[3].healthy(12); }) >= 0, "another_release_goes_on_without_it");
  // Only the last cluster that has it can be reached, and that one is cut off
  // half way through the image.
  world.join(2, 3);
  world.run(1);
  world.part(2, 3);
  world.run(5);
  expect(world[2].admissions == 0, "half_an_image_starts_nothing");
  world.join(2, 1);
  expect(world.until(300, [&] { return world[2].healthy(12); }) > 0 && world[2].admissions == 1, "a_cluster_that_returns_goes_straight_to_the_current_release");
}

static void relays(void)
{
  World world(3);
  const String blob = image('g', 1000);
  world.part(1, 3);
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  expect(world.until(300, [&] { return world[3].healthy(10); }) > 0, "a_release_passes_through_a_cluster_in_between");
}

static void refusals(void)
{
  World world(3);
  const String blob = image('h', 1000);
  world[1].room = false;
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  expect(world.until(120, [&] { return world[2].healthy(10) && world[3].healthy(10); }) > 0, "a_cluster_without_room_holds_up_nobody");
  expect(world[1].is(ProdigyFleetReleaseState::refused) && world[1].row().detail.size() > 0, "a_cluster_without_room_says_so");
  world[1].room = true;
  expect(world.until(1200, [&] { return world[1].healthy(10); }) >= 0, "a_cluster_starts_by_itself_once_it_has_room");

  // Within reach, and yet never done.
  World slow(3);
  slow[1].hangs = true;
  slow[1].hold(blob);
  slow[1].publish({slow.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  slow.run(20 * 60);
  expect(slow[2].admissions == 0, "a_slow_rollout_is_waited_for");
  const int64_t took = slow.until(2 * 3600, [&] { return slow[2].healthy(10) && slow[3].healthy(10); });
  expect(took > 0 && took < 1200, "a_rollout_that_never_ends_holds_up_nobody_for_ever");

  World mute(2);
  mute[1].silent = true;
  mute[1].hold(blob);
  mute[1].publish({mute.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  mute.run(700);
  mute[1].silent = false;
  expect(mute.until(3600, [&] { return mute[1].healthy(10) && mute[2].healthy(10); }) >= 0, "a_lost_answer_is_asked_again");
}

static void masters(void)
{
  World world(2);
  const String blob = image('i', 1000);
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  world.until(60, [&] { return world[1].is(ProdigyFleetReleaseState::rolling); });
  world[1].newMaster();
  world.connect(1);
  expect(world.until(300, [&] { return world[1].healthy(10) && world[2].healthy(10); }) > 0 && world[1].admissions == 1, "a_new_master_goes_on_where_the_last_one_stopped");
  // The new master never heard of the deployment the last one admitted.
  World lost(2);
  lost[1].hold(blob);
  lost[1].publish({lost.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  lost.until(60, [&] { return lost[1].is(ProdigyFleetReleaseState::rolling); });
  lost[1].deployments.clear();
  lost[1].newMaster();
  lost.connect(1);
  expect(lost.until(300, [&] { return lost[1].healthy(10) && lost[2].healthy(10); }) > 0 && lost[1].admissions == 2, "a_deployment_lost_with_its_master_is_admitted_again");
}

static ApiCredential credential(const char *name, uint64_t generation, const char *material)
{
  ApiCredential value = {};
  value.name.assign(name);
  value.provider.assign("p"_ctv);
  value.generation = generation;
  value.material.assign(material);
  return value;
}

static void secrets(void)
{
  World world(3);
  const String blob = image('j', 1000);
  ProdigyFleetRelease wanted = release(blob, {1, 2}, 12);
  wanted.credentialsGeneration = 10;
  wanted.authorityGeneration = 11;
  ProdigyFleetCredentials set = {};
  set.credentials.push_back(credential("mail", 10, "one"));
  set.credentials.push_back(credential("old", 10, "x"));
  ProdigyFleetAuthority authority = {};
  authority.scheme = 1;
  const ProdigySignedFleetEntry sealedRelease = world.mothership.sign(ProdigyFleetEntryKind::release, 12, wanted);
  world[1].hold(blob);
  expect(!world[3].publish({world.mothership.sign(ProdigyFleetEntryKind::credentials, 10, set)}), "credentials_need_a_release_that_belongs_there");
  world[1].publish({sealedRelease});
  world.run(60);
  expect(world[1].admissions == 0 && world[1].is(ProdigyFleetReleaseState::waiting), "a_release_waits_for_the_credentials_it_was_written_with");
  expect(world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::credentials, 10, set),
                           world.mothership.sign(ProdigyFleetEntryKind::authority, 11, authority)}), "a_cluster_takes_credentials_and_an_authority");
  expect(world.until(300, [&] { return world[1].healthy(12) && world[2].healthy(12); }) > 0, "a_release_starts_once_they_are_there");
  expect(world[2].credentialSet.credentials.size() == 2 && world[2].authorityUpdates == 1 &&
         world[2].credentialSet.credentials[0].material.equals("one"_ctv), "clusters_of_the_scope_have_the_same_credentials");
  expect(world[3].credentialUpdates == 0 && world[3].releases->catalogue.entries.size() == 1, "other_clusters_never_see_them");

  world.isolate(2);
  set.credentials.clear();
  set.credentials.push_back(credential("mail", 20, "two"));
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::credentials, 20, set)});
  world.run(5);
  expect(world[1].credentialSet.credentials.size() == 1 && world[1].credentialSet.credentials[0].generation == 20 && world[1].admissions == 1,
         "a_rotation_waits_for_no_missing_cluster_and_restarts_nothing");
  expect(world[2].credentialSet.credentials[0].generation == 10, "a_missing_cluster_keeps_the_generation_it_has");
  world.connect(2);
  world.run(5);
  expect(world[2].credentialSet.credentials.size() == 1 && world[2].credentialSet.credentials[0].generation == 20 && world[2].row().credentialsGeneration == 20,
         "a_cluster_that_returns_takes_the_rotation_by_itself");
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::credentials, 15, set)});
  expect(world[1].releases->catalogue.generation(ProdigyFleetEntryKind::credentials, app) == 20, "an_older_rotation_never_returns");

  // An authority is used for new certificates only where every cluster has it.
  world.isolate(2);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::authority, 30, authority)});
  world.run(3);
  expect(!world[1].releases->authorityReachedPeers(app), "a_new_authority_first_reaches_the_other_clusters");
  world.run(120);
  expect(world[1].releases->authorityReachedPeers(app), "a_lost_cluster_does_not_hold_up_a_new_authority");
  world.connect(2);
  world.run(3);
  expect(world[1].releases->authorityReachedPeers(app) && world[2].authorityUpdates == 2, "a_cluster_that_returns_takes_the_authority");
}

static void forgeries(void)
{
  World world(2);
  Mothership other;
  const String blob = image('k', 1000);
  expect(!world[1].publish({other.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))}), "only_this_fleets_mothership_signs_releases");
  ProdigySignedFleetEntry bent = world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10));
  bent.bytes[bent.bytes.size() - 1] ^= 1;
  expect(!world[1].publish({bent}), "a_changed_release_is_refused");
  ProdigyFleetRelease versioned = release(blob, {}, 10);
  versioned.plan.config.versionID = 4;
  expect(!world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, versioned)}), "a_release_names_no_version_id");
  expect(!world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10), app + 1)}), "a_release_is_of_the_application_it_names");
  expect(world[1].releases->catalogue.entries.empty(), "a_refused_entry_leaves_nothing");
}

static void scopes(void)
{
  World world(3);
  const String blob = image('l', 1000);
  for (uint8_t tag = 1; tag <= 3; ++tag) world[tag].shardGroups = 2;
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {1}, 10, true))});
  world.until(120, [&] { return world[1].healthy(10); });
  world.run(60);
  expect(world[2].admissions == 0 && world[3].admissions == 0, "a_named_scope_runs_nowhere_else");

  // Move it from 1 to 2, which has nothing yet. The only copy must survive.
  ProdigyFleetRelease moved = release(blob, {2}, 20, true);
  moved.leaving.push_back(1);
  world[2].room = false;
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 20, moved)});
  const DeploymentPlan before = release(blob, {1}, 10, true).plan;
  const DeploymentFleet shared = world[2].releases->current(before);
  expect(shared.valid() && shared.replicatesWith(1) && shared.replicatesWith(2) && !shared.includes(3), "a_leaving_cluster_replicates_with_the_new_scope");
  world.run(3 * 3600);
  expect(world[1].stops == 0 && world[1].servesClients && world[1].is(ProdigyFleetReleaseState::leaving), "the_old_cluster_serves_until_the_new_one_runs");
  world[2].room = true;
  expect(world.until(1200, [&] { return world[2].healthy(20) && !world[1].servesClients; }) >= 0, "then_it_turns_clients_away");
  world[1].wrote(2, 500);
  world.run(3600, [&] { world[1].wrote(2, 500); });
  expect(world[1].stops == 0, "it_keeps_data_that_the_new_one_lacks");
  // The new cluster is lost before it has everything.
  world.isolate(2);
  world.run(120);
  expect(world[1].stops == 0 && world[1].servesClients, "it_serves_again_when_the_new_cluster_is_lost");
  world.connect(2);
  world.run(2, [&] { world[1].wrote(2, 0); });
  expect(world[1].stops == 0 && !world[1].servesClients, "an_old_report_does_not_cover_the_last_writes");
  world.run(15, [&] { world[1].wrote(2, 0); });
  expect(world[1].stops == 1 && !world[1].releases->progress.contains(app), "it_stops_once_the_new_one_has_all_writes");
  expect(world[2].healthy(20) && world[2].stops == 0, "the_new_cluster_runs_on");

  // Widening changes nothing where it runs.
  const uint32_t admissions = world[2].admissions;
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 30, release(blob, {2, 3}, 20, true))});
  expect(world.until(300, [&] { return world[2].healthy(30) && world[3].healthy(30); }) > 0 && world[2].admissions == admissions,
         "adding_a_cluster_restarts_nothing_in_the_others");

  // Data that is copied nowhere stays, unless Mothership says otherwise.
  ProdigyFleetRelease alone = release(blob, {3}, 40, true);
  alone.plan.fleet.replicate = false;
  alone.leaving.push_back(2);
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 40, alone)});
  world.run(3600);
  expect(world[2].stops == 0 && world[2].is(ProdigyFleetReleaseState::leaving), "data_that_no_other_cluster_has_is_kept");
  alone.contentGeneration = 40;
  alone.discardsData = true;
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 41, alone)});
  world.run(60);
  expect(world[2].stops == 1 && world[3].stops == 0, "data_goes_when_that_was_asked_for");

  ProdigyFleetRelease gone = {};
  gone.applicationName.assign("Store"_ctv);
  gone.withdrawn = true;
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 50, gone)});
  world.run(10);
  expect(world[3].stops == 1 && world[3].releases->progress.empty(), "a_withdrawn_application_stops_everywhere");
}

static void plansAlone(void)
{
  World world(1);
  DeploymentPlan plan = release(image('n', 10), {1, 5}, 10, true).plan;
  expect(world[1].releases->current(plan) == plan.fleet, "a_plan_speaks_for_itself_until_the_fleet_has_a_release");
}

static void reports(void)
{
  World world(3);
  const String blob = image('m', 1000);
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  world.until(300, [&] { return world[3].healthy(10); });
  world.run(2);
  world.isolate(3);
  ProdigyFleetPull request = {};
  ProdigyFleetPullReply reply = {};
  world[2].releases->pull(request, reply);
  uint32_t healthy = 0, reachable = 0;
  for (const ProdigyFleetClusterReleases& cluster : reply.clusters)
  {
    reachable += cluster.reachable;
    for (const ProdigyFleetReleaseProgress& row : cluster.applications) healthy += row.state == ProdigyFleetReleaseState::healthy;
  }
  expect(reply.success && reply.clusters.size() == 3 && reply.clusters[0].tag == 2 && healthy == 3 && reachable == 2, "any_cluster_reports_for_all_of_them");
  expect(world[1].releases->owns(app) && !world[1].releases->owns(app + 1), "the_fleet_owns_what_it_deploys");

  // Another Brain of the cluster holds the same.
  Cluster follower(world, 1);
  follower.master = false;
  follower.releases = std::make_unique<ProdigyFleetReleases>(follower, follower);
  expect(follower.releases->mergeFromBrain(world[1].storedEntries, &world[1].storedRows) &&
         follower.releases->progress == world[1].releases->progress && follower.releases->catalogue.entries.size() == 1, "every_brain_holds_the_catalogue");
  expect(!follower.releases->mergeFromBrain(world[1].storedEntries, &world[1].storedRows), "the_same_again_changes_nothing");
}

int main(void)
{
  spreads();
  ordered();
  stops();
  awayAndBack();
  relays();
  refusals();
  masters();
  secrets();
  forgeries();
  scopes();
  plansAlone();
  reports();
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_releases_unit: all passed" : "prodigy_fleet_releases_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
