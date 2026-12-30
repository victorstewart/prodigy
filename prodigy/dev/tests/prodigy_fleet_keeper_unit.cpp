// The Brains of one cluster keep the fleet's catalogue between them, each on
// its own disk.

#include "prodigy_fleet_world.h"

#include <filesystem>
#include <fstream>

#include <prodigy/brain/fleet.releases.keeper.h>

struct Brains;

struct Brain final : public ProdigyFleetReleasesHost, public ProdigyFleetLinks, public ProdigyFleetReleaseKeeperHost {
  Brains& cluster;
  uint128_t uuid;
  std::string directory;
  bool up = false;
  bool workerBusy = false;
  bool inFleet = true;
  std::shared_ptr<ProdigyFleetReleaseStore> store;
  std::unique_ptr<ProdigyFleetReleases> releases;
  std::unique_ptr<ProdigyFleetReleaseKeeper> keeper;
  std::map<std::string, String> deployed; // digest to path
  bool onlyHere = false; // no other Brain has the deployment's copy

  Brain(Brains& owner, uint128_t id, const std::string& path) : cluster(owner), uuid(id), directory(path) {}

  void start(void)
  {
    store = std::make_shared<ProdigyFleetReleaseStore>(String((directory + "/fleet").c_str()), String((directory + "/images").c_str()));
    releases = std::make_unique<ProdigyFleetReleases>(*this, *this);
    keeper = std::make_unique<ProdigyFleetReleaseKeeper>(*this, *releases, store);
    ProdigyFleetReleaseStore::Contents contents = {};
    String failure = {};
    if (!store->load(contents, &failure)) expect(false, failure.c_str());
    keeper->start(std::move(contents), inFleet);
    releases->fleetChanged();
    up = true;
  }

  void fleet(bool member)
  {
    inFleet = member;
    releases->fleetChanged();
    keeper->fleetChanged(member);
  }

  bool holds(ProdigyFleetEntryKind kind, uint64_t generation) const { return releases->catalogue.generation(kind, app) == generation; }

  // ProdigyFleetReleasesHost and ProdigyFleetReleaseKeeperHost.
  int64_t nowMs(void) override;
  bool fleetIdentity(uint128_t& fleetUUID, std::array<uint8_t, 32>& key) override;
  void request(MothershipTopic, Vector<String>&&) override {}
  void changed(void) override { keeper->changed(); }
  Outcome outcome(uint64_t, String&) override { return Outcome::unknown; }
  Running running(uint16_t) override { return {}; }
  bool knowsWhatRuns(uint16_t) override { return true; }
  const ApplicationApiCredentialSet *credentials(uint16_t) override { return nullptr; }
  bool holdsImage(const String& sha256, uint64_t bytes) override { return keeper->holdsImage(sha256, bytes); }
  void readImage(const String&, uint64_t, uint64_t, std::function<void(bool, String&&)>) override {}
  void keepImage(const String&, String&&, std::function<void(bool, const String&)>) override {}
  void keepOnlyImages(const Vector<String>& sha256) override { keeper->keepOnlyImages(sha256); }
  void serveClients(uint16_t, bool) override {}
  void stopApplication(uint16_t) override {}

  bool master(void) override;
  void brains(std::vector<ProdigyFleetReleaseKeeperHost::Brain>& others) override;
  void sendCatalogue(uint128_t to, const String& body) override;
  bool work(uint64_t, std::function<void(void)> job, std::function<void(bool)> completion) override;
  bool deployedImage(const String& sha256, uint64_t, String& path) override
  {
    auto it = deployed.find(Cluster::text(sha256));
    if (it == deployed.end()) return false;
    path.assign(it->second);
    return true;
  }
  bool deployedImageOutlivesMaster(const String& sha256, uint64_t) override { return onlyHere == false && deployed.contains(Cluster::text(sha256)); }

  // ProdigyFleetLinks: the cluster is alone in the fleet.
  const ProdigyFleetRoster *fleetRoster(void) const override;
  uint8_t fleetTag(void) const override;
  bool fleetPeerConnected(uint8_t) const override { return false; }
  bool fleetPeersTried(void) const override { return true; }
  bool sendFleetBody(uint8_t, ProdigyFleetTopic, const String&) override { return false; }
  bool fleetMachineReaches(uint128_t, uint8_t) const override { return false; }
  const ProdigyFleetReportedProgress *fleetProgress(uint16_t, uint32_t, uint8_t, uint8_t) const override { return nullptr; }
  void useFleetTopic(ProdigyFleetTopic, ProdigyFleetLinkUser *) override {}
};

struct Brains {
  Operator mothership;
  int64_t nowMs = 1'000'000;
  uint128_t leader = 1;
  uint32_t largestFrame = 0;
  bool lossy = false; // every frame between Brains is lost
  uint32_t *counted = nullptr;
  std::filesystem::path root;
  std::map<uint128_t, std::unique_ptr<Brain>> all;
  std::deque<std::function<void(void)>> events;

  explicit Brains(uint32_t count)
  {
    mothership.add(1);
    char name[] = "/tmp/prodigy-fleet-keeper-XXXXXX";
    root = ::mkdtemp(name);
    for (uint32_t index = 1; index <= count; ++index)
      all[index] = std::make_unique<Brain>(*this, index, (root / std::to_string(index)).string());
    for (uint32_t index = 1; index <= count; ++index) start(index);
    run(2);
  }

  ~Brains() { std::filesystem::remove_all(root); }

  Brain& operator[](uint32_t index) { return *all.at(index); }

  void start(uint128_t uuid)
  {
    all.at(uuid)->start();
    for (auto& [other, brain] : all)
      if (other != uuid && brain->up)
      {
        brain->keeper->brainReady(uuid);
        all.at(uuid)->keeper->brainReady(other);
      }
  }

  void stop(uint128_t uuid)
  {
    all.at(uuid)->up = false;
    for (auto& [other, brain] : all)
      if (other != uuid && brain->up) brain->keeper->brainGone(uuid);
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

  void run(int64_t seconds)
  {
    drain();
    for (int64_t second = 0; second < seconds; ++second)
    {
      nowMs += 1'000;
      for (auto& [_, brain] : all)
        if (brain->up) brain->keeper->tick();
      drain();
    }
  }

  // 1 confirmed, 0 refused, -1 no answer.
  int publish(std::initializer_list<ProdigySignedFleetEntry> entries, int64_t seconds = 0)
  {
    Vector<ProdigySignedFleetEntry> list;
    for (const ProdigySignedFleetEntry& entry : entries) list.push_back(entry);
    String failure = {};
    if (!all.at(leader)->releases->publish(list, failure)) return 0;
    auto answer = std::make_shared<int>(-1);
    all.at(leader)->keeper->confirm([answer](bool confirmed) { *answer = confirmed; });
    run(seconds);
    return *answer;
  }

  ProdigySignedFleetEntry secrets(uint64_t generation, const char *material)
  {
    ProdigyFleetCredentials credentials = {};
    ApiCredential credential = {};
    credential.name.assign("key"_ctv);
    credential.material.assign(material);
    credential.generation = generation;
    credentials.credentials.push_back(credential);
    return mothership.sign(ProdigyFleetEntryKind::credentials, generation, credentials);
  }
};

int64_t Brain::nowMs(void) { return cluster.nowMs; }
bool Brain::master(void) { return cluster.leader == uuid; }
uint8_t Brain::fleetTag(void) const { return inFleet && cluster.leader == uuid ? 1 : 0; }
const ProdigyFleetRoster *Brain::fleetRoster(void) const { return inFleet && cluster.leader == uuid ? &cluster.mothership.roster : nullptr; }

bool Brain::fleetIdentity(uint128_t& fleetUUID, std::array<uint8_t, 32>& key)
{
  fleetUUID = cluster.mothership.roster.fleetUUID;
  key = cluster.mothership.publicKey;
  return inFleet;
}

void Brain::brains(std::vector<ProdigyFleetReleaseKeeperHost::Brain>& others)
{
  others.clear();
  for (auto& [other, brain] : cluster.all)
    if (other != uuid) others.push_back({other, brain->up});
}

void Brain::sendCatalogue(uint128_t to, const String& body)
{
  cluster.largestFrame = std::max(cluster.largestFrame, uint32_t(body.size()));
  if (cluster.counted != nullptr) ++*cluster.counted;
  if (cluster.lossy) return;
  cluster.events.push_back([&cluster = cluster, from = uuid, to, body] {
    if (!cluster.all.at(from)->up || !cluster.all.at(to)->up) return;
    if (!cluster.all.at(to)->keeper->receive(from, body)) expect(false, "a_brain_reads_what_another_sends");
  });
}

bool Brain::work(uint64_t, std::function<void(void)> job, std::function<void(bool)> completion)
{
  if (workerBusy) return false;
  cluster.events.push_back([job = std::move(job), completion = std::move(completion)] {
    job();
    completion(true);
  });
  return true;
}

static uint32_t files(const std::string& directory)
{
  uint32_t count = 0;
  if (std::filesystem::exists(directory))
    for (const auto& _ : std::filesystem::directory_iterator(directory)) (void)_, ++count;
  return count;
}

static ProdigyFleetReleaseProgress progress(uint64_t generation)
{
  ProdigyFleetReleaseProgress row = {};
  row.applicationID = app;
  row.generation = row.runningGeneration = generation;
  row.state = ProdigyFleetReleaseState::healthy;
  return row;
}

static void sharesAndRemembers(void)
{
  Brains brains(3);
  const String blob = image('a', 100);
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10)), brains.secrets(10, "one")}) == 1,
         "a_publish_is_confirmed_once_a_majority_holds_it");
  bool all = true;
  for (uint32_t index = 1; index <= 3; ++index)
    all = all && brains[index].holds(ProdigyFleetEntryKind::release, 10) && brains[index].holds(ProdigyFleetEntryKind::credentials, 10);
  expect(all, "every_brain_holds_it");
  brains[1].releases->progress[app] = progress(10);
  brains[1].keeper->changed();
  brains.run(1);
  expect(brains[3].releases->row(app).runningGeneration == 10, "every_brain_knows_how_far_its_cluster_is");

  struct stat metadata = {};
  expect(::stat((brains[2].directory + "/fleet").c_str(), &metadata) == 0 && (metadata.st_mode & 0777) == 0700, "its_directory_is_private");
  expect(files(brains[2].directory + "/fleet") == 3, "each_entry_is_one_file");
  bool restricted = true;
  for (const auto& entry : std::filesystem::directory_iterator(brains[2].directory + "/fleet"))
    restricted = restricted && ::stat(entry.path().c_str(), &metadata) == 0 && (metadata.st_mode & 0777) == 0600;
  expect(restricted, "its_files_are_private");

  for (uint32_t index = 1; index <= 3; ++index) brains.stop(index);
  brains.leader = 2;
  brains[2].start();
  expect(brains[2].holds(ProdigyFleetEntryKind::release, 10) && brains[2].holds(ProdigyFleetEntryKind::credentials, 10) &&
         brains[2].releases->row(app).runningGeneration == 10, "it_survives_a_restart_of_every_brain");
  brains.run(1);
  expect(files(brains[2].directory + "/fleet") == 3, "a_restart_changes_nothing_on_disk");
}

static void majority(void)
{
  Brains brains(3);
  const String blob = image('b', 100);
  brains.stop(3);
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))}) == 1, "one_lost_brain_of_three_holds_up_nothing");
  brains.stop(2);
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 11, release(blob, {}, 11))}) == -1, "a_publish_waits_for_a_majority");
  brains.run(31);
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 12, release(blob, {}, 12))}, 31) == 0, "a_publish_without_a_majority_is_refused");
  brains.start(2);
  brains.start(3);
  brains.run(1);
  expect(brains[2].holds(ProdigyFleetEntryKind::release, 12) && brains[3].holds(ProdigyFleetEntryKind::release, 12), "a_brain_that_returns_catches_up");
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 12, release(blob, {}, 12))}) == 1, "a_repeated_publish_is_confirmed");
}

static void anyBrainMayBeAhead(void)
{
  Brains brains(3);
  const String blob = image('c', 100);
  brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  brains.stop(3);
  brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 11, release(blob, {}, 11)), brains.secrets(11, "one")});
  brains.stop(1);
  brains.stop(2);
  brains.leader = 3;
  brains.start(3);
  brains.run(1);
  expect(brains[3].holds(ProdigyFleetEntryKind::release, 10), "a_brain_that_missed_a_release_may_lead");
  brains.start(2);
  brains.run(1);
  expect(brains[3].holds(ProdigyFleetEntryKind::release, 11) && brains[3].holds(ProdigyFleetEntryKind::credentials, 11), "the_master_takes_what_another_brain_has");
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 11, release(blob, {}, 11))}) == 1, "a_new_master_confirms_what_all_hold");
}

static void images(void)
{
  Brains brains(3);
  const String blob = image('d'); // several parts
  const ProdigyFleetRelease wanted = release(blob, {}, 10);
  String copy = blob;
  bool kept = false;
  brains[1].keeper->keepImage(wanted.artifactSHA256, std::move(copy), [&](bool ok, const String&) { kept = ok; });
  brains.drain();
  expect(kept && brains[1].keeper->holdsImage(wanted.artifactSHA256, blob.size()), "a_brain_keeps_an_image");
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, wanted)}) == 1 &&
         brains[2].keeper->holdsImage(wanted.artifactSHA256, blob.size()) && brains[3].keeper->holdsImage(wanted.artifactSHA256, blob.size()),
         "a_publish_is_confirmed_with_its_image");
  expect(brains.largestFrame < ProdigyFleetArtifactChunk::maximumBytes + 1024, "an_image_goes_between_brains_in_parts");
  brains.stop(1);
  brains.stop(2);
  brains[2].start();
  String read = {};
  brains[2].keeper->readImage(wanted.artifactSHA256, blob.size(), 1'000'000, 1'000'000, [&](bool ok, String&& part) { if (ok) read = std::move(part); });
  brains.drain();
  expect(read.size() == 1'000'000 && std::memcmp(read.data(), blob.data() + 1'000'000, read.size()) == 0, "an_image_survives_a_restart");

  brains.leader = 2;
  brains.stop(3);
  brains.start(3);
  brains.run(1);
  // Once a deployment stores it, the copy goes.
  Vector<String> needed;
  needed.push_back(wanted.artifactSHA256);
  brains[2].keepOnlyImages(needed);
  expect(brains[2].keeper->holdsImage(wanted.artifactSHA256, blob.size()), "a_needed_image_stays");
  brains[2].deployed[Cluster::text(wanted.artifactSHA256)].assign("elsewhere"_ctv);
  brains[2].onlyHere = true;
  brains[2].keepOnlyImages(needed);
  brains.run(1);
  expect(files(brains[2].directory + "/images") == 1 && files(brains[3].directory + "/images") == 1 &&
             brains[3].keeper->holdsImage(wanted.artifactSHA256, blob.size()),
         "every_brain_keeps_the_image_until_the_deployment_would_survive_its_master");
  brains[2].onlyHere = false;
  brains[3].deployed[Cluster::text(wanted.artifactSHA256)].assign("elsewhere"_ctv);
  brains[2].keepOnlyImages(needed);
  brains.run(1);
  expect(files(brains[2].directory + "/images") == 0 && files(brains[3].directory + "/images") == 0, "an_image_that_a_deployment_stores_is_kept_once");
  expect(brains[3].keeper->holdsImage(wanted.artifactSHA256, blob.size()), "the_deployments_copy_serves_from_then_on");

  String wrong = image('e', 100);
  bool refused = false;
  brains[2].keeper->keepImage(wanted.artifactSHA256, std::move(wrong), [&](bool ok, const String& failure) { refused = !ok && !failure.empty(); });
  brains.drain();
  expect(refused && files(brains[2].directory + "/images") == 0, "an_image_with_another_digest_is_refused");
}

static void forgets(void)
{
  Brains brains(3);
  const String blob = image('f', 100);
  brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10)), brains.secrets(10, "one")});
  brains.stop(3);
  // The application leaves this cluster.
  brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 11, release(blob, {9}, 11))});
  auto lead = [&] {
    brains[1].releases->fleetTick(brains.nowMs);
    brains.run(1);
  };
  lead();
  expect(brains[1].holds(ProdigyFleetEntryKind::credentials, 0) && brains[2].holds(ProdigyFleetEntryKind::credentials, 0) &&
         files(brains[2].directory + "/fleet") == 1, "every_brain_forgets_the_secrets_of_an_application_that_left");
  brains.start(3);
  brains.run(1);
  lead();
  expect(brains[1].holds(ProdigyFleetEntryKind::credentials, 0) && brains[3].holds(ProdigyFleetEntryKind::credentials, 0) &&
         files(brains[3].directory + "/fleet") == 1, "a_brain_that_was_away_forgets_them_too");

  for (uint32_t index = 1; index <= 3; ++index) brains[index].fleet(false);
  brains.run(1);
  expect(files(brains[1].directory + "/fleet") == 0 && brains[1].releases->catalogue.entries.empty(), "a_cluster_that_leaves_its_fleet_keeps_no_entry");
}

static void losesFrames(void)
{
  Brains brains(3);
  const String blob = image('a', 100);
  brains.lossy = true;
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))}, 5) == -1, "a_lost_release_is_not_confirmed");
  brains.lossy = false;
  brains.run(4);
  expect(brains[2].holds(ProdigyFleetEntryKind::release, 10) && brains[3].holds(ProdigyFleetEntryKind::release, 10), "a_lost_release_is_sent_again");

  // The first greeting of a Brain is lost.
  brains.stop(3);
  (void)brains.publish({brains.secrets(11, "two")}, 1);
  brains.lossy = true;
  brains.start(3);
  brains.run(4);
  expect(brains[3].holds(ProdigyFleetEntryKind::credentials, 0), "it_hears_nothing");
  brains.lossy = false;
  brains.run(4);
  expect(brains[3].holds(ProdigyFleetEntryKind::credentials, 11), "a_lost_greeting_is_repeated");

  // Nothing is asked or sent once everyone has confirmed.
  uint32_t sent = 0;
  brains.counted = &sent;
  brains.run(20);
  expect(sent == 0, "a_quiet_cluster_is_quiet");
}

// A Brain that has not heard of the fleet yet confirms nothing.
static void joinsLate(void)
{
  Brains brains(2);
  const String blob = image('a', 100);
  brains[2].fleet(false);
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))}, 5) == -1 &&
         brains[2].holds(ProdigyFleetEntryKind::release, 0), "a_brain_outside_the_fleet_confirms_nothing");
  brains[2].fleet(true);
  brains.run(4);
  expect(brains[2].holds(ProdigyFleetEntryKind::release, 10), "it_catches_up_when_it_joins");
}

static void disks(void)
{
  Brains brains(1);
  const String blob = image('g', 100);
  // A file where the directory belongs.
  std::filesystem::create_directories(brains[1].directory);
  std::ofstream(brains[1].directory + "/fleet") << "x";
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))}, 31) == 0, "a_publish_that_cannot_be_stored_is_refused");
  std::filesystem::remove(brains[1].directory + "/fleet");
  brains.run(10);
  expect(files(brains[1].directory + "/fleet") == 1, "a_failed_write_is_repeated");
  brains[1].workerBusy = true;
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 11, release(blob, {}, 11))}, 3) == -1, "a_busy_worker_delays_a_publish");
  brains[1].workerBusy = false;
  brains.run(2);
  expect(brains.publish({brains.mothership.sign(ProdigyFleetEntryKind::release, 11, release(blob, {}, 11))}) == 1, "a_publish_goes_on_once_the_worker_has_room");

  // Interrupted writes, damaged files and entries of another fleet.
  const std::string directory = brains[1].directory + "/fleet";
  std::ofstream(directory + "/.writing.abcdef") << "half";
  std::ofstream(directory + "/entry.99") << "damaged";
  Operator stranger;
  stranger.roster.fleetUUID = brains.mothership.roster.fleetUUID;
  ProdigySignedFleetEntry foreign = stranger.sign(ProdigyFleetEntryKind::release, 99, release(blob, {}, 99), 41);
  ProdigyFleetReleaseStore::Change change = {};
  change.put.emplace((uint32_t(ProdigyFleetEntryKind::release) << 16) | 41, foreign);
  expect(brains[1].store->save(change), "a_foreign_entry_is_placed");
  brains[1].inFleet = false; // the Brain learns its fleet a little later
  brains[1].start();
  expect(brains[1].releases->catalogue.entries.empty(), "nothing_is_trusted_before_the_fleet_is_known");
  brains[1].fleet(true);
  brains.run(1);
  expect(brains[1].holds(ProdigyFleetEntryKind::release, 11) && brains[1].releases->catalogue.entries.size() == 1, "only_signed_entries_are_taken_from_disk");
  expect(!std::filesystem::exists(directory + "/.writing.abcdef") && files(directory) == 2, "what_does_not_belong_is_removed");
}

int main(void)
{
  sharesAndRemembers();
  majority();
  anyBrainMayBeAhead();
  images();
  forgets();
  losesFrames();
  joinsLate();
  disks();
  std::printf("%s\n", failures == 0 ? "all passed" : "FAILED");
  return failures == 0 ? 0 : 1;
}
