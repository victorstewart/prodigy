// Mothership's side of a deployment to a fleet, against simulated clusters.

#include <prodigy/mothership/mothership.fleet.deploy.h>
#include "prodigy_fleet_world.h"

static MothershipFleetScopeRequest parsed(const char *json, String *failure = nullptr)
{
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  MothershipFleetScopeRequest request = {};
  String reason = {};
  const std::string text(json);
  if (parser.parse(simdjson::padded_string(text)).get(doc) == simdjson::SUCCESS) (void)mothershipParseDeploymentPlanFleet(doc, request, reason);
  if (failure != nullptr) failure->assign(reason);
  return request;
}

static void sections(void)
{
  MothershipFleetScopeRequest request = parsed(R"({"clusters":"every"})");
  expect(request.present && request.scope == DeploymentFleetScope::every && !request.replicate && request.historyPercent == 25, "every_cluster");
  request = parsed(R"({"clusters":["c1","c3"],"replicate":true,"historyPercent":40})");
  expect(request.present && request.scope == DeploymentFleetScope::named && request.names.size() == 2 && request.replicate && request.historyPercent == 40, "named_clusters");
  request = parsed(R"({"clusters":{"count":2}})");
  expect(request.present && request.scope == DeploymentFleetScope::count && request.count == 2, "a_number_of_clusters");
  bool refused = true;
  for (const char *bad : {R"([])", R"({})", R"({"clusters":"some"})", R"({"clusters":[]})", R"({"clusters":["a","a"]})", R"({"clusters":[""]})", R"({"clusters":[3]})",
                          R"({"clusters":{"count":0}})", R"({"clusters":{"count":256}})", R"({"clusters":{}})", R"({"clusters":{"n":2}})", R"({"clusters":2})",
                          R"({"clusters":"every","replicate":1})", R"({"clusters":"every","historyPercent":30})",
                          R"({"clusters":"every","replicate":true,"historyPercent":0})", R"({"clusters":"every","replicate":true,"historyPercent":76})",
                          R"({"clusters":"every","where":1})", R"({"replicate":true})", R"({"clusters":"every","clusters":["a"]})"})
  {
    String failure = {};
    const bool ok = !parsed(bad, &failure).present && failure.size() > 0;
    if (!ok) std::printf("accepted: %s\n", bad);
    refused = refused && ok;
  }
  expect(refused, "a_malformed_section_is_refused_with_a_reason");
  DeploymentPlan plan = {};
  String failure = {};
  plan.config.type = ApplicationType::task;
  expect(!mothershipFleetScopeFitsPlan(parsed(R"({"clusters":"every"})"), plan, failure), "a_task_has_no_fleet_section");
  plan.config.type = ApplicationType::stateless;
  expect(!mothershipFleetScopeFitsPlan(parsed(R"({"clusters":"every","replicate":true})"), plan, failure), "only_a_store_replicates");
}

// Mothership's connections and store.
struct Station final : public MothershipFleetDeployHost {
  World& world;
  std::map<uint8_t, bool> unreachable;
  bool refusesPublish = false;
  std::map<uint32_t, ProdigySignedFleetEntry> disk;
  std::vector<std::string> said;
  uint32_t images = 0;
  uint32_t publishes = 0;
  std::function<void(void)> each;

  explicit Station(World& owner) : world(owner) {}

  bool fleet(MothershipFleetIdentity& identity, String&) override
  {
    identity.roster = world.mothership.roster;
    identity.signingKey = world.mothership.signingKey;
    identity.publicKey = world.mothership.publicKey;
    return true;
  }
  bool stored(Vector<ProdigySignedFleetEntry>& entries, String&) override
  {
    for (const auto& [key, entry] : disk) entries.push_back(entry);
    return true;
  }
  bool store(const Vector<ProdigySignedFleetEntry>& entries, String&) override
  {
    for (const ProdigySignedFleetEntry& sealed : entries)
    {
      ProdigyFleetEntry entry = {};
      if (!prodigyVerifyFleetEntry(sealed, world.mothership.roster.fleetUUID, world.mothership.publicKey, entry)) return false;
      disk[entry.key()] = sealed;
    }
    return true;
  }
  bool owes = false;
  bool remember(bool undelivered, String&) override { return owes = undelivered, true; }
  bool remembered(void) override { return owes; }
  bool pull(uint8_t tag, const ProdigyFleetPull& request, ProdigyFleetPullReply& reply, String& failure) override
  {
    if (unreachable[tag]) return failure.assign("timed out"_ctv), false;
    world[tag].releases->pull(request, reply);
    return true;
  }
  bool publish(uint8_t tag, ProdigyFleetPublish& request, String& failure) override
  {
    ++publishes;
    if (unreachable[tag] || refusesPublish) return failure.assign("timed out"_ctv), false;
    if (!request.artifact.empty())
    {
      ++images;
      world[tag].hold(request.artifact);
    }
    return world[tag].releases->publish(request.entries, failure);
  }
  bool measure(uint8_t tag, const DeploymentPlan&, MothershipFleetRoom& room, String& failure) override
  {
    if (unreachable[tag]) return failure.assign("timed out"_ctv), false;
    room.needed = 4;
    room.fits = world[tag].fits;
    return true;
  }
  int64_t unixMs(void) override { return 1'700'000'000'000 + world.nowMs; }
  void sleepMs(int64_t ms) override { world.run(ms / 1'000, each); }
  void say(const String& line) override { said.emplace_back(reinterpret_cast<const char *>(line.data()), line.size()); }

  bool heard(const char *text) const
  {
    for (const std::string& line : said)
      if (line.find(text) != std::string::npos) return true;
    return false;
  }
};

static MothershipFleetDeploy::Request request(const String& blob, const char *fleet, bool stateful = false)
{
  MothershipFleetDeploy::Request value = {};
  value.applicationName.assign("Store"_ctv);
  value.plan = release(blob, {}, 1, stateful).plan;
  value.plan.fleet = {};
  value.scope = parsed(fleet);
  prodigyComputeSHA256Hex(blob, value.artifactSHA256);
  value.artifactBytes = blob.size();
  value.readArtifact = [blob](String& artifact, String&) { artifact.assign(blob); return true; };
  value.waitMs = 3'600'000;
  return value;
}

using Outcome = MothershipFleetDeploy::Outcome;

static Outcome deploy(Station& station, MothershipFleetDeploy::Request value, String *why = nullptr)
{
  String failure = {};
  MothershipFleetDeploy operation(station);
  const Outcome outcome = operation.deploy(value, failure);
  if (why != nullptr) why->assign(failure);
  return outcome;
}

static void deploysEverywhere(void)
{
  World world(3);
  Station station(world);
  const String blob = image('a', 5'000);
  world.mothership.roster.clusters[0].state = ProdigyFleetClusterState::serving;
  expect(deploy(station, request(blob, R"({"clusters":"every"})")) == Outcome::finished, "a_deployment_finishes_everywhere");
  expect(station.images == 1 && world[1].images.size() == 1, "the_image_is_sent_once");
  expect(world[2].deployments[0].startedMs < world[1].deployments[0].startedMs && world[3].deployments[0].startedMs < world[1].deployments[0].startedMs,
         "a_cluster_that_serves_clients_goes_last");
  expect(station.heard("cluster c3: rolling") && station.heard("cluster c3: healthy"), "progress_is_told_for_each_cluster");
  const uint64_t generation = world[1].row().generation;
  expect(deploy(station, request(blob, R"({"clusters":"every"})")) == Outcome::finished && world[1].row().generation == generation &&
         world[1].admissions == 1 && station.images == 1, "the_same_command_again_changes_nothing");
}

static void asksFirst(void)
{
  World world(3);
  Station station(world);
  const String blob = image('b', 5'000);
  world[3].fits = 1;
  String failure = {};
  expect(deploy(station, request(blob, R"({"clusters":"every"})"), &failure) == Outcome::refused && failure.size() > 0 && station.publishes == 0 && station.disk.empty(),
         "one_cluster_without_room_stops_it_before_anything_changes");
  expect(station.heard("cluster c3 cannot run it: no room"), "it_names_the_cluster_and_the_reason");
  expect(deploy(station, request(blob, R"({"clusters":["c1","c9"]})")) == Outcome::refused, "an_unknown_cluster_is_refused");
  expect(deploy(station, request(blob, R"({"clusters":["c1","c2"]})")) == Outcome::finished && world[3].admissions == 0, "a_cluster_outside_the_scope_is_not_asked");

  World away(3);
  Station remote(away);
  remote.unreachable[2] = true;
  away.isolate(2);
  expect(deploy(remote, request(blob, R"({"clusters":"every"})")) == Outcome::finished && away[1].admissions == 1 && away[3].admissions == 1,
         "a_cluster_out_of_reach_holds_up_nothing");
  expect(remote.heard("cluster c2 is out of reach"), "it_says_which_cluster_is_away");
  away.connect(2);
  expect(away.until(120, [&] { return away[2].is(ProdigyFleetReleaseState::healthy); }) > 0, "the_cluster_that_was_away_catches_up_without_mothership");
  for (uint8_t tag : {1, 2, 3}) remote.unreachable[tag] = true;
  expect(deploy(remote, request(image('c', 10), R"({"clusters":"every"})")) == Outcome::refused, "nothing_is_signed_while_no_cluster_can_be_reached");
}

static void stopsAndRetries(void)
{
  World world(3);
  Station station(world);
  const String blob = image('d', 5'000);
  world[1].breaks = true;
  String failure = {};
  expect(deploy(station, request(blob, R"({"clusters":"every"})"), &failure) == Outcome::failed && world[2].admissions == 0, "a_bad_release_stops_at_the_first_cluster");
  const uint64_t generation = world[1].row().generation;
  world[1].breaks = false;
  world[1].deployments.clear();
  expect(deploy(station, request(blob, R"({"clusters":"every"})")) == Outcome::finished && world[1].row().generation > generation, "the_same_release_can_be_tried_again");
}

static void counts(void)
{
  World world(4);
  Station station(world);
  const String blob = image('e', 5'000), next = image('f', 5'000);
  world[1].fits = 5;
  world[2].fits = 40;
  world[3].fits = 6;
  world[4].fits = 30;
  expect(deploy(station, request(blob, R"({"clusters":{"count":2}})")) == Outcome::finished && world[2].admissions == 1 && world[4].admissions == 1 &&
         world[1].admissions + world[3].admissions == 0, "a_count_takes_the_clusters_with_most_room");
  world[1].fits = 400;
  expect(deploy(station, request(next, R"({"clusters":{"count":2}})")) == Outcome::finished && world[2].admissions == 2 && world[4].admissions == 2 &&
         world[1].admissions == 0, "a_choice_is_kept");
  expect(deploy(station, request(next, R"({"clusters":{"count":3}})")) == Outcome::finished && world[1].admissions == 1 && world[2].admissions == 2,
         "a_higher_count_adds_one_and_restarts_none");
  String failure = {};
  world[3].fits = 0;
  expect(deploy(station, request(next, R"({"clusters":{"count":4}})"), &failure) == Outcome::refused && failure.size() > 0, "too_few_clusters_are_refused");
  expect(deploy(station, request(next, R"({"clusters":{"count":1}})")) == Outcome::finished, "a_lower_count_goes_through");
  world.run(60);
  expect(world[1].stops + world[2].stops + world[4].stops == 2, "a_lower_count_stops_the_others");

  // One of the chosen clusters leaves the fleet.
  World lost(3);
  Station office(lost);
  deploy(office, request(blob, R"({"clusters":{"count":2}})"));
  lost.isolate(1);
  lost.mothership.roster.retire(1);
  lost.mothership.roster.clusters.erase(lost.mothership.roster.clusters.begin());
  ++lost.mothership.roster.generation;
  for (auto& [tag, cluster] : lost.clusters)
    if (tag != 1) cluster->releases->fleetChanged();
  MothershipFleetDeploy operation(office);
  expect(operation.resume(failure) && lost.until(300, [&] { return lost[3].is(ProdigyFleetReleaseState::healthy); }) > 0 && lost[2].admissions == 1,
         "another_cluster_takes_the_place_of_one_that_left");

  // Nobody can take the place until a cluster joins.
  lost.isolate(2);
  lost.mothership.roster.retire(2);
  lost.mothership.roster.clusters.erase(lost.mothership.roster.clusters.begin());
  ++lost.mothership.roster.generation;
  lost[3].releases->fleetChanged();
  expect(MothershipFleetDeploy(office).resume(failure) && lost[3].releases->catalogue.release(app)->plan.fleet.tags.size() == 1, "a_count_may_be_short");
  lost.join(4);
  expect(MothershipFleetDeploy(office).resume(failure) && lost.until(300, [&] { return lost[4].is(ProdigyFleetReleaseState::healthy); }) > 0,
         "a_cluster_that_joins_fills_it_up");
}

// Mothership is cut off right after it signed.
static void deliversLater(void)
{
  World world(2);
  Station station(world);
  const String blob = image('g', 5'000);
  expect(deploy(station, request(blob, R"({"clusters":"every"})")) == Outcome::finished && !station.owes, "nothing_is_owed_after_a_release");
  String failure = {};
  uint64_t generation = 0;
  Vector<ApiCredential> upserts;
  ApiCredential& credential = upserts.emplace_back();
  credential.name.assign("key"_ctv);
  credential.material.assign("one"_ctv);
  station.refusesPublish = true;
  expect(!MothershipFleetDeploy(station).credentials(app, upserts, {}, generation, failure) && station.owes, "an_undelivered_change_is_remembered");
  station.refusesPublish = false;
  expect(MothershipFleetDeploy(station).resume(failure) && !station.owes &&
         world[1].releases->catalogue.generation(ProdigyFleetEntryKind::credentials, app) == generation, "a_later_command_delivers_it");

  // A release whose image reached nobody needs the same deployment again.
  const String next = image('h', 5'000);
  station.refusesPublish = true;
  expect(deploy(station, request(next, R"({"clusters":"every"})")) == Outcome::timedOut && station.owes, "an_undelivered_release_is_remembered");
  station.refusesPublish = false;
  station.said.clear();
  expect(MothershipFleetDeploy(station).resume(failure) && station.heard("repeat its deployment"), "its_image_is_missed");
  expect(deploy(station, request(next, R"({"clusters":"every"})")) == Outcome::finished, "the_same_deployment_delivers_it");
}

static void keepsData(void)
{
  World world(3);
  Station station(world);
  const String blob = image('g', 5'000);
  for (uint8_t tag : {1, 2, 3}) world[tag].shardGroups = 1;
  expect(deploy(station, request(blob, R"({"clusters":["c1"]})", true)) == Outcome::finished, "a_store_can_live_in_one_cluster");
  String failure = {};
  expect(deploy(station, request(blob, R"({"clusters":["c2"]})", true), &failure) == Outcome::refused && failure.size() > 0, "moving_a_store_that_does_not_replicate_is_refused");
  expect(deploy(station, request(blob, R"({"clusters":["c2"],"replicate":true})", true)) == Outcome::refused, "data_must_be_copied_before_its_cluster_leaves");
  expect(deploy(station, request(blob, R"({"clusters":["c1","c2"],"replicate":true})", true)) == Outcome::finished && world[1].admissions == 2, "then_both_run_it");
  station.each = [&] { world[1].wrote(2, 10); };
  expect(deploy(station, request(blob, R"({"clusters":["c2"],"replicate":true})", true)) == Outcome::finished && world[2].admissions == 1, "the_old_cluster_can_leave_then");
  world.run(600, station.each);
  expect(world[1].stops == 0 && world[1].is(ProdigyFleetReleaseState::leaving), "it_stays_until_its_last_write_is_across");
  world.run(30, [&] { world[1].wrote(2, 0); });
  expect(world[1].stops == 1 && world[2].stops == 0, "and_goes_then");
  auto careless = request(blob, R"({"clusters":["c3"]})", true);
  careless.discardsData = true;
  expect(deploy(station, careless) == Outcome::finished, "data_can_be_given_up");
  world.run(60);
  expect(world[2].stops == 1, "a_cluster_that_gives_up_its_data_leaves");
  MothershipFleetDeploy operation(station);
  expect(!operation.withdraw(app, false, failure) && operation.withdraw(app, true, failure), "deleting_the_data_everywhere_is_confirmed");
  world.run(10);
  expect(world[3].stops == 1, "a_withdrawn_application_is_gone");
  expect(deploy(station, request(blob, R"({"clusters":["c3"]})", true)) == Outcome::finished && world[3].admissions == 2, "it_can_be_deployed_again");
}

static void sharesSecrets(void)
{
  World world(3);
  Station station(world);
  const String blob = image('h', 5'000);
  auto wanted = request(blob, R"({"clusters":["c1","c2"]})");
  wanted.plan.hasApiCredentialPolicy = true;
  wanted.plan.apiCredentialPolicy.applicationID = app;
  wanted.plan.apiCredentialPolicy.requiredCredentialNames.push_back("mail"_ctv);
  String failure = {};
  expect(deploy(station, wanted, &failure) == Outcome::refused && failure.size() > 0, "a_missing_credential_is_named_before_anything_starts");
  ApiCredential mail = {};
  mail.name.assign("mail"_ctv);
  mail.provider.assign("p"_ctv);
  mail.material.assign("one"_ctv);
  Vector<ApiCredential> upserts;
  upserts.push_back(mail);
  uint64_t first = 0, second = 0;
  MothershipFleetDeploy operation(station);
  expect(operation.credentials(app, upserts, {}, first, failure) && station.publishes == 0, "credentials_wait_for_the_first_release");
  expect(deploy(station, wanted) == Outcome::finished && world[1].credentialSet.credentials.size() == 1 && world[2].credentialSet.credentials.size() == 1 &&
         world[1].credentialSet.credentials[0].generation == first && world[2].credentialSet.credentials[0].generation == first &&
         world[3].credentialUpdates == 0, "every_cluster_of_the_scope_has_the_same_generation");
  upserts[0].material.assign("two"_ctv);
  expect(operation.credentials(app, upserts, {}, second, failure) && second > first, "a_rotation_is_newer");
  world.run(10);
  expect(world[1].credentialSet.credentials[0].material.equals("two"_ctv) && world[2].credentialSet.credentials[0].generation == second &&
         world[1].admissions == 1, "a_rotation_reaches_every_cluster");
  Vector<String> removals;
  removals.push_back("mail"_ctv);
  uint64_t ignored = 0;
  expect(!operation.credentials(app, {}, removals, ignored, failure), "a_credential_in_use_is_not_removed");

  // Mothership's store is lost: the clusters know better.
  station.disk.clear();
  upserts[0].material.assign("three"_ctv);
  uint64_t third = 0;
  expect(operation.credentials(app, upserts, {}, third, failure) && third > second && station.disk.size() == 2, "a_new_mothership_learns_from_the_clusters");

  ProdigyFleetAuthority authority = {};
  uint64_t generation = 0;
  expect(mothershipGenerateFleetAuthority(1, 0, authority, failure) && operation.authority(app, authority, true, generation, failure), "an_authority_is_generated_once_for_all");
  uint64_t again = 0;
  expect(operation.authority(app, authority, true, again, failure) && again == generation, "one_that_exists_stays");
  world.run(10);
  expect(world[1].row().authorityGeneration == generation && world[2].row().authorityGeneration == generation && world[3].authorityUpdates == 0, "clusters_share_the_authority");
  station.said.clear();
  expect(operation.report(0, failure) && station.heard("Store applicationID=40") && station.heard("cluster c2: healthy") && !station.heard("cluster c3"), "a_report_covers_the_fleet");
}

static void losesTheImage(void)
{
  World world(3);
  Station station(world);
  const String blob = image('i', 5'000);
  // The first cluster is lost with the image before anyone copied it.
  uint32_t ticks = 0;
  station.each = [&] {
    if (++ticks == 1)
    {
      world.isolate(1);
      station.unreachable[1] = true;
      for (uint8_t tag : {2, 3}) world[tag].images.clear();
    }
  };
  expect(deploy(station, request(blob, R"({"clusters":"every"})")) == Outcome::finished && station.images >= 2, "an_image_lost_with_its_cluster_is_sent_again");
}

// Clients reach a shared address in whichever cluster is nearest to them.
static void sharesAnAddress(void)
{
  World world(3);
  Station station(world);
  const String blob = image('s', 5'000);
  world.mothership.roster.aggregate = IPPrefix("2602:fac0::", true, 40);
  auto reachedAt = [&](const char *fleet, auto&& address) {
    MothershipFleetDeploy::Request value = request(blob, fleet);
    Wormhole& wormhole = value.plan.wormholes.emplace_back();
    wormhole.externalPort = 443;
    address(wormhole);
    return value;
  };
  auto shared = [](Wormhole& wormhole) {
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = prodigyFleetSharedIPv6UUID;
  };
  auto literal = [&](Wormhole& wormhole) {
    IPPrefix slice = {};
    expect(prodigyFleetSlice(world.mothership.roster.aggregate, 0, slice), "the_fleet_has_a_shared_slice");
    wormhole.source = ExternalAddressSource::distributableSubnet;
    wormhole.externalAddress = slice.network;
  };
  auto own = [](Wormhole& wormhole) {
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = 0x77;
  };
  String failure = {};
  auto refuses = [&](const char *fleet, auto&& address) {
    const uint32_t before = station.publishes;
    failure.clear();
    return deploy(station, reachedAt(fleet, address), &failure) == Outcome::refused && failure.equals(prodigyFleetSharedAddressNeedsEveryCluster) && station.publishes == before;
  };
  const char *two = R"({"clusters":["c1","c2"]})";
  const char *every = R"({"clusters":"every"})";
  expect(refuses(two, shared) && station.disk.empty(), "a_shared_address_needs_every_cluster");
  expect(refuses(R"({"clusters":{"count":3}})", shared), "a_number_of_clusters_is_not_every_cluster");
  expect(refuses(R"({"clusters":["c1"]})", literal), "a_shared_address_is_known_by_its_value");
  expect(deploy(station, reachedAt(every, shared)) == Outcome::finished, "every_cluster_may_share_it");
  expect(refuses(two, shared) && world[3].stops == 0, "a_later_release_cannot_leave_a_cluster_and_keep_the_address");
  expect(deploy(station, reachedAt(two, own)) == Outcome::finished, "it_can_once_the_address_is_given_up");

  auto direct = [](Wormhole& wormhole) {
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = prodigyFleetOwnAddressUUID(2);
  };
  World mixed(3);
  Station rollout(mixed);
  mixed.mothership.roster.aggregate = world.mothership.roster.aggregate;
  // Without the prefix an older cluster reports no room at measurement.
  mixed[3].fits = 0;
  expect(deploy(rollout, reachedAt(every, direct)) == Outcome::refused && rollout.heard("cluster c3 cannot run it: no room") &&
             rollout.publishes == 0 && rollout.disk.empty(),
         "an_older_cluster_refuses_the_address_before_any_cluster_changes");
  expect(deploy(rollout, reachedAt(two, direct)) == Outcome::finished && mixed[3].admissions == 0,
         "a_cluster_address_does_not_need_every_cluster");
}

int main(void)
{
  sections();
  sharesAnAddress();
  deploysEverywhere();
  asksFirst();
  stopsAndRetries();
  counts();
  deliversLater();
  keepsData();
  sharesSecrets();
  losesTheImage();
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_deploy_unit: all passed" : "prodigy_fleet_deploy_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
