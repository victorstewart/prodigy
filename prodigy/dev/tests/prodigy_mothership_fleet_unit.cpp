// Mothership's side of a fleet: the durable record and its rules, tags that
// are never used twice, application IDs reserved once for every cluster, and
// adding, draining and removing clusters while some of them are away. The
// registry is real; the clusters and the clock are simulated.

#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.fleet.h>
#include <services/debug.h>

#include <cstdio>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include <unistd.h>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

static std::string text(const String& value)
{
  return std::string(reinterpret_cast<const char *>(value.data()), value.size());
}

static bool contains(const String& value, const char *part)
{
  return text(value).find(part) != std::string::npos;
}

static IPPrefix aggregate(void)
{
  return IPPrefix("2602:fac0::", true, 40);
}

struct FakeCluster {
  uint128_t uuid = 0;
  uint8_t tag = 0;
  String name;
  bool alive = true;     // runs
  bool reachable = true; // from this Mothership
  bool refuses = false;
  bool dropsReply = false;
  std::array<uint8_t, 32> fleetPublicKey = {};
  std::array<uint8_t, 32> privateKey = {};
  ProdigyFleetRoster roster;
  uint32_t keysReceived = 0;
  uint32_t asked = 0;
  std::map<std::string, uint16_t> applications;
  std::vector<ProdigyFleetReplicationProgress> streams; // that it sends
  bool advertises = false;

  bool member(void) const
  {
    return roster.generation != 0;
  }
};

class FakeWorld : public MothershipFleetHooks {
public:

  MothershipClusterRegistry& registry;
  std::map<uint64_t, FakeCluster> clusters;
  std::vector<std::string> lines;
  int64_t clockMs = 1'000'000;
  std::map<std::pair<uint8_t, uint8_t>, int64_t> heardAtMs; // by, whom
  std::function<void(void)> onWait;
  std::function<void(uint128_t)> onApplications;

  explicit FakeWorld(MothershipClusterRegistry& registry)
      : registry(registry)
  {
  }

  FakeCluster& of(uint128_t uuid)
  {
    return clusters[uint64_t(uuid)];
  }

  FakeCluster& add(uint64_t uuid, uint8_t tag, const char *name)
  {
    FakeCluster& cluster = clusters[uuid];
    cluster.uuid = uuid;
    cluster.tag = tag;
    cluster.name.assign(name);
    return cluster;
  }

  bool loadFleet(MothershipFleetRecord& record, String& failure) override
  {
    return registry.loadFleet(record, &failure);
  }

  bool mutateFleet(const std::function<bool(MothershipFleetRecord& record, String& failure)>& apply, MothershipFleetRecord& stored,
                   String& failure) override
  {
    return registry.mutateFleet(apply, stored, &failure);
  }

  bool answers(uint128_t uuid, String& failure)
  {
    FakeCluster& cluster = of(uuid);
    ++cluster.asked;
    if (cluster.alive && cluster.reachable) return true;
    failure.assign("connection refused"_ctv);
    return false;
  }

  bool configureFleet(uint128_t uuid, const ProdigyFleetConfigure& request, ProdigyFleetConfigure& reply, String& failure) override
  {
    if (!answers(uuid, failure)) return false;
    FakeCluster& cluster = of(uuid);
    apply(cluster, request, reply);
    if (!cluster.dropsReply) return true;
    cluster.dropsReply = false;
    failure.assign("timed out"_ctv);
    return false;
  }

  // What piece C promises for configureFleet.
  void apply(FakeCluster& cluster, const ProdigyFleetConfigure& request, ProdigyFleetConfigure& reply)
  {
    reply = {};
    if (cluster.refuses)
    {
      reply.failure.assign("refused"_ctv);
      return;
    }
    if (request.roster.bytes.empty())
    {
      cluster.roster = {};
      cluster.advertises = false;
      reply.success = true;
      return;
    }
    const bool first = prodigyManagementNonZero(request.clusterPrivateKey.data(), 32);
    std::array<uint8_t, 32> fleetKey = cluster.member() ? cluster.fleetPublicKey : request.fleetPublicKey, publicKey = {};
    std::array<uint8_t, 32> privateKey = cluster.member() ? cluster.privateKey : request.clusterPrivateKey;
    ProdigyFleetRoster roster = {};
    if (!prodigyVerifyFleetRoster(request.roster, fleetKey, roster, &reply.failure)) return;
    const ProdigyFleetCluster *own = roster.findUUID(cluster.uuid);
    if (own == nullptr || !prodigyManagementPublicFromPrivate(privateKey.data(), publicKey.data()) || own->publicKey != publicKey)
    {
      reply.failure.assign("the key is not this cluster's"_ctv);
      return;
    }
    reply.appliedGeneration = cluster.roster.generation;
    if (cluster.member() && roster.generation != cluster.roster.generation && !prodigyFleetRosterSucceeds(cluster.roster, roster, &reply.failure)) return;
    cluster.keysReceived += first;
    cluster.fleetPublicKey = fleetKey;
    cluster.privateKey = privateKey;
    cluster.roster = roster;
    settle(cluster);
    reply.success = true;
    reply.appliedGeneration = roster.generation;
  }

  static void settle(FakeCluster& cluster)
  {
    const ProdigyFleetCluster *own = cluster.roster.findUUID(cluster.uuid);
    cluster.advertises = own != nullptr && own->state == ProdigyFleetClusterState::serving;
  }

  // The clusters pass the newest roster on themselves.
  void gossip(void)
  {
    for (auto& [fromUUID, from] : clusters)
      for (auto& [toUUID, to] : clusters)
        if (from.alive && to.alive && from.member() && to.member() && from.roster.generation > to.roster.generation)
        {
          to.roster = from.roster;
          settle(to);
        }
  }

  bool pullFleetStatus(uint128_t uuid, ProdigyFleetStatus& status, String& failure) override
  {
    status = {};
    if (!answers(uuid, failure)) return false;
    const FakeCluster& cluster = of(uuid);
    const ProdigyFleetCluster *own = cluster.roster.findUUID(uuid);
    if (own == nullptr) return true;
    status.tag = own->tag;
    status.state = own->state;
    status.rosterGeneration = cluster.roster.generation;
    status.advertisingSlice = true;
    status.advertisingShared = cluster.advertises;
    for (const ProdigyFleetCluster& other : cluster.roster.clusters)
    {
      if (other.tag == own->tag) continue;
      const FakeCluster& peer = of(other.clusterUUID);
      ProdigyFleetPeerStatus view = {};
      view.tag = other.tag;
      view.linkUp = peer.alive && peer.roster.findUUID(uuid) != nullptr;
      view.rosterGeneration = peer.alive ? peer.roster.generation : 0;
      const auto heard = heardAtMs.find({own->tag, other.tag});
      view.lastHeardMs = view.linkUp ? 0 : heard == heardAtMs.end() ? -1 : clockMs - heard->second;
      status.peers.push_back(view);
      for (ProdigyFleetReplicationProgress stream : peer.streams)
      {
        if (!peer.alive || stream.toTag != own->tag) continue;
        stream.bytesBehind = 0;
        status.progress.push_back(stream);
      }
    }
    for (const ProdigyFleetReplicationProgress& stream : cluster.streams) status.progress.push_back(stream);
    return true;
  }

  bool pullApplicationIDs(uint128_t uuid, ProdigyReservedApplications& reply, String& failure) override
  {
    if (!answers(uuid, failure)) return false;
    std::map<uint16_t, String> names;
    for (const auto& [name, id] : of(uuid).applications) names[id].assign(name.c_str());
    prodigyBuildReservedApplications(names, reply);
    if (onApplications) onApplications(uuid);
    return true;
  }

  bool reserveApplicationID(uint128_t uuid, const ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& reply, String& failure) override
  {
    if (!answers(uuid, failure)) return false;
    auto& applications = of(uuid).applications;
    reply = {};
    reply.applicationName.assign(request.applicationName);
    reply.applicationID = request.requestedApplicationID;
    for (const auto& [name, id] : applications)
      if ((name == text(request.applicationName)) != (id == request.requestedApplicationID))
      {
        reply.failure.assign("already reserved"_ctv);
        return true;
      }
    reply.created = applications.insert({text(request.applicationName), request.requestedApplicationID}).second;
    reply.success = true;
    return true;
  }

  int64_t nowMs(void) override { return clockMs; }
  void wait(int64_t ms) override
  {
    clockMs += ms;
    if (onWait) onWait();
  }
  void report(const String& line) override { lines.push_back(text(line)); }
};

struct Scenario {
  std::string path;
  std::unique_ptr<MothershipClusterRegistry> registry;
  std::unique_ptr<FakeWorld> world;
  std::unique_ptr<MothershipFleet> fleet;
  String failure;

  explicit Scenario(const std::string& root, const char *name)
      : path(root + "/" + name)
  {
    reopen();
  }

  void reopen(void)
  {
    fleet.reset();
    world.reset();
    registry.reset();
    String databasePath = {};
    databasePath.assign(path.c_str());
    registry = std::make_unique<MothershipClusterRegistry>(databasePath);
    world = std::make_unique<FakeWorld>(*registry);
    fleet = std::make_unique<MothershipFleet>(*world);
  }

  bool create(void)
  {
    MothershipFleetRecord record = {};
    bool created = false;
    return registry->createFleet(aggregate(), {}, record, created, &failure) && created;
  }

  MothershipFleetJoin join(uint64_t uuid, bool hold = false)
  {
    MothershipFleetJoin join = {};
    join.clusterUUID = uuid;
    join.name.assign(world->clusters[uuid].name);
    join.tag = world->clusters[uuid].tag;
    join.hold = hold;
    return join;
  }

  bool three(void)
  {
    world->add(101, 1, "one");
    world->add(102, 2, "two");
    world->add(103, 3, "three");
    return create() && fleet->add(join(101), failure) && fleet->add(join(102), failure) && fleet->add(join(103), failure);
  }

  MothershipFleetRecord record(void)
  {
    MothershipFleetRecord record = {};
    String ignored = {};
    (void)registry->loadFleet(record, &ignored);
    return record;
  }

  bool marked(void) const
  {
    return std::filesystem::exists(path + ".fleet-work");
  }
};

static ProdigyFleetReplicationProgress stream(uint8_t from, uint8_t to, uint64_t bytes, ProdigyCousinStreamState state = ProdigyCousinStreamState::streaming)
{
  ProdigyFleetReplicationProgress progress = {};
  progress.applicationID = 7;
  progress.shardGroup = 1;
  progress.fromTag = from;
  progress.toTag = to;
  progress.bytesBehind = bytes;
  progress.state = state;
  return progress;
}

static void records(const std::string& root)
{
  Scenario s(root, "records");
  MothershipFleetRecord record = {}, again = {};
  bool created = false;
  expect(!s.registry->loadFleet(record, &s.failure) && s.failure.equal("record not found"_ctv), "a_registry_without_a_fleet_says_so");
  expect(s.create() && !s.marked(), "a_fleet_is_created");
  record = s.record();
  expect(record.roster.generation == 1 && record.roster.fleetUUID != 0 && mothershipFleetSigningKeyMatches(record), "it_has_an_identity_and_a_signing_key");
  MothershipPublicIPv6FleetPool pool = {};
  expect(s.registry->loadPublicIPv6FleetPool(pool, &s.failure) && pool.aggregate.equals(aggregate()), "creating_a_fleet_registers_its_prefix");
  expect(s.registry->createFleet(aggregate(), {}, again, created, &s.failure) && !created && again.roster.fleetUUID == record.roster.fleetUUID,
         "creating_it_again_changes_nothing");
  expect(!s.registry->createFleet(IPPrefix("2602:fb00::", true, 40), {}, again, created, &s.failure), "a_fleet_keeps_its_prefix");
  s.reopen();
  expect(s.record().signingPrivateKey == record.signingPrivateKey, "the_record_is_durable");

  const auto refuses = [&](const std::function<void(MothershipFleetRecord&)>& change) {
    MothershipFleetRecord stored = {};
    return !s.registry->mutateFleet([&](MothershipFleetRecord& next, String&) { change(next); return true; }, stored, &s.failure) &&
           s.record().roster.generation == record.roster.generation;
  };
  expect(refuses([](auto& next) { next.signingPrivateKey[0] ^= 1; }), "the_signing_key_cannot_change");
  expect(refuses([](auto& next) { next.roster.fleetUUID ^= 1; }), "the_identity_cannot_change");
  expect(refuses([](auto& next) { next.members.push_back({}); }), "members_match_the_roster");
  MothershipFleetRecord stored = {};
  const auto reserve = [&](const char *name, uint16_t id) {
    String owned = {};
    owned.assign(name);
    return s.registry->mutateFleet([&](MothershipFleetRecord& next, String& reason) { return mothershipFleetReserveApplication(next, owned, id, &reason); },
                                   stored, &s.failure);
  };
  expect(reserve("Beta", 9) && reserve("Alpha", 4) && stored.roster.generation == 1 && stored.applications[0].name.equals("Alpha"_ctv),
         "an_application_id_does_not_change_the_roster");
  expect(!reserve("Alpha", 5) && contains(s.failure, "has ID 4") && !reserve("Gamma", 9) && contains(s.failure, "belongs to application Beta"),
         "conflicting_application_ids_are_named");
  expect(refuses([](auto& next) { next.applications.clear(); }), "an_application_id_is_never_given_back");

  String bytes = {};
  expect(mothershipEncodeFleetRecord(stored, bytes) && mothershipDecodeFleetRecord(bytes, again), "a_record_round_trips");
  bytes[0] = 9;
  s.failure.clear();
  expect(!mothershipDecodeFleetRecord(bytes, again, &s.failure) && contains(s.failure, "another version"), "an_unknown_version_is_refused");

  Scenario other(root, "restored");
  expect(other.registry->restoreFleet(stored, &other.failure) && other.record().signingPrivateKey == record.signingPrivateKey &&
             other.registry->loadPublicIPv6FleetPool(pool, &other.failure), "a_copy_restores_the_fleet_and_its_prefix");
  stored.signingPrivateKey[0] ^= 1;
  expect(!other.registry->restoreFleet(stored, &other.failure), "a_copy_with_a_wrong_key_is_refused");
}

static void adding(const std::string& root)
{
  Scenario s(root, "adding");
  s.world->add(101, 1, "one").applications = {{"Alpha", 1}, {"Beta", 2}};
  s.world->add(102, 3, "two").applications = {{"Alpha", 1}, {"Gamma", 5}};
  s.world->add(103, 2, "three").applications = {{"Alpha", 2}, {"Delta", 5}};
  expect(!s.fleet->add(s.join(101), s.failure) && contains(s.failure, "createFleet"), "a_cluster_needs_a_fleet_to_join");
  expect(s.create() && s.fleet->add(s.join(101), s.failure), "a_running_cluster_joins");
  FakeCluster& one = s.world->clusters[101];
  FakeCluster& two = s.world->clusters[102];
  expect(one.roster.generation == 2 && one.advertises && one.keysReceived == 1 && s.record().roster.find(1) != nullptr, "it_keeps_its_tag_and_serves");
  expect(s.record().applicationID("Beta"_ctv) == 2 && !s.record().members[0].keyPending() && !s.marked(), "its_ids_are_the_fleets_and_its_key_is_forgotten");

  two.dropsReply = true;
  expect(s.fleet->add(s.join(102, true), s.failure) && s.record().members[1].keyPending() && s.marked(), "a_lost_reply_does_not_undo_the_change");
  expect(one.roster.generation == 3 && one.roster.find(3) != nullptr && s.world->lines.back().find("two") != std::string::npos, "the_others_know_it_at_once");
  s.world->lines.clear();
  s.fleet->resume();
  expect(s.record().members[1].keyPending(), "a_retry_waits_its_turn");
  s.world->clockMs += MothershipFleetRetry::firstMs;
  s.fleet->resume();
  expect(!s.record().members[1].keyPending() && two.keysReceived == 2 && !two.advertises && !s.marked(), "the_same_first_configuration_is_sent_again");
  expect(s.record().roster.find(3)->state == ProdigyFleetClusterState::joining && s.record().applicationID("Gamma"_ctv) == 5, "a_held_cluster_does_not_serve");

  expect(!s.fleet->add(s.join(103), s.failure) && contains(s.failure, "Alpha has ID 1") && contains(s.failure, "ID 5 belongs to application Gamma"),
         "every_id_conflict_is_reported");
  expect(s.record().roster.generation == 3 && s.record().applicationID("Delta"_ctv) == 0 && !s.world->clusters[103].member(), "a_conflict_changes_nothing");
  expect(s.fleet->add(s.join(101), s.failure) && s.record().roster.generation == 3, "adding_a_member_again_changes_nothing");

  FakeCluster& stranger = s.world->add(104, 4, "stranger");
  stranger.roster = one.roster;
  stranger.roster.clusters[0].clusterUUID = 104;
  expect(!s.fleet->add(s.join(104), s.failure) && contains(s.failure, "another fleet"), "a_cluster_of_another_fleet_is_refused");
  s.world->add(105, 5, "away").reachable = false;
  expect(!s.fleet->add(s.join(105), s.failure) && s.record().roster.find(5) == nullptr, "a_cluster_that_does_not_answer_cannot_join");
  s.world->add(106, 1, "twin");
  expect(!s.fleet->add(s.join(106), s.failure) && contains(s.failure, "belongs to cluster one"), "a_tag_in_use_is_refused");

  FakeCluster& late = s.world->add(107, 7, "late");
  uint32_t reads = 0;
  s.world->onApplications = [&](uint128_t) { if (++reads == 1) late.applications["Beta"] = 40; };
  s.world->lines.clear();
  expect(s.fleet->add(s.join(107), s.failure) && !s.world->lines.empty() && s.world->lines.back().find("Beta has ID 2") != std::string::npos,
         "an_id_reserved_while_joining_is_reported");
}

static void pushing(const std::string& root)
{
  Scenario s(root, "pushing");
  expect(s.three(), "three_clusters_form_a_fleet");
  FakeCluster& one = s.world->clusters[101];
  FakeCluster& two = s.world->clusters[102];
  FakeCluster& three = s.world->clusters[103];
  three.reachable = false;
  expect(s.fleet->setPathMTU(102, 1440, s.failure) && two.roster.find(2)->pathMTU == 1440 && one.roster.generation == 5, "a_change_does_not_wait_for_a_missing_cluster");
  expect(s.record().members[2].heldGeneration == 4 && s.record().members[2].retry.failures == 1 && s.marked(), "the_missing_one_is_remembered");
  const uint32_t asked = three.asked;
  s.fleet->resume();
  expect(three.asked == asked, "it_is_not_asked_again_at_once");
  s.world->gossip();
  s.world->clockMs += MothershipFleetRetry::firstMs;
  s.fleet->resume();
  expect(three.roster.generation == 5 && s.record().members[2].heldGeneration == 5 && !s.marked(), "the_others_give_it_the_roster_and_say_so");
  expect(!s.fleet->setPathMTU(102, 1200, s.failure) && !s.fleet->setPathMTU(102, 70000, s.failure) && s.record().roster.generation == 5, "an_impossible_mtu_is_refused");
  expect(s.fleet->setSharedIPv4(IPPrefix("198.51.100.0", false, 24), s.failure) && one.roster.sharedIPv4.cidr == 24 &&
             !s.fleet->setSharedIPv4(IPPrefix("198.51.100.0", false, 25), s.failure), "the_shared_ipv4_prefix_is_checked");

  // An older copy of the record must not pass for the current one.
  one.roster.generation = 90;
  s.world->lines.clear();
  expect(s.fleet->setPathMTU(102, 1450, s.failure) && std::any_of(s.world->lines.begin(), s.world->lines.end(), [](const auto& line) {
           return line.find("roster 90") != std::string::npos && line.find("restoreSecretStore") != std::string::npos; }), "a_newer_roster_in_a_cluster_is_reported");

  MothershipFleetRetry retry = {};
  for (uint32_t index = 0; index < 100; ++index) retry.fail(0, MothershipFleetMember::longestRetryMs, "x"_ctv);
  expect(retry.retryAtMs == MothershipFleetMember::longestRetryMs && !retry.due(0, MothershipFleetMember::longestRetryMs) &&
             retry.due(-1'000'000'000, MothershipFleetMember::longestRetryMs), "retries_are_spaced_out_but_bounded");
}

static void draining(const std::string& root)
{
  Scenario s(root, "draining");
  expect(s.three() && s.fleet->drain(103, false, s.failure) && !s.world->clusters[103].advertises, "one_of_several_drains");
  expect(s.fleet->drain(102, false, s.failure), "a_second_one_drains");
  expect(!s.fleet->drain(101, false, s.failure) && contains(s.failure, "--force") && s.world->clusters[101].advertises, "the_last_that_takes_clients_is_kept");
  expect(s.fleet->serve(102, s.failure) && s.fleet->drain(101, false, s.failure) && s.world->clusters[102].advertises, "traffic_moves_to_another_cluster");
  expect(s.fleet->drain(102, true, s.failure) && !s.world->clusters[102].advertises, "force_drains_the_last_one");
  expect(!s.fleet->drain(999, false, s.failure) && contains(s.failure, "not in the fleet"), "only_a_member_can_drain");
  s.world->clusters[102].alive = false;
  expect(s.fleet->serve(102, s.failure) && s.fleet->serve(101, s.failure) && !s.fleet->drain(101, false, s.failure), "a_missing_cluster_does_not_count_as_serving");
}

static void removing(const std::string& root)
{
  Scenario s(root, "removing");
  expect(s.three(), "removal_starts_from_three_clusters");
  FakeCluster& one = s.world->clusters[101];
  FakeCluster& three = s.world->clusters[103];
  three.streams = {stream(3, 1, 5000), stream(3, 2, 0)};
  MothershipFleetRemoval removal = {};
  String reason = {};
  expect(s.fleet->remove(103, false, false, s.failure) && !three.advertises && s.record().members[2].removing && s.marked(), "removal_drains_first");
  s.world->onWait = [&]() { three.streams[0].bytesBehind = three.streams[0].bytesBehind > 1000 ? three.streams[0].bytesBehind - 1000 : 0; };
  int64_t startedMs = s.world->clockMs;
  expect(s.fleet->awaitRemoval(103, 6'000, removal, reason, s.failure) && removal == MothershipFleetRemoval::waiting && contains(reason, "still has writes for one"),
         "a_removal_can_be_left_to_go_on");
  startedMs = s.world->clockMs;
  expect(s.fleet->awaitRemoval(103, 600'000, removal, reason, s.failure) && removal == MothershipFleetRemoval::finished, "it_finishes_once_the_others_have_its_writes");
  expect(three.streams[0].bytesBehind == 0 && s.world->clockMs - startedMs >= MothershipFleet::drainedHoldMs && s.world->clockMs - startedMs < 90'000, "not_before_and_not_long_after");
  MothershipFleetRecord record = s.record();
  expect(record.roster.retired(3) && record.roster.find(3) == nullptr && one.roster.retired(3) && !three.member() && record.leavers.empty() && !s.marked(),
         "its_tag_is_retired_and_it_knows");
  expect(!s.fleet->add(s.join(103), s.failure) && contains(s.failure, "left the fleet"), "it_cannot_come_back_under_the_same_tag");
  expect(!s.fleet->serve(103, s.failure), "a_removed_cluster_cannot_serve");

  // A stream that only the receiver has reported holds it up as well.
  Scenario quiet(root, "quiet");
  expect(quiet.three() && quiet.fleet->remove(103, false, false, quiet.failure), "a_second_removal_starts");
  ProdigyFleetCluster cluster = *quiet.record().roster.find(3);
  ProdigyFleetStatus own = {};
  own.tag = 3;
  own.state = ProdigyFleetClusterState::draining;
  Vector<MothershipFleetClusterView> others;
  MothershipFleetClusterView view = {};
  view.cluster = *quiet.record().roster.find(1);
  view.answered = true;
  view.status.progress.push_back(stream(3, 1, 0));
  others.push_back(view);
  expect(!MothershipFleet::drained(cluster, own, others, reason), "an_unreported_stream_is_not_taken_for_an_empty_one");
  own.progress.push_back(stream(3, 1, 0));
  expect(MothershipFleet::drained(cluster, own, others, reason), "a_reported_and_empty_stream_is_done");
  own.progress[0].bytesBehind = 160;
  expect(!MothershipFleet::drained(cluster, own, others, reason), "a_backlog_of_unknown_age_is_not_done");
  own.progress[0].oldestWaitingMs = MothershipFleet::drainedWaitMs + 1;
  expect(!MothershipFleet::drained(cluster, own, others, reason), "nor_is_an_old_one");
  own.progress[0].oldestWaitingMs = 3'000;
  expect(MothershipFleet::drained(cluster, own, others, reason), "writes_that_the_others_go_on_taking_hold_up_nothing");
  own.progress[0].state = ProdigyCousinStreamState::behind;
  expect(!MothershipFleet::drained(cluster, own, others, reason), "a_stream_past_its_history_is_not_done");
  others[0].answered = false;
  expect(MothershipFleet::drained(cluster, own, others, reason), "a_missing_cluster_holds_up_nothing");
  own.peers.push_back({.tag = 1, .linkUp = true});
  expect(!MothershipFleet::drained(cluster, own, others, reason), "one_that_only_the_leaving_cluster_reaches_counts");
  expect(quiet.fleet->serve(103, quiet.failure) && !quiet.record().members[2].removing && quiet.world->clusters[103].advertises, "serving_takes_a_removal_back");

  // Clients of the other clusters write all the time, and once a second some
  // of it is on its way.
  Scenario busy(root, "busy");
  expect(busy.three(), "clients_go_on_writing");
  FakeCluster& leaver = busy.world->clusters[103];
  leaver.streams = {stream(3, 1, 160), stream(3, 2, 40)};
  for (ProdigyFleetReplicationProgress& progress : leaver.streams) progress.oldestWaitingMs = 900;
  expect(busy.fleet->remove(103, false, false, busy.failure) && busy.fleet->awaitRemoval(103, 120'000, removal, reason, busy.failure) &&
             removal == MothershipFleetRemoval::finished, "a_cluster_leaves_while_clients_write_in_the_others");

  // Interrupted: any later command goes on.
  expect(quiet.fleet->remove(103, false, false, quiet.failure), "a_removal_starts_again");
  for (uint32_t looks = 0; looks < 20 && quiet.record().member(103) != nullptr; ++looks)
  {
    quiet.world->clockMs += 5'000;
    quiet.fleet->resume();
  }
  expect(quiet.record().member(103) == nullptr && !quiet.world->clusters[103].member(), "later_commands_finish_a_removal");
}

static void gone(const std::string& root)
{
  Scenario s(root, "gone");
  expect(s.three(), "loss_starts_from_three_clusters");
  FakeCluster& three = s.world->clusters[103];
  three.streams = {stream(3, 1, 5000)};
  three.alive = false;
  s.world->heardAtMs[{1, 3}] = s.world->heardAtMs[{2, 3}] = s.world->clockMs - 20'000;
  MothershipFleetRemoval removal = {};
  String reason = {};
  expect(s.fleet->remove(103, false, false, s.failure) && s.fleet->continueRemoval(103, removal, reason, s.failure) &&
             removal == MothershipFleetRemoval::waiting && contains(reason, "less than a minute"), "a_short_silence_is_not_a_loss");
  s.world->heardAtMs[{1, 3}] = s.world->heardAtMs[{2, 3}] = s.world->clockMs - 60'000;
  expect(s.fleet->continueRemoval(103, removal, reason, s.failure) && removal == MothershipFleetRemoval::finished && s.record().roster.retired(3), "a_lost_cluster_is_removed_at_once");
  expect(s.record().leavers.size() == 1 && s.marked(), "it_is_still_told_when_it_returns");
  three.alive = true;
  s.world->clockMs += MothershipFleetRetry::firstMs;
  s.fleet->resume();
  expect(!three.member() && s.record().leavers.empty() && !s.marked(), "a_returning_cluster_learns_that_it_left");

  // The other master has just started and has heard nobody yet.
  s.world->clusters[102].alive = false;
  expect(s.fleet->remove(102, false, false, s.failure) && s.fleet->continueRemoval(102, removal, reason, s.failure) && removal == MothershipFleetRemoval::waiting,
         "never_heard_is_checked_twice");
  s.world->clockMs += MothershipFleet::goneHoldMs;
  expect(s.fleet->continueRemoval(102, removal, reason, s.failure) && removal == MothershipFleetRemoval::finished, "and_then_counts_as_lost");

  // This Mothership is the one that is cut off.
  Scenario cut(root, "cut");
  expect(cut.three() && cut.fleet->remove(103, false, false, cut.failure), "a_removal_starts_before_the_link_fails");
  for (auto& [uuid, cluster] : cut.world->clusters) cluster.reachable = false;
  for (uint32_t looks = 0; looks < 100; ++looks)
  {
    cut.world->clockMs += 60'000;
    cut.fleet->resume();
  }
  expect(cut.record().member(103) != nullptr, "a_cut_off_mothership_retires_nobody");
  cut.world->clusters[101].reachable = true;
  expect(cut.fleet->continueRemoval(103, removal, reason, cut.failure) && removal == MothershipFleetRemoval::waiting && contains(reason, "others still reach it"),
         "a_cluster_that_others_reach_is_not_lost");
  expect(cut.fleet->remove(103, false, true, cut.failure) && cut.record().roster.retired(3) && cut.world->clusters[101].roster.retired(3), "now_removes_without_looking");

  Scenario last(root, "last");
  last.world->add(101, 1, "one");
  expect(last.create() && last.fleet->add(last.join(101), last.failure) && !last.fleet->remove(101, false, false, last.failure) &&
             last.fleet->remove(101, true, false, last.failure) && last.fleet->continueRemoval(101, removal, reason, last.failure) &&
             removal == MothershipFleetRemoval::finished && !last.world->clusters[101].member(), "the_last_cluster_can_leave_too");
}

static void applications(const std::string& root)
{
  Scenario s(root, "applications");
  expect(s.three(), "ids_start_from_three_clusters");
  FakeCluster& one = s.world->clusters[101];
  FakeCluster& two = s.world->clusters[102];
  FakeCluster& three = s.world->clusters[103];
  three.reachable = false;
  const auto reserve = [&](uint64_t uuid, const char *name, uint16_t requested, ApplicationIDReserveResponse& reply, bool create = true) {
    ApplicationIDReserveRequest request = {};
    bool handled = false;
    request.applicationName.assign(name);
    request.requestedApplicationID = requested;
    request.createIfMissing = create;
    s.failure.clear();
    return s.fleet->reserveApplication(uuid, request, reply, handled, s.failure) && handled;
  };
  ApplicationIDReserveResponse reply = {};
  expect(reserve(101, "Alpha", 0, reply) && reply.success && reply.created && reply.applicationID == 1 && one.applications["Alpha"] == 1, "a_new_application_gets_the_fleets_id");
  two.applications["Local"] = 2; // behind this Mothership's back
  expect(reserve(102, "Beta", 0, reply) && reply.success && reply.applicationID == 3 && s.record().applicationID("Local"_ctv) == 2, "ids_that_a_cluster_holds_are_avoided_and_taken_over");
  expect(reserve(102, "Alpha", 0, reply) && reply.applicationID == 1 && two.applications["Alpha"] == 1, "the_same_name_has_the_same_id_everywhere");
  expect(reserve(101, "Alpha", 9, reply) && !reply.success && contains(reply.failure, "has ID 1"), "another_id_for_a_known_name_is_refused");
  expect(reserve(101, "Gamma", 3, reply) && !reply.success && contains(reply.failure, "belongs to application Beta") && s.record().applicationID("Gamma"_ctv) == 0,
         "an_id_of_another_application_is_refused");
  expect(!reserve(103, "Delta", 0, reply) && s.record().applicationID("Delta"_ctv) == 0, "a_new_name_needs_the_cluster_that_reserves_it");
  expect(reserve(101, "Delta", 0, reply) && reply.success, "a_missing_cluster_holds_up_no_other");
  one.applications["Mine"] = 3;
  expect(reserve(101, "Mine", 0, reply) && !reply.success && contains(reply.failure, "belongs to application Beta"), "a_late_conflict_is_reported_not_renumbered");
  uint16_t id = 0;
  expect(s.fleet->reserveName("Beta"_ctv, id, s.failure) && id == 3, "a_known_name_is_found_without_a_cluster");
  two.applications["Late"] = 9;
  expect(s.fleet->reserveName("Late"_ctv, id, s.failure) && id == 9 && s.record().applicationID("Late"_ctv) == 9, "one_that_only_a_cluster_knows_is_taken_over");
  two.applications["Later"] = 5;
  expect(s.fleet->reserveName("Epsilon"_ctv, id, s.failure) && id == 6 && reserve(102, "Epsilon", 0, reply) && reply.applicationID == 6 &&
             two.applications["Epsilon"] == 6, "a_new_name_is_reserved_before_any_cluster_has_it");
  one.applications["Other"] = 9;
  expect(!s.fleet->reserveName("Other"_ctv, id, s.failure) && id == 0 && contains(s.failure, "belongs to application Late") &&
             !s.fleet->reserveName("not valid"_ctv, id, s.failure) && id == 0, "a_conflict_and_a_bad_name_are_refused_there_too");
  expect(!reserve(101, "Alpha", 0, reply, false) && !reserve(555, "Alpha", 0, reply), "lookups_and_other_clusters_are_left_alone");
}

static MothershipProdigyCluster registered(const char *name)
{
  MothershipProdigyCluster cluster = {};
  cluster.name.assign(name);
  cluster.deploymentMode = MothershipClusterDeploymentMode::local;
  MothershipProdigyClusterControl control = {};
  control.kind = MothershipClusterControlKind::unixSocket;
  control.path.snprintf<"/tmp/prodigy-fleet-{}.sock"_ctv>(cluster.name);
  cluster.controls.push_back(control);
  MothershipProdigyClusterMachineSchema schema = {};
  schema.schema = "local-dev"_ctv;
  schema.kind = MachineConfig::MachineKind::bareMetal;
  cluster.machineSchemas.push_back(schema);
  cluster.bgp.specified = true;
  cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
  cluster.datacenterFragment = 0;
  return cluster;
}

static void tags(const std::string& root)
{
  Scenario s(root, "tags");
  MothershipProdigyCluster one = {}, two = {}, three = {}, four = {};
  expect(s.registry->createCluster(registered("one"), &one, &s.failure) && s.registry->createCluster(registered("two"), &two, &s.failure) &&
             s.registry->createCluster(registered("three"), &three, &s.failure) && three.datacenterFragment == 3, "clusters_made_before_the_fleet_have_tags");
  if (failures) std::fprintf(stderr, "%s\n", s.failure.c_str());
  // The simulated clusters are keyed by the low half of a UUID.
  const auto enter = [&](const MothershipProdigyCluster& cluster) {
    FakeCluster& fake = s.world->clusters[uint64_t(cluster.clusterUUID)];
    fake.uuid = cluster.clusterUUID;
    MothershipFleetJoin join = {};
    join.clusterUUID = cluster.clusterUUID;
    join.name.assign(cluster.name);
    join.tag = cluster.datacenterFragment;
    return s.fleet->add(join, s.failure);
  };
  expect(s.create() && enter(one) && enter(two) && enter(three) && s.record().roster.find(3)->clusterUUID == three.clusterUUID, "they_join_with_the_tags_they_have");
  expect(!s.registry->removeCluster("three"_ctv, &s.failure) && contains(s.failure, "removeFleetCluster three"), "a_member_is_not_destroyed_before_it_leaves");
  expect(s.fleet->remove(three.clusterUUID, false, true, s.failure), "it_leaves");
  MothershipProdigyCluster kept = {};
  expect(s.registry->getCluster("three"_ctv, kept, &s.failure) && s.registry->persistClusterMutation(kept, &kept, &s.failure) && kept.datacenterFragment == 3,
         "a_cluster_that_left_runs_on_with_its_tag");
  expect(s.registry->removeCluster("three"_ctv, &s.failure) && s.registry->forgetFleetLeaver(three.clusterUUID, &s.failure) && s.record().leavers.empty(), "then_it_can_be_destroyed");
  expect(s.registry->createCluster(registered("four"), &four, &s.failure) && four.datacenterFragment == 4, "its_tag_is_never_given_out_again");
  MothershipProdigyCluster wants = registered("wants");
  wants.datacenterFragment = 3;
  expect(!s.registry->createCluster(wants, nullptr, &s.failure) && contains(s.failure, "left the fleet"), "not_even_on_request");

  bool created = true;
  MothershipFleetRecord again = {};
  const IPPrefix aggregate = s.record().roster.aggregate;
  expect(s.registry->createFleet(aggregate, {}, again, created, &s.failure) && !created && again.roster.fleetUUID == s.record().roster.fleetUUID &&
             !s.registry->createFleet(aggregate, IPPrefix("203.0.113.0", false, 24), again, created, &s.failure) && contains(s.failure, "setFleetSharedIPv4") &&
             !s.registry->createFleet(IPPrefix("2602:fb00::", true, 40), {}, again, created, &s.failure), "creating_the_fleet_again_changes_nothing");

  const auto usable = [&](const char *address, uint8_t cidr) {
    s.failure.clear();
    return s.registry->requireOutsideFleetAddresses(IPPrefix(address, true, cidr), &s.failure);
  };
  expect(!usable("2602:fac0:1:ffff::7", 128) && contains(s.failure, "reserved for the fleet") && !usable("2602:fac0:9:ffff::", 64) &&
             usable("2602:fac0:1:fffe::7", 128) && usable("2602:fac0:1::", 48) && usable("2001:db8:1:ffff::7", 128),
         "only_the_last_64_of_a_slice_is_kept_free");

  // A second Mothership has the fleet's copy but not every cluster's record.
  Scenario other(root, "other");
  expect(other.registry->restoreFleet(s.record(), &other.failure), "another_mothership_takes_the_fleet");
  MothershipProdigyCluster fresh = {};
  expect(other.registry->createCluster(registered("fresh"), &fresh, &other.failure) && fresh.datacenterFragment == 4, "tags_of_clusters_it_does_not_hold_are_avoided");
  MothershipProdigyCluster foreign = one;
  foreign.name.assign("foreign"_ctv);
  foreign.clusterUUID ^= 1;
  expect(!other.registry->restoreClusterRecord(foreign, &other.failure) && other.registry->restoreClusterRecord(one, &other.failure), "a_restored_cluster_must_be_the_fleets");
}

int main(void)
{
  std::string scratch = prodigyTestScratchTemplate("prodigy-mothership-fleet-XXXXXX");
  if (::mkdtemp(scratch.data()) == nullptr) return 1;
  records(scratch);
  adding(scratch);
  pushing(scratch);
  draining(scratch);
  removing(scratch);
  gone(scratch);
  applications(scratch);
  tags(scratch);
  std::error_code error = {};
  std::filesystem::remove_all(scratch, error);
  std::printf("%s\n", failures == 0 ? "prodigy_mothership_fleet_unit: all passed" : "prodigy_mothership_fleet_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
