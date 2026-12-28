// How a release reaches the clusters of a fleet once Mothership has given it to
// one of them.

#include "prodigy_fleet_world.h"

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
  world[1].fits = 2;
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10))});
  expect(world.until(120, [&] { return world[2].healthy(10) && world[3].healthy(10); }) > 0, "a_cluster_without_room_holds_up_nobody");
  expect(world[1].is(ProdigyFleetReleaseState::refused) && world[1].row().detail.size() > 0, "a_cluster_without_room_says_so");
  world[1].fits = 9;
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
  Operator other;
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
  world[2].fits = 2;
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 20, moved)});
  const DeploymentPlan before = release(blob, {1}, 10, true).plan;
  const DeploymentFleet shared = world[2].releases->current(before);
  expect(shared.valid() && shared.replicatesWith(1) && shared.replicatesWith(2) && !shared.includes(3), "a_leaving_cluster_replicates_with_the_new_scope");
  world.run(3 * 3600);
  expect(world[1].stops == 0 && world[1].servesClients && world[1].is(ProdigyFleetReleaseState::leaving), "the_old_cluster_serves_until_the_new_one_runs");
  world[2].fits = 9;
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
  world.run(20, [&] { world[1].wrote(2, 500, 60'000); });
  expect(world[1].stops == 0, "nor_does_a_backlog_that_is_older");
  // Clients of other clusters go on writing, so something is always on its way.
  world.run(20, [&] { world[1].wrote(2, 500, 3'000); });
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

// Stopping takes a while, and what comes in between must not leave half an
// application behind.
static void leavesForGood(void)
{
  World world(2);
  const String blob = image('p', 1000);
  ProdigyFleetCredentials set = {};
  set.credentials.push_back(credential("mail", 10, "one"));
  world[1].hold(blob);
  world[1].stopsTakeMs = 60'000;
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10)),
                    world.mothership.sign(ProdigyFleetEntryKind::credentials, 10, set)});
  world.until(300, [&] { return world[1].healthy(10) && world[2].healthy(10); });
  ProdigyFleetRelease moved = release(blob, {2}, 10);
  moved.leaving.push_back(1);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 20, moved)});
  expect(world.until(60, [&] { return world[1].is(ProdigyFleetReleaseState::stopping); }) >= 0 && world[1].releases->stopping(app),
         "a_cluster_says_that_it_is_stopping");
  world[1].newMaster();
  world.connect(1);
  expect(world[1].releases->stopping(app), "the_next_master_knows_it");
  // A rotation is not for a cluster that is stopping.
  set.credentials[0] = credential("mail", 20, "two");
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::credentials, 20, set)});
  world.run(10);
  expect(world[1].credentialUpdates == 1 && world[2].credentialUpdates == 2, "it_takes_no_rotation_while_it_stops");
  world[1].credentialsRefused = true;
  world.run(120);
  expect(world[1].deployments.empty() && world[1].is(ProdigyFleetReleaseState::stopping) && !world[1].credentialSet.credentials.empty(),
         "it_is_not_done_before_its_credentials_are_gone");
  world[1].credentialsRefused = false;
  world.run(120);
  expect(world[1].credentialSet.credentials.empty() && world[1].releases->progress.empty() && world[1].stops == 1 &&
         world[1].releases->catalogue.entries.size() == 1, "it_keeps_none_of_its_secrets");

  // It is wanted back while it stops: it ends first, then starts afresh.
  world[2].stopsTakeMs = 60'000;
  ProdigyFleetRelease back = release(blob, {1}, 10);
  back.leaving.push_back(2);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 30, back)});
  expect(world.until(600, [&] { return world[2].is(ProdigyFleetReleaseState::stopping); }) > 0 && world[1].healthy(30), "it_moves_back");
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 40, release(blob, {}, 10))});
  world.run(10);
  expect(world[2].is(ProdigyFleetReleaseState::stopping) && world[2].admissions == 1, "what_is_being_stopped_ends_first");
  expect(world.until(600, [&] { return world[2].healthy(40); }) > 0 && world[2].admissions == 2 && world[2].servesClients &&
         world[1].admissions == 2, "then_it_starts_afresh");
  world.run(60);
  expect(world[1].healthy(40) && world[1].admissions == 2, "and_the_other_runs_on");
}

// A new master does not find its deployments at once, and must not take that
// for their absence.
static void leavesUnderANewMaster(void)
{
  World world(2);
  const String blob = image('w', 1000);
  ProdigyFleetCredentials set = {};
  set.credentials.push_back(credential("mail", 10, "one"));
  for (uint8_t tag = 1; tag <= 2; ++tag) world[tag].shardGroups = 1;
  world[1].hold(blob);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 10, release(blob, {}, 10, true)),
                    world.mothership.sign(ProdigyFleetEntryKind::credentials, 10, set)});
  world.until(300, [&] { return world[1].healthy(10) && world[2].healthy(10); });
  ProdigyFleetRelease moved = release(blob, {2}, 10, true);
  moved.leaving.push_back(1);
  world[1].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 20, moved)});
  world.run(60, [&] { world[1].wrote(2, 500); });
  expect(world[1].is(ProdigyFleetReleaseState::leaving) && world[1].stops == 0, "a_cluster_waits_to_leave");
  auto takeover = [&](int64_t seconds) {
    world[1].newMaster();
    world.connect(1);
    world[1].learning = true;
    world.run(seconds, [&] { world[1].wrote(2, 500); });
    world[1].learning = false;
  };
  takeover(60);
  expect(world[1].is(ProdigyFleetReleaseState::leaving) && !world[1].credentialSet.credentials.empty(), "a_new_master_takes_nothing_for_gone");
  world.run(60, [&] { world[1].wrote(2, 500); });
  expect(world[1].stops == 0 && world[1].is(ProdigyFleetReleaseState::leaving), "and_keeps_data_that_the_other_cluster_lacks");

  world[1].stopsTakeMs = 300'000;
  world.until(60, [&] { world[1].wrote(2, 0); return world[1].stops == 1; });
  takeover(60);
  expect(world[1].is(ProdigyFleetReleaseState::stopping) && !world[1].credentialSet.credentials.empty(), "nor_one_that_is_being_stopped");
  // Wanted back meanwhile, it still ends first.
  world[2].publish({world.mothership.sign(ProdigyFleetEntryKind::release, 30, release(blob, {}, 10, true))});
  takeover(60);
  expect(world[1].is(ProdigyFleetReleaseState::stopping) && world[1].admissions == 1, "also_when_it_is_wanted_back");
  world.run(600);
  expect(world[1].healthy(30) && world[1].admissions == 2, "then_it_ends_and_starts_afresh");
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
  leavesForGood();
  leavesUnderANewMaster();
  plansAlone();
  reports();
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_releases_unit: all passed" : "prodigy_fleet_releases_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
