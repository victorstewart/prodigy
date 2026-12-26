// The shared contracts of a fleet of clusters: addresses, the signed roster,
// key derivation, the fleet link handshake and its messages, and the bodies
// that containers exchange.

#include <prodigy/fleet.link.h>
#include <prodigy/fleet.container.wire.h>
#include <prodigy/version.gates.h>
#include <cstdio>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

static IPPrefix prefix(const char *address, bool is6, uint8_t cidr)
{
  IPPrefix value = {};
  value.network = IPAddress(address, is6);
  value.cidr = cidr;
  return value;
}

struct Fleet {
  ProdigyFleetRoster roster;
  ProdigyManagementStaticKey keys[3];

  Fleet()
  {
    roster.fleetUUID = 77;
    roster.generation = 5;
    roster.aggregate = prefix("2001:db8::", true, 40);
    roster.aggregate.network.v6[0] = 0x26; // a global unicast aggregate
    roster.sharedIPv4 = prefix("198.51.100.0", false, 24);
    for (uint8_t index = 0; index < 3; ++index)
    {
      ProdigyFleetCluster cluster = {};
      prodigyManagementGenerateStaticKey(keys[index]);
      cluster.tag = uint8_t(index + 1);
      cluster.clusterUUID = 100 + index;
      cluster.name.assign(index == 0 ? "one" : index == 1 ? "two" : "three");
      cluster.state = index == 0 ? ProdigyFleetClusterState::serving : ProdigyFleetClusterState::joining;
      cluster.publicKey = keys[index].publicKey;
      roster.clusters.push_back(cluster);
    }
  }
};

static bool addressIs(const IPAddress& address, const char *text)
{
  return address.equals(IPAddress(text, true));
}

static void addresses(void)
{
  Fleet fleet;
  IPPrefix slice = {};
  IPAddress gateway = {}, link = {};
  expect(prodigyFleetSlice(fleet.roster.aggregate, 2, slice) && slice.cidr == 48 && addressIs(slice.network, "2601:db8:2::"), "slice_is_the_tag_48");
  expect(prodigyFleetSlice(fleet.roster.aggregate, 0, slice) && addressIs(slice.network, "2601:db8::"), "tag_zero_is_the_shared_slice");
  expect(prodigyFleetGatewayAddress(fleet.roster.aggregate, 255, gateway) && addressIs(gateway, "2601:db8:ff:ffff::1"), "gateway_address");
  expect(prodigyFleetLinkAddress(fleet.roster.aggregate, 1, link) && addressIs(link, "2601:db8:1:ffff::2"), "link_address");
  expect(!prodigyFleetGatewayAddress(fleet.roster.aggregate, 0, gateway), "the_shared_slice_has_no_gateway");
  IPPrefix narrow = fleet.roster.aggregate;
  narrow.cidr = 48;
  expect(!prodigyFleetSlice(narrow, 1, slice), "only_a_40_holds_slices");
  fleet.roster.clusters[1].pathMTU = 1420;
  expect(prodigyFleetInnerMTU(fleet.roster.clusters[0], fleet.roster.clusters[1]) == 1364 &&
         prodigyFleetInnerMTU(fleet.roster.clusters[0], fleet.roster.clusters[2]) == 1444, "inner_mtu_takes_the_smaller_path");
}

static void rosters(void)
{
  Fleet fleet;
  String failure = {};
  expect(prodigyFleetRosterValid(fleet.roster, &failure), "a_plain_roster_is_valid");
  expect(fleet.roster.nextTag() == 4, "next_tag_is_the_lowest_unused");

  ProdigyFleetRoster next = fleet.roster;
  next.generation = 6;
  next.clusters.erase(next.clusters.begin() + 1);
  expect(!prodigyFleetRosterSucceeds(fleet.roster, next), "a_cluster_cannot_leave_without_retiring_its_tag");
  next.retire(2);
  expect(prodigyFleetRosterSucceeds(fleet.roster, next, &failure) && next.nextTag() == 4, "a_retired_tag_is_not_given_again");
  ProdigyFleetRoster revived = next;
  revived.generation = 7;
  revived.clusters[1].tag = 2;
  expect(!prodigyFleetRosterValid(revived), "a_cluster_cannot_take_a_retired_tag");
  revived = fleet.roster;
  revived.generation = 7;
  expect(!prodigyFleetRosterSucceeds(next, revived), "a_retired_tag_cannot_come_back");
  ProdigyFleetRoster full = next;
  for (uint32_t tag = 1; tag <= 255; ++tag)
    if (full.find(uint8_t(tag)) == nullptr) full.retire(uint8_t(tag));
  expect(full.nextTag() == 0, "tags_can_run_out");

  next = fleet.roster;
  expect(!prodigyFleetRosterSucceeds(fleet.roster, next), "the_same_generation_does_not_succeed_itself");
  next.generation = 6;
  next.clusters[0].clusterUUID = 999;
  expect(!prodigyFleetRosterSucceeds(fleet.roster, next), "a_tag_cannot_move_to_another_cluster");
  next = fleet.roster;
  next.generation = 6;
  next.clusters[0].state = ProdigyFleetClusterState::joining;
  expect(!prodigyFleetRosterSucceeds(fleet.roster, next), "a_serving_cluster_cannot_join_again");
  next.clusters[0].state = ProdigyFleetClusterState::draining;
  expect(prodigyFleetRosterSucceeds(fleet.roster, next), "a_serving_cluster_can_drain");

  next = fleet.roster;
  next.clusters[2].publicKey = next.clusters[0].publicKey;
  expect(!prodigyFleetRosterValid(next), "clusters_do_not_share_a_key");
  next = fleet.roster;
  next.clusters[2].tag = 1;
  expect(!prodigyFleetRosterValid(next), "clusters_are_ordered_by_unique_tag");
}

static void signatures(void)
{
  Fleet fleet;
  std::array<uint8_t, 32> privateKey = {}, publicKey = {}, otherPrivate = {}, otherPublic = {};
  ProdigySignedFleetRoster envelope = {};
  ProdigyFleetRoster roster = {};
  expect(prodigyFleetGenerateSigningKey(privateKey, publicKey) && prodigyFleetGenerateSigningKey(otherPrivate, otherPublic) &&
         prodigySignFleetRoster(fleet.roster, privateKey, envelope), "a_roster_is_signed");
  expect(prodigyVerifyFleetRoster(envelope, publicKey, roster) && roster.generation == 5 && roster.clusters.size() == 3 &&
         roster.clusters[2].name.equals("three"_ctv) && roster.clusters[2].publicKey == fleet.keys[2].publicKey, "a_signed_roster_round_trips");
  expect(!prodigyVerifyFleetRoster(envelope, otherPublic, roster) && roster.clusters.empty(), "another_fleets_key_is_refused");
  ProdigySignedFleetRoster changed = envelope;
  changed.bytes.data()[changed.bytes.size() / 2] ^= 1;
  expect(!prodigyVerifyFleetRoster(changed, publicKey, roster), "changed_bytes_are_refused");
  changed = envelope;
  changed.signature[0] ^= 1;
  expect(!prodigyVerifyFleetRoster(changed, publicKey, roster), "a_changed_signature_is_refused");
  fleet.roster.generation = 0;
  expect(!prodigySignFleetRoster(fleet.roster, privateKey, changed), "an_invalid_roster_is_never_signed");
}

static void keys(void)
{
  Fleet fleet;
  ProdigyFleetRouting one = {}, two = {}, three = {};
  expect(prodigyBuildFleetRouting(fleet.roster, 1, fleet.keys[0].privateKey, one) &&
         prodigyBuildFleetRouting(fleet.roster, 2, fleet.keys[1].privateKey, two) &&
         prodigyBuildFleetRouting(fleet.roster, 3, fleet.keys[2].privateKey, three), "routing_is_built_for_each_cluster");
  expect(one.routes.size() == 2 && one.routes[0].tag == 2 && one.routes[1].tag == 3 && addressIs(one.routes[0].gateway, "2601:db8:2:ffff::1") &&
         addressIs(one.gateway, "2601:db8:1:ffff::1") && one.routes[0].innerMTU == 1444, "routing_names_the_other_clusters");
  expect(one.routes[0].sendSecret == two.routes[0].receiveSecret && one.routes[0].receiveSecret == two.routes[0].sendSecret, "both_ends_derive_the_same_secrets");
  expect(one.routes[0].sendSecret != one.routes[0].receiveSecret && one.routes[0].sendSecret != one.routes[1].sendSecret &&
         three.routes[0].sendSecret != three.routes[1].sendSecret, "each_direction_and_pair_has_its_own_secret");
  std::array<uint8_t, SWITCHBOARD_FLEET_WRAP_KEY_BYTES> now = {}, same = {}, later = {};
  const int64_t clock = 1'900'000'000'000;
  expect(prodigyFleetWrapKey(one.routes[0].sendSecret, prodigyFleetWrapEpoch(clock), now) &&
         prodigyFleetWrapKey(two.routes[0].receiveSecret, prodigyFleetWrapEpoch(clock), same) &&
         prodigyFleetWrapKey(one.routes[0].sendSecret, prodigyFleetWrapEpoch(clock + prodigyFleetWrapEpochMs), later) &&
         now == same && now != later, "wrapper_keys_agree_and_change_with_the_epoch");
  String bytes = {};
  ProdigyFleetRouting decoded = {};
  BitseryEngine::serialize(bytes, one);
  expect(BitseryEngine::deserializeSafe(bytes, decoded) && decoded.routes.size() == 2 && decoded.routes[1].sendSecret == one.routes[1].sendSecret,
         "routing_round_trips");
  expect(!prodigyBuildFleetRouting(fleet.roster, 9, fleet.keys[0].privateKey, one) && one.routes.empty(), "a_cluster_outside_the_fleet_has_no_routing");
}

static bool handshake(const ProdigyFleetLinkBinding& dialer, const ProdigyFleetLinkBinding& listener, uint8_t listenerTag,
                      uint64_t dialerMs, uint64_t listenerMs)
{
  ProdigyAegisSession d, l;
  std::array<uint8_t, prodigyFleetLinkHelloBytes> hello = {};
  std::array<uint8_t, PRODIGY_NOISE_HANDSHAKE_BYTES> reply = {};
  if (!prodigyFleetLinkClientHello(d, dialer, dialerMs, hello)) return false;
  if (prodigyFleetLinkClaimedTag(hello.data(), hello.size(), listenerTag, listenerMs) == 0) return false;
  if (!prodigyFleetLinkServerAccept(l, listener, hello.data(), hello.size(), listenerMs, reply)) return false;
  String toListener = {}, toDialer = {};
  if (!prodigyManagementClientFinish(d, reply.data(), reply.size(), toListener) ||
      !prodigyManagementVerifyConfirmation(l, toListener.data(), toListener.size()) ||
      !l.encrypt(ProdigyAegisSession::Record::confirmation, nullptr, 0, toDialer) ||
      !prodigyManagementVerifyConfirmation(d, toDialer.data(), toDialer.size())) return false;
  return d.authenticated() && l.authenticated();
}

static void links(void)
{
  Fleet fleet;
  const uint64_t clock = 1'900'000'000'000;
  ProdigyFleetLinkBinding one = {}, two = {}, three = {};
  expect(prodigyFleetLinkBind(fleet.roster, 1, 2, fleet.keys[0].privateKey, one) &&
         prodigyFleetLinkBind(fleet.roster, 2, 1, fleet.keys[1].privateKey, two) && one.dialerTag == 1 && two.dialerTag == 1, "the_lower_tag_dials");
  expect(handshake(one, two, 2, clock, clock + 1'000), "two_clusters_authenticate");
  expect(!handshake(one, two, 2, clock, clock + 10 * 60 * 1000), "a_stale_hello_is_refused");
  expect(!handshake(one, two, 3, clock, clock), "a_hello_for_another_cluster_is_refused");
  // Cluster 3 claims to be cluster 1.
  prodigyFleetLinkBind(fleet.roster, 3, 2, fleet.keys[2].privateKey, three);
  ProdigyFleetLinkBinding forged = three;
  forged.dialerTag = 1;
  forged.listenerTag = 2;
  forged.dialerPublicKey = one.dialerPublicKey;
  forged.listenerPublicKey = one.listenerPublicKey;
  expect(!handshake(forged, two, 2, clock, clock), "a_cluster_cannot_claim_another_tag");
  ProdigyFleetRoster other = fleet.roster;
  other.fleetUUID = 78;
  prodigyFleetLinkBind(other, 1, 2, fleet.keys[0].privateKey, forged);
  expect(!handshake(forged, two, 2, clock, clock), "another_fleet_is_refused");
  expect(!prodigyFleetLinkBind(fleet.roster, 1, 2, fleet.keys[2].privateKey, forged), "a_key_that_is_not_in_the_roster_binds_nothing");
}

static void mirrors(void)
{
  ProdigyFleetMirror<ProdigyFleetPairing> mirror;
  ProdigyFleetWanted all = {};
  all.generation = 3;
  all.upserts.push_back({.secret = 1, .service = 10});
  all.upserts.push_back({.secret = 2, .service = 20});
  String bytes = {};
  ProdigyFleetWanted decoded = {};
  BitseryEngine::serialize(bytes, all);
  expect(BitseryEngine::deserializeSafe(bytes, decoded) && mirror.apply(decoded) && mirror.entries.size() == 2 && mirror.generation == 3, "a_whole_set_is_applied");
  ProdigyFleetWanted change = {};
  change.base = 3;
  change.generation = 4;
  change.removals.push_back(1);
  change.upserts.push_back({.secret = 5, .service = 50});
  expect(mirror.apply(change) && mirror.entries.size() == 2 && mirror.entries.contains(5) && !mirror.entries.contains(1), "a_change_is_applied");
  expect(!mirror.apply(change) && mirror.generation == 4, "a_change_to_another_generation_is_refused");
  change.base = 4;
  change.generation = 5;
  change.upserts[0].secret = 0;
  expect(!mirror.apply(change) && mirror.entries.contains(5), "a_bad_change_changes_nothing");
  all.generation = 1;
  expect(mirror.apply(all) && mirror.generation == 1 && mirror.entries.contains(1) && !mirror.entries.contains(5), "a_whole_set_replaces_what_was_held");
}

static void publishers(void)
{
  ProdigyFleetPublisher<ProdigyFleetPairing> publisher(300);
  ProdigyFleetMirror<ProdigyFleetPairing> mirror;
  Vector<ProdigyFleetPairing> wanted;
  uint32_t messages = 0, parts = 0;
  bool applied = true;
  auto send = [&](ProdigyFleetWanted& delta) {
    String bytes = {};
    ProdigyFleetWanted decoded = {};
    BitseryEngine::serialize(bytes, delta);
    applied = applied && BitseryEngine::deserializeSafe(bytes, decoded) && mirror.apply(decoded);
    ++messages;
    parts += delta.more;
  };
  publisher.publish(wanted, send);
  expect(messages == 1 && applied && mirror.complete && mirror.entries.empty(), "an_empty_set_is_still_stated_once");
  publisher.publish(wanted, send);
  expect(messages == 1, "an_unchanged_set_sends_nothing");
  for (uint32_t key = 1; key <= 40; ++key) wanted.push_back({.secret = key, .service = key});
  publisher.publish(wanted, send);
  expect(applied && mirror.complete && mirror.entries.size() == 40 && parts > 1 && messages == 2 + parts, "a_large_set_goes_out_in_parts");
  wanted[3].service = 99;
  wanted.erase(wanted.begin() + 10, wanted.begin() + 40);
  messages = parts = 0;
  publisher.publish(wanted, send);
  expect(applied && mirror.complete && messages == 1 + parts && mirror.entries.size() == 10 && mirror.entries[4].service == 99 &&
         mirror.generation == publisher.generation(), "a_changed_set_sends_only_the_difference");
  ProdigyFleetPublisher<ProdigyFleetPairing> again;
  again.publish(wanted, send);
  expect(applied && mirror.generation == 1 && mirror.entries.size() == 10, "a_new_connection_starts_over");
}

static void domains(void)
{
  std::array<uint8_t, 32> privateKey = {}, publicKey = {};
  std::array<uint8_t, 64> signature = {};
  String bytes = {};
  bytes.assign("release"_ctv);
  expect(prodigyFleetGenerateSigningKey(privateKey, publicKey) && prodigyFleetSign("prodigy/fleet/a", bytes, privateKey, signature) &&
         prodigyFleetVerify("prodigy/fleet/a", bytes, publicKey, signature), "signed_bytes_verify");
  expect(!prodigyFleetVerify("prodigy/fleet/b", bytes, publicKey, signature), "a_signature_of_another_kind_is_refused");
  bytes.append("s"_ctv);
  expect(!prodigyFleetVerify("prodigy/fleet/a", bytes, publicKey, signature), "changed_bytes_are_refused");
}

static void queries(void)
{
  std::array<uint8_t, prodigyFleetQueryBytes> query = {};
  uint64_t generation = 0;
  prodigyFleetWriteQuery(3, 1, 0x0102030405060708, query);
  expect(prodigyFleetReadQuery(query.data(), query.size(), 1, generation) == 3 && generation == 0x0102030405060708, "a_roster_query_round_trips");
  expect(prodigyFleetReadQuery(query.data(), query.size(), 2, generation) == 0 && generation == 0, "a_query_for_another_cluster_is_ignored");
  query[7] = 1;
  expect(prodigyFleetReadQuery(query.data(), query.size(), 1, generation) == 0, "a_malformed_query_is_ignored");
}

static void containers(void)
{
  ProdigyFleetContainerNotice notice = {}, decoded = {};
  notice.localTag = 2;
  notice.historyPercent = 25;
  notice.rosterGeneration = 0x0102030405060708;
  notice.retiredTags[0] = 1u << 3;
  notice.clusters.push_back({1, ProdigyFleetClusterState::serving, true, true});
  notice.clusters.push_back({2, ProdigyFleetClusterState::joining, true, false});
  String body = {};
  expect(prodigyEncodeFleetContainerNotice(notice, body) && body.size() == 52 && body.data()[4] == 8 && body.data()[12] == 8, "the_container_notice_has_its_documented_layout");
  expect(prodigyDecodeFleetContainerNotice(body.data(), body.size(), decoded) && decoded.retired(3) && decoded.clusters.size() == 2 &&
         decoded.clusters[0].replicates && decoded.rosterGeneration == notice.rosterGeneration, "the_container_notice_round_trips");
  expect(!prodigyDecodeFleetContainerNotice(body.data(), body.size() - 1, decoded) && decoded.localTag == 0, "a_cut_container_notice_is_refused");
  notice.retiredTags[0] |= 1u << 1;
  expect(!prodigyEncodeFleetContainerNotice(notice, body), "a_retired_cluster_is_not_listed");
  ProdigyFleetContainerNotice last = notice;
  last.retiredTags[0] = 1u << 2;
  last.clusters.clear();
  last.clusters.push_back({1, ProdigyFleetClusterState::serving, true, false});
  expect(prodigyEncodeFleetContainerNotice(last, body) && prodigyDecodeFleetContainerNotice(body.data(), body.size(), decoded) &&
         decoded.retired(decoded.localTag), "a_removed_cluster_tells_its_containers_once");
  last.clusters[0].replicates = true;
  expect(!prodigyEncodeFleetContainerNotice(last, body), "a_removed_cluster_replicates_with_none");

  ProdigyCousinProgress progress = {2, 1, ProdigyCousinStreamState::streaming, 4096, 250}, back = {};
  expect(prodigyEncodeCousinProgress(progress, body) && body.size() == 20 && prodigyDecodeCousinProgress(body.data(), body.size(), back) &&
         back.bytesBehind == 4096 && back.oldestWaitingMs == 250 && !back.caughtUp(), "cousin_progress_round_trips");
  progress.toTag = 2;
  expect(!prodigyEncodeCousinProgress(progress, body), "a_stream_has_two_clusters");
}

static void wrappers(void)
{
  static_assert(sizeof(struct switchboard_fleet_wrap) == 8);
  static_assert(SWITCHBOARD_FLEET_WRAP_OVERHEAD == 40 + 8 + sizeof(struct switchboard_fleet_wrap));
  bool inRange = true;
  for (uint32_t hash : {0u, 1u, 0xffffu, 0xffffffffu, 0x12345678u}) inRange &= switchboardFleetWrapSourcePort(hash) >= SWITCHBOARD_FLEET_WRAP_SOURCE_PORT_FIRST;
  expect(inRange, "source_ports_stay_in_the_dynamic_range");
  uint8_t source[16] = CONTAINER_NETWORK_SUBNET6, destination[16] = CONTAINER_NETWORK_SUBNET6;
  source[11] = 1;
  destination[11] = 2;
  expect(switchboardFleetWrapContainerAddressesValid(1, 2, source, destination), "a_container_packet_between_its_two_clusters_is_admitted");
  expect(!switchboardFleetWrapContainerAddressesValid(3, 2, source, destination) && !switchboardFleetWrapContainerAddressesValid(1, 3, source, destination) &&
         !switchboardFleetWrapContainerAddressesValid(1, 1, source, source), "a_container_packet_of_other_clusters_is_not");
  destination[0] = 0x20;
  expect(!switchboardFleetWrapContainerAddressesValid(1, 2, source, destination), "a_public_destination_is_not");
}

static void plans(void)
{
  DeploymentPlan plan = {}, decoded = {};
  String before = {}, bytes = {};
  BitseryEngine::serialize(before, plan);
  plan.fleet.scope = DeploymentFleetScope::named;
  plan.fleet.replicate = true;
  plan.fleet.tags.push_back(1);
  plan.fleet.tags.push_back(3);
  BitseryEngine::serialize(bytes, plan);
  expect(BitseryEngine::deserializeSafe(bytes, decoded) && decoded.fleet == plan.fleet && decoded.networkAccess == plan.networkAccess, "a_plan_carries_its_fleet_section");
  expect(decoded.fleet.replicatesWith(3) && !decoded.fleet.includes(2) && !decoded.fleet.includes(0), "a_named_scope_has_exactly_its_clusters");
  plan.fleet = {};
  BitseryEngine::serialize(bytes, plan);
  expect(bytes.equals(before), "a_plan_without_one_keeps_its_bytes");
  plan.fleet.scope = DeploymentFleetScope::every;
  expect(plan.fleet.valid() && plan.fleet.includes(200), "every_includes_clusters_added_later");
  plan.fleet.tags.push_back(1);
  BitseryEngine::serialize(bytes, plan);
  expect(!plan.fleet.valid() && !BitseryEngine::deserializeSafe(bytes, decoded), "a_bad_fleet_section_is_refused");
}

int main(void)
{
  addresses();
  rosters();
  signatures();
  keys();
  links();
  mirrors();
  publishers();
  domains();
  queries();
  containers();
  wrappers();
  plans();
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_unit: all passed" : "prodigy_fleet_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
