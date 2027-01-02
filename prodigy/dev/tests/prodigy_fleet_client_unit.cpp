// The shared client addresses of a fleet: which address an application gets,
// and when each cluster advertises them, decided by itself.

#include <prodigy/fleet.client.h>
#include <prodigy/mothership/mothership.deployment.plan.helpers.h>
#include <prodigy/routable.address.helpers.h>
#include <cstdio>
#include <cstring>
#include <optional>
#include <random>
#include <set>
#include <vector>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

using Control = ProdigyFleetClientControl;
using Reason = ProdigyFleetClientReason;
using State = ProdigyFleetClusterState;

static IPPrefix prefix(const char *address, bool is6, uint8_t cidr)
{
  IPPrefix value = {};
  value.network = IPAddress(address, is6);
  value.cidr = cidr;
  return value;
}

static ProdigyFleetRoster fleetOf(uint8_t count, State state = State::serving)
{
  ProdigyFleetRoster roster = {};
  roster.fleetUUID = 7;
  roster.generation = 1;
  roster.aggregate = prefix("2600:db8::", true, 40);
  roster.sharedIPv4 = prefix("198.51.100.0", false, 24);
  for (uint8_t tag = 1; tag <= count; ++tag)
  {
    ProdigyFleetCluster cluster = {};
    cluster.tag = tag;
    cluster.clusterUUID = tag;
    cluster.state = state;
    roster.clusters.push_back(cluster);
  }
  return roster;
}

static ProdigyFleetClientLocalApplication application(uint16_t id, bool healthy = true, uint32_t groups = 0)
{
  ProdigyFleetClientLocalApplication value = {};
  value.applicationID = id;
  value.shared = groups == 0;
  value.healthy = healthy;
  value.shardGroups = groups;
  value.fleet.scope = DeploymentFleetScope::every;
  value.fleet.replicate = groups != 0;
  return value;
}

static ProdigyFleetClientReport report(bool ready = true, bool advertising = true)
{
  ProdigyFleetClientReport value = {};
  value.ready = ready;
  value.advertising = advertising;
  value.handover = ProdigyCousinStreamState::streaming;
  return value;
}

// One cluster with a clock.
struct Cluster {
  Control control;
  int64_t now = 1000;

  explicit Cluster(const ProdigyFleetRoster& roster, uint8_t tag = 1, bool announced = false)
  {
    control.begin();
    control.setRoster(roster, tag);
    control.setAnnounceable(true);
    control.setAnnounced(announced);
  }

  void applications(std::initializer_list<ProdigyFleetClientLocalApplication> list)
  {
    Vector<ProdigyFleetClientLocalApplication> values;
    for (const auto& value : list) values.push_back(value);
    control.setApplications(values, now);
  }

  // Runs for a time in which every peer named keeps saying the same.
  void run(int64_t ms, std::initializer_list<std::pair<uint8_t, ProdigyFleetClientReport>> peers = {})
  {
    for (const int64_t end = now + ms; now < end; now += 1000)
    {
      for (const auto& [tag, value] : peers) control.peerReport(tag, value, now);
      control.tick(now);
      if (control.decided()) control.setAnnounced(control.advertises());
    }
    control.tick(now);
  }

  bool is(bool advertises, Reason reason) const
  {
    return control.advertises() == advertises && control.reason() == reason;
  }
};

static void prefixes(void)
{
  const ProdigyFleetRoster roster = fleetOf(2);
  Vector<IPPrefix> shared;
  prodigyFleetSharedPrefixes(roster, shared);
  expect(shared.size() == 2 && shared[0].equals(prefix("2600:db8::", true, 48)) && shared[1].equals(roster.sharedIPv4), "the_shared_prefixes_are_tag_0_and_the_ipv4");
  ProdigyFleetRoster only6 = roster;
  only6.sharedIPv4 = {};
  prodigyFleetSharedPrefixes(only6, shared);
  expect(shared.size() == 1 && shared[0].network.is6, "a_fleet_may_have_no_ipv4");

  Vector<DistributableExternalSubnet> here, there;
  here.push_back(prodigyFleetSharedSubnet(prefix("2600:db8::", true, 48)));
  here.push_back(prodigyFleetSharedSubnet(roster.sharedIPv4));
  // The other cluster owned the IPv4 prefix before there was a fleet.
  DistributableExternalSubnet adopted = here[1];
  adopted.uuid = 4242;
  there.push_back(adopted);
  there.push_back(here[0]);
  expect(here[0].uuid != here[1].uuid && distributableExternalSubnetAllowsWormholes(here[0]) && !distributableExternalSubnetAllowsWhiteholes(here[0]),
         "a_shared_prefix_serves_wormholes_only");

  auto resolve = [](const Vector<DistributableExternalSubnet>& registered, uint16_t applicationID, bool is6, const char *explicitAddress,
                    const Vector<RoutableResourceLease>& leases, Wormhole& wormhole, String& failure) {
    wormhole = {};
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = is6 ? prodigyFleetSharedIPv6UUID : prodigyFleetSharedIPv4UUID;
    if (explicitAddress != nullptr) wormhole.externalAddress = IPAddress(explicitAddress, is6);
    RoutableResourceLeaseOwner owner = {};
    owner.applicationID = applicationID;
    owner.lineageID = applicationID;
    owner.deploymentID = applicationID * 100u;
    return resolveWormholeRegisteredRoutablePrefix(registered, wormhole, &failure, &leases, &owner);
  };
  Wormhole a = {}, b = {};
  String failure = {};
  Vector<RoutableResourceLease> none, busy;
  for (uint16_t other = 1; other < 9; ++other)
  {
    RoutableResourceLease lease = {};
    lease.owner.applicationID = lease.owner.lineageID = lease.owner.deploymentID = other;
    lease.registeredPrefixUUID = 4242;
    prodigyFleetSharedAddress(roster.sharedIPv4, other, lease.address);
    busy.push_back(lease);
  }
  expect(resolve(here, 9, false, nullptr, none, a, failure) && resolve(there, 9, false, nullptr, busy, b, failure) &&
             a.externalAddress.equals(b.externalAddress) && a.externalAddress.equals(IPAddress("198.51.100.9", false)),
         "an_application_has_one_ipv4_address_in_every_cluster");
  expect(a.routablePrefixUUID == prodigyFleetSharedIPv4UUID && b.routablePrefixUUID == 4242, "a_prefix_older_than_the_fleet_keeps_its_uuid");
  expect(resolve(here, 9, true, nullptr, none, a, failure) && resolve(there, 9, true, nullptr, busy, b, failure) &&
             a.externalAddress.equals(b.externalAddress) && a.externalAddress.equals(IPAddress("2600:db8::9", true)),
         "and_one_ipv6_address");
  expect(!resolve(there, 9 + 254, false, nullptr, [&] {
           Vector<RoutableResourceLease> nine = busy;
           nine[0].owner.applicationID = nine[0].owner.lineageID = nine[0].owner.deploymentID = 9;
           prodigyFleetSharedAddress(roster.sharedIPv4, 9, nine[0].address);
           return nine;
         }(), b, failure) && !failure.empty(),
         "a_taken_address_is_refused_not_replaced");
  expect(resolve(here, 300, false, "198.51.100.200", none, a, failure) && a.externalAddress.equals(IPAddress("198.51.100.200", false)), "a_plan_may_name_the_address");
  expect(!resolve(here, 300, false, "198.51.101.1", none, a, failure), "but_only_inside_the_prefix");
  bool inside = true;
  for (uint32_t id = 1; id <= UINT16_MAX; ++id)
  {
    IPAddress address = {};
    inside = inside && prodigyFleetSharedAddress(roster.sharedIPv4, uint16_t(id), address) && roster.sharedIPv4.containsAddress(address) &&
             !address.equals(IPAddress("198.51.100.0", false)) && !address.equals(IPAddress("198.51.100.255", false));
  }
  expect(inside, "no_application_gets_the_network_or_broadcast_address");
  Vector<DistributableExternalSubnet> bare;
  expect(!resolve(bare, 9, true, nullptr, none, a, failure), "a_cluster_outside_a_fleet_has_no_shared_address");
}

static void clusterAddresses(void)
{
  const IPPrefix aggregate = prefix("2001:db8::", true, 40);
  IPPrefix here = {}, there = {}, reserved = {};
  IPAddress gateway = {}, link = {};
  expect(!prodigyFleetOwnSubnet(aggregate, 0, here) &&
             prodigyFleetOwnSubnet(aggregate, 7, here) && prodigyFleetOwnSubnet(aggregate, 8, there) &&
             here.equals(prefix("2001:db8:7:ffff:0:1::", true, 96)) &&
             prodigyFleetReservedSubnet(aggregate, 7, reserved) && reserved.containsAddress(here.network) &&
             prodigyFleetGatewayAddress(aggregate, 7, gateway) && prodigyFleetLinkAddress(aggregate, 7, link) &&
             !here.containsAddress(gateway) && !here.containsAddress(link),
         "own_address_avoids_gateway_and_link");

  RoutableResourceLeaseOwner owner = {};
  owner.applicationID = owner.lineageID = 42;
  Wormhole wormhole = {};
  wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
  wormhole.routablePrefixUUID = prodigyFleetOwnAddressUUID(1);
  String failure = {};
  Vector<DistributableExternalSubnet> entries;
  expect(!resolveWormholeRegisteredRoutablePrefix(entries, wormhole, &failure, nullptr, &owner) &&
             failure.equals("a wormhole with fleetAddress \"cluster\" needs a cluster in a fleet"_ctv),
         "outside_a_fleet_it_is_refused");

  auto& entry = entries.emplace_back();
  entry.uuid = prodigyFleetOwnIPv6UUID;
  entry.usage = ExternalSubnetUsage::fleetOwn;
  entry.subnet = here;
  wormhole.routablePrefixUUID = prodigyFleetOwnIPv6UUID;
  bool resolved = resolveWormholeRegisteredRoutablePrefix(entries, wormhole, &failure, nullptr, &owner, &reserved) &&
                  wormhole.externalAddress.equals(IPAddress("2001:db8:7:ffff:0:1:0:2a", true));
  entry.subnet = there;
  wormhole.externalAddress = {};
  expect(resolved && resolveWormholeRegisteredRoutablePrefix(entries, wormhole, &failure, nullptr, &owner) &&
             wormhole.externalAddress.equals(IPAddress("2001:db8:8:ffff:0:1:0:2a", true)),
         "each_cluster_gets_its_own_address");

  entry.subnet = here;
  bool indexed = true;
  for (uint32_t index = 0; index < prodigyFleetSharedAddressCount; ++index)
  {
    wormhole.externalAddress = {};
    wormhole.routablePrefixUUID = prodigyFleetOwnAddressUUID(index);
    IPAddress expected = here.network;
    expected.v6[13] = uint8_t(index);
    expected.v6[15] = 42;
    indexed = indexed && !prodigyFleetSharedPrefixUUID(wormhole.routablePrefixUUID) &&
              findRegisteredRoutablePrefix(entries, wormhole.routablePrefixUUID) == &entry &&
              resolveWormholeRegisteredRoutablePrefix(entries, wormhole, &failure, nullptr, &owner, &reserved) &&
              wormhole.routablePrefixUUID == prodigyFleetOwnIPv6UUID && wormhole.externalAddress.equals(expected) &&
              resolveWormholeRegisteredRoutablePrefix(entries, wormhole, &failure, nullptr, &owner, &reserved) &&
              wormhole.externalAddress.equals(expected);
  }
  expect(indexed, "own_address_keeps_the_index_in_the_address_and_the_base_uuid_in_the_wormhole");
  entry.usage = ExternalSubnetUsage::wormholes;
  entry.uuid = wormhole.routablePrefixUUID = 123;
  expect(!resolveWormholeRegisteredRoutablePrefix(entries, wormhole, &failure, nullptr, &owner, &reserved),
         "an_operator_prefix_cannot_allocate_the_reserved_cluster_address");
}

// The further shared addresses of one application, "fleetAddressIndex".
static void indexes(void)
{
  const ProdigyFleetRoster roster = fleetOf(2);
  const IPPrefix slice = prefix("2600:db8::", true, 48);
  Vector<DistributableExternalSubnet> here, there;
  here.push_back(prodigyFleetSharedSubnet(slice));
  here.push_back(prodigyFleetSharedSubnet(roster.sharedIPv4));
  there = here;
  there[0].uuid = 4242;
  there[1].uuid = 4243;

  auto resolve = [](const Vector<DistributableExternalSubnet>& registered, uint16_t applicationID, bool is6, uint32_t index,
                    const Vector<RoutableResourceLease>& leases, Wormhole& wormhole, String& failure) {
    wormhole = {};
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = prodigyFleetSharedAddressUUID(is6, index);
    RoutableResourceLeaseOwner owner = {};
    owner.applicationID = owner.lineageID = applicationID;
    owner.deploymentID = applicationID * 100u;
    return resolveWormholeRegisteredRoutablePrefix(registered, wormhole, &failure, &leases, &owner);
  };
  Vector<RoutableResourceLease> none;
  Wormhole a = {}, b = {};
  String failure = {};

  std::set<uint128_t> names;
  bool same = true;
  for (uint32_t index = 0; index < prodigyFleetSharedAddressCount; ++index)
    for (const bool is6 : {true, false})
    {
      const uint128_t uuid = prodigyFleetSharedAddressUUID(is6, index);
      names.insert(uuid);
      same = same && prodigyFleetSharedPrefixUUID(uuid) && prodigyFleetSharedPrefixUUIDIs6(uuid) == is6 && prodigyFleetSharedAddressIndex(uuid) == index &&
             findRegisteredRoutablePrefix(here, uuid) == &here[is6 ? 0 : 1] && findRegisteredRoutablePrefix(there, uuid) == &there[is6 ? 0 : 1] &&
             resolve(here, 9, is6, index, none, a, failure) && resolve(there, 9, is6, index, none, b, failure) &&
             a.externalAddress.equals(b.externalAddress) && a.routablePrefixUUID == here[is6 ? 0 : 1].uuid && b.routablePrefixUUID == there[is6 ? 0 : 1].uuid;
      // A stored plan is resolved again and again.
      const IPAddress first = a.externalAddress;
      RoutableResourceLeaseOwner owner = {};
      owner.applicationID = owner.lineageID = 9;
      same = same && resolveWormholeRegisteredRoutablePrefix(here, a, &failure, &none, &owner) && a.externalAddress.equals(first);
    }
  expect(same && names.size() == 2 * prodigyFleetSharedAddressCount, "each_index_names_one_address_in_every_cluster");
  expect(!prodigyFleetSharedPrefixUUID(prodigyFleetSharedIPv6UUID ^ (uint128_t(1) << 124)) && !prodigyFleetSharedPrefixUUID(prodigyFleetSharedIPv6UUID ^ 1) && !prodigyFleetSharedPrefixUUID(0),
         "nothing_else_names_a_shared_prefix");
  expect(resolve(here, 9, true, 0, none, a, failure) && a.externalAddress.equals(IPAddress("2600:db8::9", true)) && resolve(here, 9, true, 1, none, b, failure) &&
             b.externalAddress.equals(IPAddress("2600:db8::1:9", true)),
         "index_0_is_the_address_of_before_and_1_another");

  // Every index of every application, in the slice.
  std::vector<bool> taken(size_t(1) << 20);
  bool distinct = true;
  for (uint32_t id = 1; id <= UINT16_MAX; ++id)
    for (uint32_t index = 0; index < prodigyFleetSharedAddressCount; ++index)
    {
      IPAddress address = {};
      distinct = distinct && prodigyFleetSharedAddress(slice, uint16_t(id), address, index) && slice.containsAddress(address);
      const size_t low = (size_t(address.v6[13]) << 16) | (size_t(address.v6[14]) << 8) | address.v6[15];
      distinct = distinct && low < taken.size() && !taken[low];
      if (!distinct) break;
      taken[low] = true;
    }
  expect(distinct, "no_two_applications_meet_in_the_slice");

  bool own = true;
  for (const uint8_t cidr : {uint8_t(8), uint8_t(12), uint8_t(16), uint8_t(22), uint8_t(24), uint8_t(27), uint8_t(28), uint8_t(29), uint8_t(30)})
  {
    IPPrefix small = prefix("198.51.100.0", false, cidr);
    small.canonicalize();
    const uint32_t network = ntohl(small.network.v4), broadcast = network | ((uint32_t(1) << (32 - cidr)) - 1);
    for (const uint32_t id : {1u, 2u, 13u, 14u, 253u, 254u, 255u, 1000u, 65'535u})
    {
      std::set<uint32_t> addresses;
      uint32_t given = 0;
      for (uint32_t index = 0; index < prodigyFleetSharedAddressCount; ++index)
      {
        IPAddress address = {};
        if (!prodigyFleetSharedAddress(small, uint16_t(id), address, index)) continue;
        ++given;
        const uint32_t value = ntohl(address.v4);
        own = own && value > network && value < broadcast;
        addresses.insert(value);
      }
      own = own && addresses.size() == given && given == std::min<uint32_t>(prodigyFleetSharedAddressCount, broadcast - network - 1);
    }
  }
  expect(own, "an_application_never_meets_itself_in_an_ipv4_prefix");
  Vector<DistributableExternalSubnet> tiny;
  tiny.push_back(prodigyFleetSharedSubnet(prefix("198.51.100.0", false, 30)));
  expect(resolve(tiny, 9, false, 1, none, a, failure) && !resolve(tiny, 9, false, 2, none, a, failure) && std::strstr(failure.c_str(), "fleetAddressIndex"),
         "a_prefix_with_no_room_for_an_index_refuses_it");

  // Another application already has the address of index 1.
  Vector<RoutableResourceLease> busy;
  RoutableResourceLease lease = {};
  prodigyFleetSharedAddress(roster.sharedIPv4, 9, lease.address, 1);
  lease.registeredPrefixUUID = here[1].uuid;
  lease.owner.applicationID = lease.owner.lineageID = lease.owner.deploymentID = 77;
  busy.push_back(lease);
  expect(!resolve(here, 9, false, 1, busy, a, failure) && std::strstr(failure.c_str(), "taken by another application") && resolve(here, 9, false, 0, busy, a, failure) &&
             resolve(here, 9, false, 2, busy, a, failure),
         "a_taken_index_is_refused_and_the_others_stay");
}

static void starting(void)
{
  Cluster alone(fleetOf(1));
  alone.applications({application(5)});
  alone.run(3000);
  expect(alone.is(false, Reason::settling) && !alone.control.decided(), "a_cluster_that_may_have_been_removed_waits_to_ask");
  alone.control.setPeersTried(true);
  alone.run(1000);
  expect(alone.is(true, Reason::ready), "a_fleet_of_one_serves_at_once");

  Cluster cut(fleetOf(3));
  cut.applications({application(5)});
  cut.control.setPeersTried(true);
  cut.run(1000);
  expect(cut.is(true, Reason::ready), "unreachable_peers_are_not_waited_for");

  Cluster silent(fleetOf(2));
  silent.applications({application(5)});
  silent.control.setPeersTried(true);
  silent.control.peerUp(2);
  silent.run(5000);
  const bool waited = silent.is(false, Reason::settling);
  silent.run(Control::settleMs);
  expect(waited && silent.is(true, Reason::ready), "a_connected_peer_that_says_nothing_is_waited_for_briefly");

  // A machine that crashed keeps the inventory of the next master open.
  Cluster learning(fleetOf(3), 1, true);
  learning.control.setPeersTried(true);
  learning.run(Control::settleMs * 4, {{2, report()}});
  expect(learning.is(true, Reason::settling) && !learning.control.decided(), "a_master_without_its_inventory_changes_nothing");
  Vector<Control::Outgoing> reports;
  learning.control.takeReports(learning.now, reports);
  expect(reports.empty(), "and_does_not_report_that_it_runs_nothing");
  learning.applications({application(5)});
  learning.run(1000, {{2, report()}});
  learning.control.takeReports(learning.now, reports);
  expect(learning.is(true, Reason::ready) && reports.size() == 1 && reports[0].report.applications.size() == 1,
         "it_goes_on_serving_and_reports_once_it_has_it");

  // Nothing answers here, and one of the two peers has not been heard yet.
  Cluster unanswered(fleetOf(3), 1, true);
  unanswered.control.setPeersTried(true);
  unanswered.control.peerUp(3);
  unanswered.applications({application(5, false)});
  unanswered.run(2000, {{2, report(false, false)}});
  expect(unanswered.is(true, Reason::settling), "a_new_master_keeps_clients_that_no_other_cluster_would_take");
  unanswered.run(1000, {{2, report()}});
  expect(unanswered.is(false, Reason::nothingHealthy) && unanswered.control.decided(), "and_sends_them_to_one_that_takes_them_at_once");

  Cluster empty(fleetOf(1));
  empty.applications({});
  empty.control.setPeersTried(true);
  empty.run(60000);
  expect(empty.is(false, Reason::nothingHealthy), "a_cluster_that_runs_nothing_takes_no_clients");
  empty.applications({application(5, false)});
  empty.run(2000);
  const bool rollout = empty.is(false, Reason::nothingHealthy);
  empty.applications({application(5)});
  empty.run(1000);
  expect(rollout && empty.is(true, Reason::ready), "it_starts_when_the_first_application_answers");

  for (State state : {State::joining, State::draining})
  {
    Cluster held(fleetOf(1, state));
    held.applications({application(5)});
    held.control.setPeersTried(true);
    held.run(60000);
    expect(held.is(false, Reason::notServing), "a_joining_or_draining_cluster_never_advertises");
  }
}

static void joiningAFleet(void)
{
  // Cluster 2 is new. Cluster 1 serves and copies its stores over.
  Cluster fresh(fleetOf(2), 2);
  fresh.applications({application(5), application(9, true, 2)});
  fresh.control.setPeersTried(true);
  ProdigyFleetClientReport old = report();
  old.applications.push_back({5, true});
  old.handover = ProdigyCousinStreamState::waiting;
  fresh.run(120000, {{1, old}});
  expect(fresh.is(false, Reason::behind), "a_store_that_has_not_begun_copying_holds_the_cluster_back");
  old.handover = ProdigyCousinStreamState::copying;
  fresh.run(120000, {{1, old}});
  expect(fresh.is(false, Reason::behind), "copying_holds_it_back");
  old.handover = ProdigyCousinStreamState::streaming;
  old.oldestWaitingMs = 20000;
  fresh.run(60000, {{1, old}});
  expect(fresh.is(false, Reason::behind), "a_backlog_holds_it_back");
  old.oldestWaitingMs = 40;
  fresh.run(10000, {{1, old}});
  const bool resuming = fresh.is(false, Reason::resuming);
  fresh.run(Control::resumeMs, {{1, old}});
  expect(resuming && fresh.is(true, Reason::ready), "it_serves_by_itself_once_caught_up_and_stable");

  Cluster partial(fleetOf(2), 2);
  partial.applications({application(5)});
  partial.control.setPeersTried(true);
  old.applications.push_back({6, true});
  partial.run(120000, {{1, old}});
  const bool missing = partial.is(false, Reason::applicationMissing);
  partial.applications({application(5), application(6)});
  partial.run(60000, {{1, old}});
  expect(missing && partial.is(true, Reason::ready), "it_starts_only_with_every_application_the_others_serve");
  old.applications.push_back({7, true});
  partial.run(60000, {{1, old}});
  expect(partial.is(true, Reason::ready), "an_application_new_to_the_fleet_does_not_stop_it");
}

static void returning(void)
{
  Cluster back(fleetOf(2), 2);
  back.applications({application(5)});
  back.control.setPeersTried(true);
  back.run(5000);
  const bool servedAlone = back.is(true, Reason::ready);
  // The link returns, and the other one held writes for an hour.
  ProdigyFleetClientReport other = report();
  other.oldestWaitingMs = 3600000;
  back.run(2000, {{1, other}});
  expect(servedAlone && back.is(false, Reason::behind), "a_cluster_pauses_when_it_returns_far_behind");
  other.oldestWaitingMs = 100;
  back.run(Control::resumeMs * 2 + 5000, {{1, other}});
  expect(back.is(true, Reason::ready), "and_serves_again_once_caught_up");
  other.oldestWaitingMs = 30000;
  other.handover = ProdigyCousinStreamState::waiting;
  back.run(60000, {{1, other}});
  expect(back.is(true, Reason::ready), "a_short_backlog_moves_nobody");
  other.oldestWaitingMs = 3600000;
  other.ready = false;
  back.run(10000, {{1, other}});
  expect(back.is(true, Reason::lastResort), "it_keeps_serving_when_the_other_is_no_better");
  other.ready = true;
  other.advertising = false;
  back.run(10000, {{1, other}});
  expect(back.is(true, Reason::lastResort), "or_when_the_other_does_not_really_announce");
  other.advertising = true;
  back.run(2000, {{1, other}});
  const bool paused = back.is(false, Reason::behind);
  back.control.peerDown(1);
  back.run(1000);
  expect(paused && back.control.advertises(), "a_paused_cluster_serves_the_moment_the_other_is_lost");
}

static void silence(void)
{
  Cluster cluster(fleetOf(2), 2);
  cluster.applications({application(5, false)});
  cluster.applications({application(5, true), application(6, false)});
  cluster.control.setPeersTried(true);
  cluster.run(60000, {{1, report()}});
  const bool held = cluster.is(false, Reason::applicationUnhealthy);
  cluster.run(Control::reportStaleMs + 2000);
  expect(held && cluster.is(true, Reason::lastResort), "a_peer_that_falls_silent_counts_as_gone");
}

static void health(void)
{
  Cluster cluster(fleetOf(2));
  cluster.applications({application(5), application(6)});
  cluster.control.setPeersTried(true);
  cluster.run(60000, {{2, report()}});
  const bool serving = cluster.is(true, Reason::ready);
  cluster.applications({application(5), application(6, false)});
  cluster.run(3000, {{2, report()}});
  const bool grace = cluster.is(true, Reason::ready);
  cluster.run(5000, {{2, report()}});
  expect(serving && grace && cluster.is(false, Reason::applicationUnhealthy), "a_failed_application_sends_clients_to_the_healthy_cluster");
  cluster.applications({application(5), application(6)});
  cluster.run(Control::resumeMs, {{2, report()}});
  const bool longer = !cluster.control.advertises();
  cluster.run(Control::resumeMs + 2000, {{2, report()}});
  expect(longer && cluster.is(true, Reason::ready), "each_withdrawal_makes_it_wait_longer");

  uint32_t withdrawals = 0;
  for (uint32_t minute = 0; minute < 60; ++minute)
  {
    cluster.applications({application(5), application(6, minute % 2 == 0)});
    const bool before = cluster.control.advertises();
    cluster.run(60000, {{2, report()}});
    withdrawals += before && !cluster.control.advertises();
  }
  expect(withdrawals <= 3, "a_flapping_application_does_not_keep_moving_clients");

  Cluster stores(fleetOf(2));
  stores.control.setPeersTried(true);
  stores.applications({application(5)});
  stores.run(60000, {{2, report()}});
  auto lost = application(5);
  lost.stores = StatefulStoreState::lost;
  stores.applications({lost});
  stores.run(14000, {{2, report()}});
  const bool stayed = stores.is(true, Reason::ready);
  stores.applications({application(5)});
  stores.run(1000, {{2, report()}});
  stores.applications({lost});
  stores.run(14000, {{2, report()}});
  const bool freshGrace = stores.is(true, Reason::ready);
  stores.applications({lost});
  stores.run(1000, {{2, report()}});
  const bool withdrew = stores.is(false, Reason::storeUnavailable);
  expect(stayed && freshGrace && withdrew, "only_fifteen_continuous_seconds_without_a_store_move_clients");
  stores.applications({application(5)});
  stores.run(2 * Control::resumeMs - 1000, {{2, report()}});
  const bool waiting = stores.is(false, Reason::resuming);
  stores.run(1000, {{2, report()}});
  expect(withdrew && waiting && stores.is(true, Reason::ready), "a_recovered_store_observes_the_usual_return_delay");

  stores.applications({lost});
  stores.run(15000, {{2, report(false, true)}});
  expect(stores.is(true, Reason::lastResort), "a_store_loss_keeps_the_last_cluster_serving");

  Cluster rollout(fleetOf(2));
  rollout.applications({application(5)});
  rollout.control.setPeersTried(true);
  rollout.run(60000, {{2, report()}});
  rollout.applications({application(5), application(8, false)});
  rollout.run(300000, {{2, report()}});
  expect(rollout.is(true, Reason::ready), "a_first_rollout_does_not_withdraw_the_others");
  rollout.applications({application(5, false), application(8, false)});
  rollout.run(10000, {{2, report(false, false)}});
  expect(rollout.is(false, Reason::nothingHealthy), "a_cluster_where_nothing_answers_withdraws_even_alone");
}

// A store in its first rollout.
static void newStores(void)
{
  auto with = [](StatefulStoreState stores) {
    ProdigyFleetClientLocalApplication value = application(5);
    value.stores = stores;
    return value;
  };
  Cluster cluster(fleetOf(2));
  cluster.control.setPeersTried(true);
  cluster.applications({application(5)});
  cluster.run(60000, {{2, report()}});
  cluster.applications({with(StatefulStoreState::starting)});
  cluster.run(300000, {{2, report()}});
  expect(cluster.is(true, Reason::ready), "a_store_that_is_starting_moves_no_clients");
  cluster.applications({with(StatefulStoreState::lost)});
  cluster.run(14000, {{2, report()}});
  const bool grace = cluster.is(true, Reason::ready);
  cluster.run(1000, {{2, report()}});
  expect(grace && cluster.is(false, Reason::storeUnavailable), "until_it_had_a_majority_and_lost_it");

  // Cluster 2 is new. Its application answers before its store does.
  Cluster old(fleetOf(2), 1), fresh(fleetOf(2), 2);
  old.control.setPeersTried(true);
  fresh.control.setPeersTried(true);
  old.applications({application(5)});
  old.run(20000);
  old.control.peerUp(2);
  fresh.control.peerUp(1);
  auto together = [&](int64_t ms, StatefulStoreState first, StatefulStoreState second) {
    old.applications({with(first)});
    fresh.applications({with(second)});
    for (int64_t passed = 0; passed < ms; passed += 1000)
    {
      Vector<Control::Outgoing> fromOld, fromFresh;
      old.control.takeReports(old.now, fromOld);
      fresh.control.takeReports(fresh.now, fromFresh);
      for (const Control::Outgoing& message : fromOld) fresh.control.peerReport(1, message.report, fresh.now);
      for (const Control::Outgoing& message : fromFresh) old.control.peerReport(2, message.report, old.now);
      old.run(1000);
      fresh.run(1000);
    }
  };
  together(120000, StatefulStoreState::serves, StatefulStoreState::starting);
  expect(old.is(true, Reason::ready) && fresh.is(false, Reason::storeStarting), "a_cluster_waits_for_its_new_store_before_it_serves");
  together(120000, StatefulStoreState::lost, StatefulStoreState::starting);
  expect(old.is(true, Reason::lastResort) && fresh.is(true, Reason::lastResort), "no_cluster_leaves_its_clients_to_one_whose_store_is_starting");
  together(5000, StatefulStoreState::lost, StatefulStoreState::serves);
  expect(old.is(false, Reason::storeUnavailable) && fresh.is(true, Reason::ready), "but_to_one_whose_store_has_its_majority");
}

static void masters(void)
{
  // A new master in a cluster whose routers announce already.
  Cluster cluster(fleetOf(2), 1, true);
  cluster.control.peerUp(2);
  cluster.run(5000);
  ProdigyFleetRouting routing = {};
  cluster.control.fillRouting(routing);
  expect(!cluster.control.decided() && !routing.sharedDecided && routing.sharedPrefixes.empty() && cluster.control.advertises(), "a_new_master_changes_nothing_while_it_learns");
  cluster.control.setPeersTried(true);
  cluster.applications({application(5)});
  ProdigyFleetClientReport other = report();
  other.applications.push_back({5, true});
  other.applications.push_back({6, true});
  cluster.run(3000, {{2, other}});
  cluster.control.fillRouting(routing);
  expect(cluster.is(true, Reason::ready) && routing.sharedDecided && routing.sharedPrefixes.size() == 2, "and_goes_on_without_a_withdrawal");

  // It learns that the cluster was drained, or removed, while it was away.
  ProdigyFleetRoster drained = fleetOf(2);
  drained.clusters[0].state = State::draining;
  cluster.control.setRoster(drained, 1);
  cluster.run(0);
  cluster.control.fillRouting(routing);
  expect(cluster.is(false, Reason::notServing) && routing.sharedDecided && routing.sharedPrefixes.empty(), "a_drain_withdraws_at_once");
  cluster.control.setRoster(fleetOf(2), 1);
  other.applications.pop_back();
  cluster.run(Control::resumeMs + 2000, {{2, other}});
  expect(cluster.is(true, Reason::ready), "and_can_be_undone");
  ProdigyFleetRoster removed = fleetOf(2);
  removed.clusters.erase(removed.clusters.begin());
  removed.retire(1);
  cluster.control.setRoster(removed, 1);
  cluster.run(0);
  expect(cluster.is(false, Reason::notInFleet), "a_removed_cluster_withdraws_at_once");

  Cluster early(fleetOf(2), 1, true);
  early.control.setRoster(drained, 1);
  early.run(0);
  expect(early.is(false, Reason::notServing) && early.control.decided(), "a_new_master_does_not_hold_against_the_roster");
}

static void reports(void)
{
  Cluster cluster(fleetOf(3));
  cluster.applications({application(5), application(9, true, 2)});
  cluster.control.setPeersTried(true);
  cluster.control.peerUp(2);
  Vector<Control::Outgoing> out;
  cluster.run(Control::settleMs + 1000);
  cluster.control.takeReports(cluster.now, out);
  expect(out.size() == 1 && out[0].tag == 2 && out[0].report.ready && out[0].report.advertising && out[0].report.applications.size() == 1 &&
             out[0].report.handover == ProdigyCousinStreamState::waiting,
         "a_store_that_has_not_reported_is_not_called_caught_up");
  cluster.control.takeReports(cluster.now + 1000, out);
  const bool quiet = out.empty();
  cluster.control.takeReports(cluster.now + Control::reportMs, out);
  expect(quiet && out.size() == 1, "a_report_goes_out_on_change_and_at_intervals");
  auto progress = [&](uint32_t group, ProdigyCousinStreamState state, uint64_t waiting) {
    ProdigyFleetReplicationProgress value = {};
    value.applicationID = 9;
    value.shardGroup = group;
    value.fromTag = 1;
    value.toTag = 2;
    value.state = state;
    value.oldestWaitingMs = waiting;
    cluster.control.cousinProgress(value, cluster.now);
  };
  progress(0, ProdigyCousinStreamState::streaming, 12);
  cluster.control.takeReports(cluster.now + 6000, out);
  const bool half = out.empty();
  progress(1, ProdigyCousinStreamState::streaming, 70000);
  cluster.control.takeReports(cluster.now + 6001, out);
  expect(half && out.size() == 1 && out[0].report.handover == ProdigyCousinStreamState::streaming && out[0].report.oldestWaitingMs == 70000, "it_tells_the_worst_of_all_shard_groups");
  progress(1, ProdigyCousinStreamState::behind, 0);
  cluster.control.takeReports(cluster.now + 6002, out);
  expect(out.size() == 1 && out[0].report.handover == ProdigyCousinStreamState::behind, "and_that_a_peer_must_copy_again");

  ProdigyFleetClientReport sent = out[0].report, received = {};
  String bytes = {};
  BitseryEngine::serialize(bytes, sent);
  expect(BitseryEngine::deserializeSafe(bytes, received) && received.valid() && received.ready == sent.ready && received.handover == sent.handover &&
             received.applications.size() == sent.applications.size() && received.find(5) != nullptr,
         "a_report_travels_whole");
  received.handover = ProdigyCousinStreamState(9);
  expect(!cluster.control.peerReport(2, received, cluster.now), "a_malformed_report_is_a_protocol_error");
  expect(cluster.control.peerReport(200, sent, cluster.now), "a_report_from_a_cluster_no_longer_listed_is_ignored");
}

static void dns(void)
{
  Cluster cluster(fleetOf(3));
  ProdigyFleetClientReport with = report(), without = report();
  with.applications.push_back({5, false});
  cluster.run(2000, {{2, with}});
  expect(cluster.control.retireDNS(5, cluster.now) == ProdigyFleetSharedDNS::forget, "another_cluster_keeps_the_record");
  cluster.run(2000, {{2, without}});
  expect(cluster.control.retireDNS(5, cluster.now) == ProdigyFleetSharedDNS::wait, "a_cluster_out_of_reach_may_need_it");
  cluster.run(2000, {{2, without}, {3, without}});
  expect(cluster.control.retireDNS(5, cluster.now) == ProdigyFleetSharedDNS::remove, "the_last_cluster_removes_it");
  ProdigyFleetRoster smaller = fleetOf(3);
  smaller.clusters.pop_back();
  cluster.control.setRoster(smaller, 1);
  cluster.run(Control::reportStaleMs, {{2, without}});
  expect(cluster.control.retireDNS(5, cluster.now) == ProdigyFleetSharedDNS::remove, "a_removed_cluster_is_not_waited_for");
  smaller.clusters.erase(smaller.clusters.begin());
  cluster.control.setRoster(smaller, 1);
  expect(cluster.control.retireDNS(5, cluster.now) == ProdigyFleetSharedDNS::forget, "a_cluster_that_left_touches_no_record_of_the_fleet");
  Cluster single(fleetOf(1));
  const bool alone = single.control.retireDNS(5, 0) == ProdigyFleetSharedDNS::remove;
  single.control.setRoster({}, 0);
  expect(alone && single.control.retireDNS(5, 0) == ProdigyFleetSharedDNS::forget, "a_fleet_of_one_removes_its_records_only_while_it_lasts");
  Control fresh;
  expect(fresh.retireDNS(5, 0) == ProdigyFleetSharedDNS::wait, "a_master_without_a_roster_yet_removes_nothing");

  Cluster other(fleetOf(2));
  Vector<uint16_t> again;
  (void)other.control.peerReport(2, with, 1000);
  (void)other.control.peerReport(2, without, 2000);
  other.control.takeDNSReassertions(2000 + Control::reassertMs - 1, again);
  const bool early = !again.empty();
  other.control.takeDNSReassertions(2000 + Control::reassertMs, again);
  expect(!early && again.size() == 1 && again[0] == 5, "a_record_a_peer_retired_is_written_again");
  other.control.takeDNSReassertions(2000 + Control::reassertMs + 1, again);
  expect(again.empty(), "and_only_once");
}

// The shared entries of the routable prefixes.
static void entries(void)
{
  const ProdigyFleetRoster roster = fleetOf(2);
  Vector<IPPrefix> wanted;
  prodigyFleetSharedPrefixes(roster, wanted);
  bool inUse = false, usable = false;
  String problem;
  auto leased = [&](uint128_t) { return inUse; };
  auto reconcile = [&](const ProdigyFleetRoster *with, Vector<DistributableExternalSubnet>& subnets) {
    return prodigyReconcileFleetSharedSubnets(with, subnets, leased, usable, problem);
  };

  Vector<DistributableExternalSubnet> subnets;
  expect(!reconcile(nullptr, subnets) && subnets.empty() && !usable, "a_cluster_in_no_fleet_has_no_shared_prefix");
  DistributableExternalSubnet own;
  own.uuid = 7;
  own.name.assign("own"_ctv);
  own.subnet = IPPrefix("2001:db8:ffff::", true, 48);
  subnets.push_back(own);
  expect(reconcile(&roster, subnets) && subnets.size() == 1 + wanted.size() && usable && problem.empty() &&
             subnets[1].usage == ExternalSubnetUsage::fleetShared && subnets[1].uuid == prodigyFleetSharedIPv6UUID,
         "joining_adds_the_shared_prefixes");
  expect(!reconcile(&roster, subnets) && usable, "and_nothing_after_that");
  inUse = true;
  expect(!reconcile(nullptr, subnets) && subnets.size() == 1 + wanted.size() && !usable, "leaving_keeps_a_prefix_in_use");
  inUse = false;
  expect(reconcile(nullptr, subnets) && subnets.size() == 1 && subnets[0].uuid == 7, "and_drops_it_afterwards");

  // An operator can register the whole slice. The cluster entry inside
  // it lives until the last lease goes, independently of the shared ones.
  IPPrefix direct = {};
  prodigyFleetSlice(roster.aggregate, 1, own.subnet);
  prodigyFleetOwnSubnet(roster.aggregate, 1, direct);
  Vector<DistributableExternalSubnet> all = {own};
  auto withTag = [&](const ProdigyFleetRoster *with) {
    return prodigyReconcileFleetSharedSubnets(with, all,
        [&](uint128_t uuid) { return inUse && uuid == prodigyFleetOwnIPv6UUID; }, usable, problem, 1);
  };
  const bool joined = withTag(&roster);
  const auto *entry = findRegisteredRoutablePrefix(all, prodigyFleetOwnAddressUUID(2));
  expect(joined && entry && entry->subnet.equals(direct) && entry->uuid == prodigyFleetOwnIPv6UUID &&
             entry->name.equals("fleet-own-ipv6"_ctv) && usable && problem.empty() && !withTag(&roster),
         "own_entry_ignores_an_operators_prefix");
  inUse = true;
  const bool kept = withTag(nullptr) && !usable && all.size() == 2 && findRegisteredRoutablePrefix(all, prodigyFleetOwnIPv6UUID);
  RoutableResourceLeaseOwner claimant = {};
  claimant.applicationID = claimant.lineageID = 42;
  auto newClaim = [&](const IPPrefix& reserved) {
    Wormhole request = {};
    request.source = ExternalAddressSource::registeredRoutablePrefix;
    request.routablePrefixUUID = prodigyFleetOwnIPv6UUID;
    return resolveWormholeRegisteredRoutablePrefix(all, request, nullptr, nullptr, &claimant, &reserved);
  };
  IPPrefix current = {}, different = {};
  prodigyFleetReservedSubnet(roster.aggregate, 1, current);
  prodigyFleetReservedSubnet(roster.aggregate, 2, different);
  expect(kept && newClaim(current) && !newClaim({}) && !newClaim(different),
         "a_retained_cluster_entry_cannot_grant_a_new_address_outside_its_slice");
  inUse = false;
  expect(kept && withTag(nullptr) && all.size() == 1 && all.front().uuid == own.uuid, "own_entry_comes_and_goes_with_the_roster");

  // A cluster that had the prefix before it joined.
  DistributableExternalSubnet before;
  before.uuid = 9;
  before.name.assign("edge"_ctv);
  before.subnet = wanted[0];
  subnets = {before};
  inUse = true;
  expect(reconcile(&roster, subnets) && usable && subnets[0].uuid == 9 && subnets[0].usage == ExternalSubnetUsage::fleetShared &&
             subnets[0].name.equals("edge"_ctv),
         "a_prefix_from_before_the_fleet_keeps_its_identity");
  expect(findRegisteredRoutablePrefix(subnets, prodigyFleetSharedIPv6UUID) == &subnets[0], "and_answers_to_the_shared_name");

  // One that cannot be shared.
  before.subnet.cidr = 44;
  before.subnet = before.subnet.canonicalized();
  subnets = {before};
  (void)reconcile(&roster, subnets);
  expect(subnets[0].usage == ExternalSubnetUsage::wormholes && problem.size() > 0 && usable == (wanted.size() > 1), "an_overlapping_prefix_is_named_as_the_problem");
  before.subnet = wanted[0];
  before.usage = ExternalSubnetUsage::whiteholes;
  subnets = {before};
  (void)reconcile(&roster, subnets);
  expect(subnets[0].usage == ExternalSubnetUsage::whiteholes && problem.size() > 0, "a_prefix_with_another_use_is_not_taken_over");
}

// Several clusters that fail, part and return at random. Whenever things stay
// as they are for a while, at least one cluster serves if any can, every
// cluster out of reach of all others serves alone, and nobody keeps changing.
static void storms(void)
{
  bool covered = true, calm = true, obedient = true, isolated = true;
  for (uint32_t seed = 1; seed <= 200; ++seed)
  {
    std::mt19937 random(seed);
    const uint8_t count = uint8_t(2 + seed % 3);
    ProdigyFleetRoster roster = fleetOf(count);
    struct Site {
      Control control;
      bool up = true, healthy = true;
      uint64_t debt = 0; // how old the writes are that the others hold for it
    };
    std::vector<Site> sites(count);
    std::vector<std::vector<bool>> link(count, std::vector<bool>(count, true));
    int64_t now = 1000;
    auto restart = [&](uint8_t index) {
      Control& control = sites[index].control;
      control.begin();
      control.setRoster(roster, uint8_t(index + 1));
      control.setAnnounceable(true);
      control.setPeersTried(true);
      for (uint8_t other = 0; other < count; ++other)
        if (other != index && link[index][other] && sites[other].up) control.peerUp(uint8_t(other + 1));
    };
    for (uint8_t index = 0; index < count; ++index) restart(index);
    for (uint32_t round = 0; round < 12; ++round)
    {
      const uint8_t index = uint8_t(random() % count), other = uint8_t(random() % count);
      switch (random() % 5)
      {
        case 0:
          sites[index].up = !sites[index].up;
          for (uint8_t peer = 0; peer < count; ++peer)
          {
            if (peer == index || !link[index][peer]) continue;
            if (sites[index].up) sites[peer].control.peerUp(uint8_t(index + 1));
            else sites[peer].control.peerDown(uint8_t(index + 1));
          }
          if (sites[index].up)
          {
            restart(index);
            sites[index].debt = 600000;
          }
          break;
        case 1: sites[index].healthy = !sites[index].healthy; break;
        case 2:
          if (index == other) break;
          link[index][other] = link[other][index] = !link[index][other];
          if (link[index][other])
          {
            sites[index].control.peerUp(uint8_t(other + 1));
            sites[other].control.peerUp(uint8_t(index + 1));
          }
          else
          {
            sites[index].control.peerDown(uint8_t(other + 1));
            sites[other].control.peerDown(uint8_t(index + 1));
          }
          break;
        case 3: sites[index].debt = random() % 2 == 0 ? 0 : 600000; break;
        case 4: roster.clusters[index].state = roster.clusters[index].state == State::serving ? State::draining : State::serving;
          for (uint8_t site = 0; site < count; ++site) sites[site].control.setRoster(roster, uint8_t(site + 1));
          break;
      }
      std::vector<uint32_t> changes(count, 0);
      constexpr uint32_t steps = 1500, quietFrom = 1200;
      for (uint32_t step = 0; step < steps; ++step, now += 1000)
      {
        for (uint8_t site = 0; site < count; ++site)
        {
          Site& here = sites[site];
          if (!here.up) continue;
          Vector<ProdigyFleetClientLocalApplication> values;
          values.push_back(application(5));
          values.push_back(application(6, here.healthy));
          here.control.setApplications(values, now);
          changes[site] += here.control.tick(now) && step >= quietFrom;
          if (here.control.decided()) here.control.setAnnounced(here.control.advertises());
          obedient = obedient && !(here.control.advertises() && roster.clusters[site].state != State::serving);
          Vector<Control::Outgoing> out;
          here.control.takeReports(now, out);
          for (Control::Outgoing& message : out)
          {
            message.report.oldestWaitingMs = sites[message.tag - 1].debt;
            message.report.handover = ProdigyCousinStreamState::streaming;
            sites[message.tag - 1].control.peerReport(uint8_t(site + 1), message.report, now);
          }
        }
      }
      bool possible = false, served = false;
      for (uint8_t site = 0; site < count; ++site)
      {
        if (!sites[site].up) continue;
        const bool serves = sites[site].control.advertises();
        const bool may = roster.clusters[site].state == State::serving;
        possible = possible || may;
        served = served || serves;
        calm = calm && changes[site] == 0;
        bool reaches = false;
        for (uint8_t peer = 0; peer < count; ++peer) reaches = reaches || (peer != site && sites[peer].up && link[site][peer]);
        if (may && !reaches) isolated = isolated && serves;
      }
      covered = covered && (!possible || served);
    }
  }
  expect(covered, "some_cluster_always_serves_when_one_can");
  expect(isolated, "a_cluster_that_reaches_no_other_serves_alone");
  expect(obedient, "no_cluster_serves_against_the_roster");
  expect(calm, "the_clusters_settle_instead_of_trading_places");
}

// The connection ID keys of a shared address (prodigy/fleet.quic.keys.h).
static void quicKeys(void)
{
  constexpr int64_t startMs = 1'700'000'000'000, hourMs = 3'600'000;
  using State = Wormhole::QuicCidKeyState;
  auto keysOf = [](uint64_t seed, int64_t rotatedAtMs) {
    State state = {};
    state.rotatedAtMs = rotatedAtMs;
    for (uint8_t index = 0; index < 2; ++index)
    {
      state.keyMaterialByIndex[index] = (uint128_t(seed) << 64) | (index + 1);
      (void)wormholeQuicCidForceKeyMaterialPhase(state.keyMaterialByIndex[index], index);
    }
    return state;
  };
  State a = keysOf(7, startMs);
  const State before = a;
  expect(!prodigyAdvanceQuicKeyChain(a, startMs + 100 * hourMs, hourMs), "keys_without_a_chain_are_left_alone");
  prodigyStartQuicKeyChain(a, 5);
  expect(a.keyMaterialByIndex[0] == before.keyMaterialByIndex[0] && a.keyMaterialByIndex[1] == before.keyMaterialByIndex[1] && a.chain.startedAtMs == startMs,
         "a_chain_starts_from_the_keys_in_use");

  // One cluster rotates on time, the other was busy or down for a while.
  State b = a, c = a;
  bool phases = true;
  uint32_t kept = 0;
  for (int64_t nowMs = startMs; nowMs < startMs + 10 * hourMs + 5000; nowMs += 1000)
  {
    const State previous = b;
    if (!prodigyAdvanceQuicKeyChain(b, nowMs, hourMs)) continue;
    phases = phases && b.activeKeyIndex != previous.activeKeyIndex && wormholeQuicCidKeyMaterialPhase(b.keyMaterialByIndex[b.activeKeyIndex]) == b.activeKeyIndex;
    kept += b.keyMaterialByIndex[previous.activeKeyIndex] == previous.keyMaterialByIndex[previous.activeKeyIndex];
  }
  (void)prodigyAdvanceQuicKeyChain(c, startMs + 10 * hourMs + 5000, hourMs);
  expect(prodigyQuicKeysEqual(b, c) && b.chain.counter == 10 && !prodigyQuicKeysEqual(a, b), "clusters_that_rotate_alone_get_the_same_keys");
  expect(phases && kept == 10, "each_rotation_keeps_the_key_before");
  State other = a;
  other.chain.id = 6;
  (void)prodigyAdvanceQuicKeyChain(other, startMs + 10 * hourMs + 5000, hourMs);
  expect(other.keyMaterialByIndex[0] != b.keyMaterialByIndex[0], "another_chain_gets_other_keys");
  State away = a;
  (void)prodigyAdvanceQuicKeyChain(away, startMs + 100'000 * hourMs, hourMs);
  expect(away.chain.counter == 4096 && !prodigyAdvanceQuicKeyChain(away, startMs + 100'000 * hourMs, hourMs), "a_long_absence_takes_bounded_work");
  expect(!prodigyAdvanceQuicKeyChain(b, startMs - hourMs, hourMs), "a_clock_that_went_back_rotates_nothing");

  // Whatever is heard first, all keep the same chain.
  const ProdigyQuicKeyChain none = {}, first = {9, 100, 1}, same = {3, 200, 0}, late = {4, 200, 50}, ahead = {9, 100, 2};
  const ProdigyQuicKeyChain sorted[] = {ahead, first, same, late, none};
  bool ordered = true;
  for (uint32_t left = 0; left < std::size(sorted); ++left)
    for (uint32_t right = 0; right < std::size(sorted); ++right) ordered = ordered && sorted[left].precedes(sorted[right]) == (left < right);
  expect(ordered, "the_chain_that_started_first_wins_then_its_newest_keys");

  ProdigyFleetClientReport report = {}, read = {};
  ProdigyFleetQuicKeys& keys = report.quicKeys.emplace_back();
  keys.applicationID = 5;
  keys.externalPort = 443;
  keys.externalAddress = IPAddress("2600:100::5", true);
  keys.chain = b.chain;
  keys.rotatedAtMs = b.rotatedAtMs;
  keys.keyMaterialByIndex[0] = b.keyMaterialByIndex[0];
  keys.keyMaterialByIndex[1] = b.keyMaterialByIndex[1];
  String bytes = {};
  BitseryEngine::serialize(bytes, report);
  State taken = {};
  const bool decoded = BitseryEngine::deserializeSafe(bytes, read) && read.valid() && read.quicKeys.size() == 1 &&
      read.quicKeys[0].serves(5, IPAddress("2600:100::5", true), 443);
  if (decoded) prodigyTakeFleetQuicKeys(taken, read.quicKeys[0], b.rotatedAtMs + 1);
  expect(decoded && prodigyQuicKeysEqual(taken, b), "a_report_carries_the_keys");
  prodigyTakeFleetQuicKeys(taken, keys, startMs);
  expect(taken.rotatedAtMs == startMs, "a_clock_that_is_far_ahead_does_not_hold_rotation_up");
  prodigyTakeFleetQuicKeys(taken, keys, b.rotatedAtMs - 2000);
  expect(taken.rotatedAtMs == b.rotatedAtMs, "a_small_difference_of_the_clocks_moves_no_schedule");
  std::swap(report.quicKeys[0].keyMaterialByIndex[0], report.quicKeys[0].keyMaterialByIndex[1]);
  expect(!report.valid(), "keys_in_the_wrong_place_are_refused");

  DeploymentPlan plan = {}, copy = {};
  plan.fleet.scope = DeploymentFleetScope::every;
  plan.wormholes.emplace_back();
  Wormhole& wormhole = plan.wormholes.emplace_back();
  wormhole.isQuic = wormhole.hasQuicCidKeyState = true;
  wormhole.quicCidKeyState = b;
  BitseryEngine::serialize(bytes, plan);
  expect(BitseryEngine::deserializeSafe(bytes, copy) && copy.wormholes.size() == 2 && copy.wormholes[0].quicCidKeyState.chain.absent() &&
             prodigyQuicKeysEqual(copy.wormholes[1].quicCidKeyState, b),
         "a_plan_keeps_its_chain");
  plan.wormholes[1].quicCidKeyState.chain = {};
  BitseryEngine::serialize(bytes, plan);
  expect(BitseryEngine::deserializeSafe(bytes, copy) && copy.wormholes[1].quicCidKeyState.chain.absent(), "and_none_when_it_has_none");
  plan.fleet = {};
  String without = {};
  BitseryEngine::serialize(without, plan);
  plan.wormholes[1].quicCidKeyState.chain = b.chain;
  BitseryEngine::serialize(bytes, plan);
  expect(bytes.equals(without), "a_plan_without_a_fleet_section_keeps_its_bytes");
}

// The "fleetAddress" of a wormhole in a deployment plan.
static void plans(void)
{
  auto parse = [](const char *text, Wormhole& wormhole) {
    simdjson::dom::parser parser;
    simdjson::dom::element value;
    const simdjson::padded_string padded(text, std::strlen(text));
    return parser.parse(padded).get(value) == simdjson::SUCCESS && mothershipParseWormholeFleetAddress(value, wormhole);
  };
  auto finish = [](Wormhole& target, bool address, bool source, bool uuid, std::optional<uint32_t> index = {}) {
    return mothershipFinishWormholeFleetAddress(target, true, index, address, source, uuid);
  };
  Wormhole wormhole = {};
  expect(!parse("true", wormhole) && !parse("\"ipv5\"", wormhole), "a_fleet_address_names_a_family");
  expect(parse("\"ipv4\"", wormhole) && wormhole.routablePrefixUUID == prodigyFleetSharedIPv4UUID, "ipv4_names_the_shared_ipv4_prefix");
  expect(parse("\"ipv6\"", wormhole) && wormhole.routablePrefixUUID == prodigyFleetSharedIPv6UUID &&
             finish(wormhole, false, false, false) && wormhole.source == ExternalAddressSource::registeredRoutablePrefix,
         "ipv6_names_the_shared_slice_and_needs_no_source");
  expect(!finish(wormhole, false, true, true), "it_excludes_a_prefix_of_one_cluster");
  wormhole.externalAddress = IPAddress("203.0.113.9", false);
  expect(!finish(wormhole, true, false, false), "a_chosen_address_is_of_that_family");
  wormhole.externalAddress = IPAddress("2600:100::9", true);
  expect(finish(wormhole, true, false, false) && wormhole.routablePrefixUUID == prodigyFleetSharedIPv6UUID, "and_may_be_chosen");
  expect(!finish(wormhole, true, false, false, 1), "but_not_with_an_index");
  wormhole.externalAddress = {};
  expect(finish(wormhole, false, false, false, 15) && wormhole.routablePrefixUUID == prodigyFleetSharedAddressUUID(true, 15), "an_index_goes_with_the_prefix");
  expect(finish(wormhole, false, false, false, 0) && wormhole.routablePrefixUUID == prodigyFleetSharedIPv6UUID, "index_0_is_the_same_as_none");
  expect(!mothershipFinishWormholeFleetAddress(wormhole, false, 1, false, false, false), "an_index_needs_a_fleet_address");
  auto number = [](const char *text, std::optional<uint32_t>& index) {
    simdjson::dom::parser parser;
    simdjson::dom::element value;
    const simdjson::padded_string padded(text, std::strlen(text));
    return parser.parse(padded).get(value) == simdjson::SUCCESS && mothershipParseWormholeFleetAddressIndex(value, index);
  };
  std::optional<uint32_t> index = {};
  bool refused = true;
  for (const char *bad : {"16", "-1", "1.0", "\"1\"", "true", "null", "18446744073709551615"}) refused = refused && !number(bad, index) && !index;
  expect(refused && number("0", index) && index == 0u && number("15", index) && index == 15u, "an_index_is_an_integer_from_0_to_15");
  wormhole.source = ExternalAddressSource::distributableSubnet;
  expect(!finish(wormhole, false, true, false), "another_source_is_refused");
  wormhole.hasDNSConfig = true;
  wormhole.dns.bindingName.assign("api"_ctv);
  expect(!finish(wormhole, false, false, false), "a_dns_binding_already_names_an_address");
}

int main(void)
{
  prefixes();
  clusterAddresses();
  indexes();
  starting();
  joiningAFleet();
  returning();
  silence();
  health();
  newStores();
  masters();
  reports();
  dns();
  entries();
  quicKeys();
  plans();
  storms();
  std::printf("%s\n", failures == 0 ? "prodigy_fleet_client_unit: all passed" : "prodigy_fleet_client_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
