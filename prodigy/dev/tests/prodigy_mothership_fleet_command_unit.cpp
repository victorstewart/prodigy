// The fleet commands through the real Mothership binary. Two stand-in master
// Brains answer on Unix sockets as a Prodigy that supports fleets does.

#include <prodigy/dev/tests/prodigy_test_stand_in_brain.h>
#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.daemon.h>
#include <prodigy/mothership/mothership.fleet.h>
#include <services/debug.h>

#include <cstdio>
#include <filesystem>
#include <string>

#include <unistd.h>

static int failures = 0;
static void expect(bool ok, const char *name, const std::string& detail = {})
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (ok) return;
  ++failures;
  if (!detail.empty()) std::fprintf(stderr, "%s\n", detail.c_str());
}

static std::string scratch;
static int exitCode = 0;

static std::string run(const std::string& arguments, const char *before = "")
{
  std::string output, command = "PRODIGY_MOTHERSHIP_TIDESDB_PATH=" + scratch + "/db " + before + " " PRODIGY_TEST_BINARY_DIR "/mothership " + arguments + " 2>&1";
  FILE *pipe = ::popen(command.c_str(), "r");
  char buffer[4096];
  while (size_t got = std::fread(buffer, 1, sizeof(buffer), pipe)) output.append(buffer, got);
  exitCode = ::pclose(pipe);
  return output;
}

static bool has(const std::string& output, const char *part)
{
  return output.find(part) != std::string::npos;
}

static bool registerCluster(const char *name, StandInBrain& brain)
{
  MothershipProdigyCluster cluster = {}, stored = {};
  cluster.name.assign(name);
  cluster.deploymentMode = MothershipClusterDeploymentMode::local;
  cluster.includeLocalMachine = true;
  MothershipProdigyClusterControl control = {};
  control.kind = MothershipClusterControlKind::unixSocket;
  control.path.assign(brain.path.c_str());
  cluster.controls.push_back(control);
  MothershipProdigyClusterMachineSchema schema = {};
  schema.schema = "local-dev"_ctv;
  schema.kind = MachineConfig::MachineKind::bareMetal;
  cluster.machineSchemas.push_back(schema);
  cluster.bgp.specified = true;
  cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
  cluster.environmentConfigured = true;
  cluster.datacenterFragment = 0;
  String failure = {};
  if (!MothershipClusterRegistry().createCluster(cluster, &stored, &failure))
  {
    std::fprintf(stderr, "%s\n", failure.c_str());
    return false;
  }
  brain.clusterUUID = stored.clusterUUID;
  return true;
}

int main(void)
{
  scratch = prodigyTestScratchTemplate("fleet-cmd-XXXXXX");
  if (::mkdtemp(scratch.data()) == nullptr) return 1;
  ::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", (scratch + "/db").c_str(), 1);
  std::filesystem::create_directories(scratch + "/db");
  MothershipDaemon::installClient(PRODIGY_TEST_BINARY_DIR "/mothership");
  {
    StandInBrain one(scratch + "/one.sock"), two(scratch + "/two.sock");
    one.applications[1].assign("Alpha"_ctv);
    two.applications[2].assign("Beta"_ctv);
    expect(registerCluster("one", one) && registerCluster("two", two), "two_clusters_are_registered");

    std::string output = run("addFleetCluster one");
    expect(exitCode != 0 && has(output, "createFleet first"), "a_fleet_comes_first", output);
    output = run("createFleet 2602:fac0::/40");
    expect(exitCode == 0 && has(output, "created=1") && has(output, "configureSecretStore"), "the_fleet_is_created", output);
    output = run("addFleetCluster one");
    expect(exitCode == 0 && has(output, "success=1 cluster=one tag=1 state=serving") && has(output, "clustersNotTold=0"), "a_cluster_is_added", output);
    expect(!has(output, "only this Mothership has the key"), "a_fleet_change_does_not_repeat_the_backup_warning", output);
    expect(has(output, "until its /48 is routed"), "a_slice_that_nothing_advertises_is_mentioned", output);
    {
      std::lock_guard guard(one.mutex);
      expect(one.roster.find(1) != nullptr && one.roster.find(1)->name.equals("one"_ctv), "it_holds_a_signed_roster");
    }

    IPPrefix reserved = {};
    (void)prodigyFleetReservedSubnet(IPPrefix("2602:fac0::", true, 40), 2, reserved);
    {
      std::lock_guard guard(two.mutex);
      RoutableResourceLease lease = {};
      lease.kind = RoutableResourceLeaseKind::wormholeAddress;
      lease.owner.applicationID = 2;
      lease.address = reserved.network;
      lease.address.v6[15] = 9;
      two.leases.leases.push_back(lease);
    }
    output = run("addFleetCluster two --hold --path-mtu 1450");
    expect(exitCode != 0 && has(output, "application 2 uses it"), "an_address_in_the_reserved_subnet_is_named", output);
    {
      std::lock_guard guard(two.mutex);
      two.leases.leases.clear();
    }
    output = run("addFleetCluster two --hold --path-mtu 1450");
    expect(exitCode == 0 && has(output, "cluster=two tag=2 state=joining"), "a_cluster_can_be_held_back", output);
    output = run("fleetStatus");
    expect(exitCode == 0 && has(output, "clusters=2 applications=2") && has(output, "slice=2602:fac0:2::/48 state=joining removing=0 pathMTU=1450") &&
               has(output, "bytesBehind=4096 oldestWaitingMs=90000"), "status_shows_clusters_and_streams", output);

    expect(has(output, "advertisingSlice=1 advertisingShared=0 sharedReason=\"not serving\"\n"), "status_explains_shared_advertising", output);

    output = run("reserveApplicationID two '{\"applicationName\":\"Gamma\"}'");
    expect(exitCode == 0, "an_application_is_reserved", output);
    output = run("reserveApplicationID one '{\"applicationName\":\"Gamma\"}'");
    {
      std::scoped_lock guard(one.mutex, two.mutex);
      expect(exitCode == 0 && two.applications[3].equals("Gamma"_ctv) && one.applications[3].equals("Gamma"_ctv) && one.applications.size() == 2,
             "it_has_one_id_in_both_clusters", output);
    }
    output = run("reserveApplicationID one '{\"applicationName\":\"Delta\",\"requestedApplicationID\":2}'");
    expect(exitCode != 0, "an_id_of_another_cluster_is_refused", output);

    two.stop();
    output = run("setFleetClusterPathMTU one 1460");
    expect(exitCode == 0 && has(output, "clustersNotTold=1") && has(output, "is tried again later"), "a_cluster_that_is_away_holds_up_nothing", output);
    two.start();
    output = run("serveFleetCluster two");
    expect(exitCode == 0 && has(output, "state=serving") && has(output, "clustersNotTold=0"), "it_catches_up", output);

    output = run("registerRoutableSubnet one '{\"name\":\"bad\",\"kind\":\"BGP\",\"prefix\":\"2602:fac0:1:ffff::7/128\",\"routing\":\"BGP\",\"usage\":\"wormholes\",\"ingressScope\":\"singleMachine\"}'");
    expect(exitCode != 0 && has(output, "reserved for the fleet"), "a_prefix_in_the_reserved_subnet_is_refused", output);
    output = run("removeCluster two");
    expect(exitCode != 0 && has(output, "removeFleetCluster two first"), "a_member_is_not_destroyed", output);

    output = run("removeFleetCluster two", "timeout 5");
    expect(exitCode != 0 && has(output, "still has writes for one"), "a_removal_waits_for_the_last_writes", output);
    uint32_t looks = 0;
    {
      std::lock_guard guard(two.mutex);
      looks = two.looks;
    }
    output = run("queryPublicIPv6FleetPool");
    {
      std::lock_guard guard(two.mutex);
      expect(exitCode == 0 && two.looks > looks && two.roster.find(2)->state == ProdigyFleetClusterState::draining, "any_command_goes_on_with_it", output);
      looks = two.looks;
    }
    {
      std::lock_guard guard(one.mutex);
      one.peerLinkUp = false;
    }
    two.stop();
    output = run("removeFleetCluster two");
    expect(exitCode == 0 && has(output, "cluster=two tag=2 state=removed"), "a_cluster_that_is_gone_goes_at_once", output);
    output = run("fleetStatus");
    expect(has(output, "retiredTags=2") && has(output, "removed=two tag=2 notToldYet=1"), "its_tag_is_retired", output);
    expect(one.trouble.empty() && two.trouble.empty(), "every_request_was_expected", one.trouble + two.trouble);
  }
  // The daemon also serves this process, so "stop" would wait for it. It ends
  // by itself once its state is gone and this process has exited.
  std::error_code error = {};
  std::filesystem::remove_all(scratch, error);
  std::printf("%s\n", failures == 0 ? "prodigy_mothership_fleet_command_unit: all passed" : "prodigy_mothership_fleet_command_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
