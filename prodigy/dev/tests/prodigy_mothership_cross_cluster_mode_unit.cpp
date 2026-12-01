#include <prodigy/mothership/mothership.cluster.registry.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>

class TestSuite {
public:
  int failed = 0;
  void expect(bool condition, const char *name)
  {
    basics_log("%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) std::fprintf(stderr, "FAIL: %s\n", name);
    if (!condition) ++failed;
  }
};

static MothershipProdigyCluster cluster(const char *name, uint128_t uuid)
{
  MothershipProdigyCluster result = {};
  result.name.assign(name); result.clusterUUID = uuid;
  result.deploymentMode = MothershipClusterDeploymentMode::test;
  result.architecture = nametagCurrentBuildMachineArchitecture();
  result.test.specified = true;
  result.test.workspaceRoot.snprintf<"/tmp/prodigy-cross-cluster-mode-{itoh}"_ctv>(uuid);
  result.test.machineCount = 1; result.test.enableFakeIpv4Boundary = false;
  result.nBrains = 1; result.includeLocalMachine = false; result.topology.version = 1;
  ClusterMachine machine = {}; machine.uuid = uuid + 0x10000; machine.isBrain = true;
  machine.kind = MachineConfig::MachineKind::vm; machine.backing = ClusterMachineBacking::owned;
  machine.lifetime = MachineLifetime::owned;
  result.topology.machines.push_back(machine);
  return result;
}

int main()
{
  const char *root = std::getenv("PRODIGY_TEST_TMPDIR");
  std::filesystem::path path = std::filesystem::path(root ? root : "/tmp") / "prodigy-cross-cluster-mode-unit";
  std::filesystem::remove_all(path);
  std::filesystem::create_directories(path);
  TestSuite suite;
  String failure = {};
  String dbPath(path.c_str());
  auto first = cluster("first", 0x1001), second = cluster("second", 0x1002), third = cluster("third", 0x1003), stored = MothershipProdigyCluster {};
  {
  MothershipClusterRegistry registry(dbPath);
  suite.expect(registry.createCluster(first, &stored, &failure) && stored.crossClusterMode == MothershipCrossClusterMode::disabled &&
                   stored.crossClusterModeGeneration == 0,
               "new_cluster_cross_cluster_mode_defaults_disabled");
  suite.expect(registry.createCluster(second, &stored, &failure), "second_cluster_created");
  suite.expect(registry.createCluster(third, &stored, &failure), "third_cluster_created");
  suite.expect(!registry.crossClusterActiveAuthorized(first.clusterUUID, second.clusterUUID, &failure),
               "active_cross_cluster_requires_both_explicit_opt_ins");
  suite.expect(registry.crossClusterCleanupAuthorized(first.clusterUUID, second.clusterUUID, &failure),
               "cleanup_authorized_while_both_clusters_disabled");

  bool resumed = false;
  const bool firstEnabled = registry.setClusterCrossClusterMode("first"_ctv, 0, MothershipCrossClusterMode::enabled, stored, resumed, &failure);
  suite.expect(firstEnabled &&
                   !resumed && stored.crossClusterModeGeneration == 1,
               "enable_is_durable_generation_fenced_transition");
  suite.expect(registry.setClusterCrossClusterMode("first"_ctv, 0, MothershipCrossClusterMode::enabled, stored, resumed, &failure) &&
                   resumed && stored.crossClusterModeGeneration == 1,
               "lost_enable_response_retries_exact_durable_transition");
  suite.expect(!registry.crossClusterActiveAuthorized(first.clusterUUID, second.clusterUUID, &failure),
               "one_enabled_cluster_does_not_authorize_pairing");
  suite.expect(registry.setClusterCrossClusterMode("second"_ctv, 0, MothershipCrossClusterMode::enabled, stored, resumed, &failure) &&
                   registry.crossClusterActiveAuthorized(first.clusterUUID, second.clusterUUID, &failure),
               "both_enabled_clusters_authorize_active_intercluster_work");
  Vector<uint128_t> threeSites = {first.clusterUUID, second.clusterUUID, third.clusterUUID};
  suite.expect(!registry.crossClusterScopeActiveAuthorized(threeSites, &failure),
               "three_site_scope_rejects_when_any_declared_site_is_disabled");
  suite.expect(registry.setClusterCrossClusterMode("third"_ctv, 0, MothershipCrossClusterMode::enabled, stored, resumed, &failure) &&
                   registry.crossClusterScopeActiveAuthorized(threeSites, &failure),
               "three_site_scope_requires_and_accepts_every_explicit_opt_in");
  suite.expect(!registry.setClusterCrossClusterMode("second"_ctv, 0, MothershipCrossClusterMode::disabled, stored, resumed, &failure),
               "stale_mode_generation_rejected");
  suite.expect(registry.setClusterCrossClusterMode("first"_ctv, 1, MothershipCrossClusterMode::disabled, stored, resumed, &failure) &&
                   stored.crossClusterModeGeneration == 2 && !registry.crossClusterActiveAuthorized(first.clusterUUID, second.clusterUUID, &failure) &&
                   registry.crossClusterCleanupAuthorized(first.clusterUUID, second.clusterUUID, &failure),
               "disable_blocks_new_work_but_keeps_cleanup_authorized");
  }

  {
    MothershipClusterRegistry reopened(dbPath);
    MothershipProdigyCluster recovered = {};
    suite.expect(reopened.getCluster("first"_ctv, recovered, &failure) &&
                     recovered.crossClusterMode == MothershipCrossClusterMode::disabled && recovered.crossClusterModeGeneration == 2,
                 "mode_and_generation_survive_registry_reopen");
  }
  std::filesystem::remove_all(path);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
