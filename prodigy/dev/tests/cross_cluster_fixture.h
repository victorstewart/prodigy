#pragma once

#include <prodigy/mothership/mothership.cluster.registry.h>

static inline bool enableCrossClusterFixtureCluster(MothershipClusterRegistry& registry, uint128_t uuid,
                                             String& failure)
{
  MothershipProdigyCluster cluster = {};
  cluster.name.snprintf<"cross-cluster-fixture-{itoh}"_ctv>(uuid); cluster.clusterUUID = uuid;
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  cluster.architecture = nametagCurrentBuildMachineArchitecture();
  cluster.test.specified = true; cluster.test.workspaceRoot.snprintf<"/tmp/prodigy-cross-cluster-fixture-{itoh}"_ctv>(uuid);
  cluster.test.machineCount = 1; cluster.test.enableFakeIpv4Boundary = false;
  cluster.nBrains = 1; cluster.includeLocalMachine = false; cluster.topology.version = 1;
  ClusterMachine machine = {}; machine.uuid = uuid + 0x10000; machine.isBrain = true;
  machine.kind = MachineConfig::MachineKind::vm; machine.backing = ClusterMachineBacking::owned;
  machine.lifetime = MachineLifetime::owned; cluster.topology.machines.push_back(machine);
  MothershipProdigyCluster stored = {}; bool resumed = false;
  return registry.createCluster(cluster, &stored, &failure) &&
      registry.setClusterCrossClusterMode(cluster.name, 0, MothershipCrossClusterMode::enabled,
                                          stored, resumed, &failure);
}
