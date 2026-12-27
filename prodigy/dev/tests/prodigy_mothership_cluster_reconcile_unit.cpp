#include <prodigy/mothership/mothership.cluster.reconcile.h>
#include <prodigy/mothership/mothership.machine.leave.h>
#include <prodigy/peer.address.helpers.h>
#include <services/debug.h>
#include <prodigy/dev/tests/prodigy_test_ssh_keys.h>

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool says(const String& text, const char *part)
{
  return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(part) != std::string_view::npos;
}

// How machines are emptied before they leave, against a clock and a cluster
// that answers from a list.
static void testMachinesLeave(TestSuite& suite)
{
  auto parse = [](std::vector<const char *> words, MothershipMachineLeaveOptions& options) {
    return mothershipParseMachineLeaveOptions(int(words.size()), const_cast<char **>(words.data()), options);
  };
  MothershipMachineLeaveOptions options = {};
  suite.expect(parse({}, options) && options.mode == MothershipMachineLeaveMode::whenEmpty && options.waitSeconds == 1800, "leave_waits_by_default");
  suite.expect(parse({"--wait=90"}, options) && options.mode == MothershipMachineLeaveMode::whenEmpty && options.waitSeconds == 90, "leave_wait_is_read");
  suite.expect(parse({"--now"}, options) && options.mode == MothershipMachineLeaveMode::now, "leave_now_is_read");
  suite.expect(parse({"--accept-data-loss"}, options) && options.mode == MothershipMachineLeaveMode::acceptDataLoss, "leave_accepted_loss_is_read");
  for (const char *wrong : {"--wait", "--wait=", "--wait=0", "--wait=1s", "--wait=86401", "--wait=99999999999", "--force", ""})
    suite.expect(!parse({wrong}, options), "leave_refuses_another_option");
  suite.expect(!parse({"--now", "--now"}, options), "leave_takes_one_option");

  ClusterStatusReport report = {};
  suite.expect(!mothershipMasterMovesWorkOffMachines(report), "leave_needs_a_master");
  report.machineReports.emplace_back().runningProdigyVersion.assignItoa(ProdigyMachineLeaveMinimumVersion);
  suite.expect(!mothershipMasterMovesWorkOffMachines(report), "leave_asks_the_master_not_another_brain");
  report.machineReports[0].currentMaster = true;
  suite.expect(mothershipMasterMovesWorkOffMachines(report), "leave_is_known_from_its_version_on");
  for (const char *version : {"78", "", "79b"})
  {
    report.machineReports[0].runningProdigyVersion.assign(version);
    suite.expect(!mothershipMasterMovesWorkOffMachines(report), "leave_is_unknown_to_an_older_master");
  }

  // Three Brains: a fourth cannot join on its own, a worker or two Brains can.
  ClusterTopology topology = {};
  for (uint32_t index = 0; index < 3; ++index) topology.machines.emplace_back().isBrain = true;
  AddMachines request = {};
  request.removedMachines.emplace_back().uuid = 7;
  suite.expect(!mothershipMachinesMayJoinFirst(topology, request), "nothing_joins_first_without_a_newcomer");
  request.adoptedMachines.emplace_back();
  suite.expect(mothershipMachinesMayJoinFirst(topology, request), "a_worker_joins_first");
  request.adoptedMachines[0].isBrain = true;
  suite.expect(!mothershipMachinesMayJoinFirst(topology, request), "a_replacement_brain_joins_with_the_removal");
  request.adoptedMachines.emplace_back().isBrain = true;
  suite.expect(mothershipMachinesMayJoinFirst(topology, request), "two_brains_join_first");

  using State = ProdigyMachineLeaveState;
  struct Run {
    std::vector<State> states; // the last one stays; `unknown` is no answer
    bool roomComesLater = false;
    uint32_t waitSeconds = 60;
    int64_t clockMs = 1'000;
    uint32_t asks = 0, kept = 0, said = 0;
    String failure;

    bool go(void)
    {
      ProdigyMachinesLeave leaving = {};
      leaving.clusterUUID = 5;
      leaving.machines.emplace_back().machineUUID = 7;
      return mothershipEmptyMachines(
          leaving, waitSeconds, roomComesLater,
          [&](const ProdigyMachinesLeave& question, ProdigyMachinesLeave& reply, String& askFailure) {
            if (question.action == ProdigyMachineLeaveAction::keep)
            {
              ++kept;
              return true;
            }
            const State state = states[std::min<size_t>(asks++, states.size() - 1)];
            if (state == State::unknown)
            {
              askFailure.assign("no master"_ctv);
              return false;
            }
            reply = question;
            reply.success = true;
            reply.machines[0].state = state;
            if (state == State::busy || state == State::noRoom) reply.machines[0].containers = 3;
            return true;
          },
          [&](const String&) { ++said; }, [&](void) { return clockMs; }, [&](int64_t ms) { clockMs += ms; }, failure);
    }
  };
  Run emptied = {.states = {State::busy, State::busy, State::unknown, State::noRoom, State::empty}};
  suite.expect(emptied.go() && emptied.asks == 5 && emptied.kept == 0 && emptied.said == 3, "leave_waits_until_the_machine_is_empty");
  Run down = {.states = {State::down}};
  suite.expect(down.go() && down.asks == 1, "leave_waits_for_no_machine_that_is_down");
  Run full = {.states = {State::noRoom}};
  suite.expect(!full.go() && full.kept == 1 && full.clockMs >= 61'000 && full.clockMs < 65'000 && says(full.failure, "no machine was removed") &&
                   says(full.failure, "still runs 3 containers"), "leave_keeps_a_machine_that_cannot_empty");
  Run replaced = {.states = {State::busy, State::noRoom}, .roomComesLater = true};
  suite.expect(replaced.go() && replaced.kept == 0 && replaced.clockMs >= 21'000 && replaced.clockMs < 30'000, "leave_goes_on_when_the_room_joins_with_the_removal");
  Run busy = {.states = {State::busy}, .roomComesLater = true};
  suite.expect(!busy.go() && busy.kept == 1, "leave_still_waits_for_what_can_move");
  Run silent = {.states = {State::unknown}};
  suite.expect(!silent.go() && silent.kept == 1 && says(silent.failure, "no master"), "leave_names_a_cluster_that_does_not_answer");
}

int main(void)
{
  TestSuite suite;
  testMachinesLeave(suite);

  MothershipProdigyCluster cluster = {};
  cluster.nBrains = 3;
  cluster.bootstrapSshUser = "root"_ctv;
  cluster.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  cluster.remoteProdigyPath = "/root/prodigy"_ctv;
  cluster.controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = "/run/prodigy/control.sock"_ctv});

  MothershipProdigyClusterMachine adoptedBrain = {};
  adoptedBrain.source = MothershipClusterMachineSource::adopted;
  adoptedBrain.backing = ClusterMachineBacking::cloud;
  adoptedBrain.kind = MachineConfig::MachineKind::vm;
  adoptedBrain.lifetime = MachineLifetime::reserved;
  adoptedBrain.isBrain = true;
  adoptedBrain.cloud.schema = "vm-brain"_ctv;
  adoptedBrain.cloud.providerMachineType = "n2-standard-4"_ctv;
  adoptedBrain.cloud.cloudID.assign("789654123000222"_ctv);
  adoptedBrain.ssh.address.assign("203.0.113.10"_ctv);
  adoptedBrain.ssh.port = 22;
  adoptedBrain.ssh.user = "root"_ctv;
  adoptedBrain.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  prodigyAppendUniqueClusterMachineAddress(adoptedBrain.addresses.publicAddresses, "203.0.113.10"_ctv);
  prodigyAppendUniqueClusterMachineAddress(adoptedBrain.addresses.privateAddresses, "10.0.0.11"_ctv);
  adoptedBrain.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  adoptedBrain.uuid = 0x2002;
  adoptedBrain.rackUUID = 77;
  cluster.machines.push_back(adoptedBrain);

  MothershipProdigyClusterMachineSchema createdSchema = {};
  createdSchema.schema = "vm-brain"_ctv;
  createdSchema.kind = MachineConfig::MachineKind::vm;
  createdSchema.lifetime = MachineLifetime::ondemand;
  createdSchema.providerMachineType = "n2-standard-4"_ctv;
  createdSchema.budget = 2;
  cluster.machineSchemas.push_back(createdSchema);

  MothershipProdigyClusterMachineSchema workerSchema = {};
  workerSchema.schema = "vm-worker"_ctv;
  workerSchema.kind = MachineConfig::MachineKind::vm;
  workerSchema.lifetime = MachineLifetime::ondemand;
  workerSchema.providerMachineType = "n2-standard-8"_ctv;
  workerSchema.budget = 2;
  cluster.machineSchemas.push_back(workerSchema);

  ClusterTopology topology = {};
  topology.version = 5;

  ClusterMachine existingBrain = {};
  existingBrain.source = ClusterMachineSource::adopted;
  existingBrain.backing = ClusterMachineBacking::cloud;
  existingBrain.kind = MachineConfig::MachineKind::vm;
  existingBrain.lifetime = MachineLifetime::reserved;
  existingBrain.isBrain = true;
  existingBrain.cloud.schema = "vm-brain"_ctv;
  existingBrain.cloud.providerMachineType = "n2-standard-4"_ctv;
  existingBrain.cloud.cloudID.assign("789654123000111"_ctv);
  existingBrain.ssh.address.assign("203.0.113.9"_ctv);
  existingBrain.ssh.port = 22;
  existingBrain.ssh.user = "root"_ctv;
  existingBrain.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  prodigyAppendUniqueClusterMachineAddress(existingBrain.addresses.publicAddresses, "203.0.113.9"_ctv, 24, "203.0.113.1"_ctv);
  prodigyAppendUniqueClusterMachineAddress(existingBrain.addresses.privateAddresses, "10.0.0.10"_ctv, 24, "10.0.0.1"_ctv);
  existingBrain.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
  existingBrain.uuid = 0x1001;
  existingBrain.rackUUID = 77;
  topology.machines.push_back(existingBrain);

  AddMachines request = {};
  String failure;
  bool built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built, "reconcile_build_request");
  suite.expect(failure.size() == 0, "reconcile_build_request_no_failure");
  suite.expect(request.bootstrapSshUser.equals(cluster.bootstrapSshUser), "reconcile_bootstrap_ssh_user");
  suite.expect(request.bootstrapSshPrivateKeyPath.equals(cluster.bootstrapSshPrivateKeyPath), "reconcile_bootstrap_ssh_key");
  suite.expect(request.remoteProdigyPath.equals(cluster.remoteProdigyPath), "reconcile_remote_prodigy_path");
  suite.expect(request.controlSocketPath.equals("/run/prodigy/control.sock"_ctv), "reconcile_control_socket_path");
  suite.expect(request.adoptedMachines.size() == 1, "reconcile_missing_adopted_added");
  suite.expect(request.adoptedMachines[0].cloud.schema.equals(adoptedBrain.cloud.schema), "reconcile_adopted_machine_schema");
  suite.expect(request.adoptedMachines[0].cloud.cloudID.equals(adoptedBrain.cloud.cloudID), "reconcile_adopted_cloud_id");
  suite.expect(request.adoptedMachines[0].isBrain, "reconcile_adopted_is_brain");
  suite.expect(request.adoptedMachines[0].uuid == adoptedBrain.uuid, "reconcile_adopted_explicit_uuid_propagated");
  suite.expect(request.adoptedMachines[0].rackUUID == adoptedBrain.rackUUID, "reconcile_adopted_rack_propagated");

  ClusterMachine duplicateAdopted = existingBrain;
  ClusterMachine enrichedExistingBrain = existingBrain;
  enrichedExistingBrain.addresses.privateAddresses[0].gateway.clear();
  prodigyAppendUniqueClusterMachineAddress(enrichedExistingBrain.addresses.privateAddresses, "10.0.2.15"_ctv, 24, "10.0.2.2"_ctv);
  adoptedBrain.rackUUID = 88;
  cluster.machines.clear();
  cluster.machineSchemas.clear();
  cluster.machineSchemas.push_back(createdSchema);
  topology.machines.clear();
  topology.machines.push_back(enrichedExistingBrain);
  cluster.machines.push_back(MothershipProdigyClusterMachine {
      .source = MothershipClusterMachineSource::adopted,
      .backing = duplicateAdopted.backing,
      .kind = duplicateAdopted.kind,
      .lifetime = duplicateAdopted.lifetime,
      .isBrain = duplicateAdopted.isBrain,
      .cloud = duplicateAdopted.cloud,
      .ssh = duplicateAdopted.ssh,
      .addresses = duplicateAdopted.addresses,
      .ownership = duplicateAdopted.ownership,
      .uuid = duplicateAdopted.uuid,
      .rackUUID = adoptedBrain.rackUUID});

  request = {};
  failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built, "reconcile_known_identity_rack_update_accepts_runtime_gateway_omission");
  suite.expect(request.adoptedMachines.size() == 1, "reconcile_known_identity_rack_update_emitted");
  suite.expect(request.adoptedMachines.size() == 1 && request.adoptedMachines[0].uuid == existingBrain.uuid &&
                   request.adoptedMachines[0].rackUUID == 88,
               "reconcile_known_identity_rack_update_preserves_uuid");
  suite.expect(topology.machines[0].rackUUID == 77, "reconcile_known_identity_rack_update_does_not_mutate_topology");

  cluster.machines[0].rackUUID = 77;
  request = {};
  failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built, "reconcile_known_identity_unchanged_rack_ok");
  suite.expect(request.adoptedMachines.empty(), "reconcile_known_identity_unchanged_rack_noop");

  prodigyAppendUniqueClusterMachineAddress(cluster.machines[0].addresses.publicAddresses, "fec0::123"_ctv, 64);
  request = {}; failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built && request.adoptedMachines.size() == 1 &&
      request.adoptedMachines[0].addresses.privateAddresses.size() == 2 &&
      request.adoptedMachines[0].addresses.publicAddresses.size() == 2,
      "reconcile_explicit_uuid_adds_ipv6_preserving_existing_addresses");
  cluster.machines.push_back(cluster.machines[0]);
  request = {}; failure.clear();
  suite.expect(!mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure) && request.adoptedMachines.empty(),
      "reconcile_explicit_uuid_rejects_duplicate_desired_identity");
  cluster.machines.pop_back();
  cluster.machines[0].addresses.publicAddresses.pop_back();

  {
    MothershipProdigyCluster local = cluster;
    local.deploymentMode = MothershipClusterDeploymentMode::local;
    local.includeLocalMachine = true;
    prodigyAppendUniqueClusterMachineAddress(local.machines[0].addresses.publicAddresses, "fec0::123"_ctv, 64);
    ClusterTopology three = topology;
    ClusterMachine other1 = enrichedExistingBrain; other1.uuid = 0x4444; other1.ssh.address = "10.44.0.1"_ctv;
    other1.addresses = {}; other1.peerAddresses.clear();
    prodigyAppendUniqueClusterMachineAddress(other1.addresses.privateAddresses, "10.44.0.1"_ctv, 24);
    ClusterMachine other2 = other1; other2.uuid = 0x5555; other2.ssh.address = "10.44.0.2"_ctv;
    other2.addresses = {}; prodigyAppendUniqueClusterMachineAddress(other2.addresses.privateAddresses, "10.44.0.2"_ctv, 24);
    three.machines.push_back(other1); three.machines.push_back(other2);
    for (const auto& other : {other1, other2}) {
      MothershipProdigyClusterMachine entry = {};
      entry.source = MothershipClusterMachineSource::adopted; entry.backing = other.backing; entry.kind = other.kind;
      entry.lifetime = other.lifetime; entry.isBrain = other.isBrain; entry.cloud = other.cloud; entry.ssh = other.ssh;
      entry.addresses = other.addresses; entry.ownership = other.ownership; entry.uuid = other.uuid; entry.rackUUID = other.rackUUID;
      local.machines.push_back(std::move(entry));
    }
    bool changed = false; request = {}; failure.clear();
    built = mothershipBuildDesiredClusterReconcileRequest(local, local, three, request, changed, &failure, &three.machines[0], true);
    suite.expect(built && changed && three.machines.size() == 3 && request.adoptedMachines.size() == 1 &&
        request.adoptedMachines[0].uuid == three.machines[0].uuid && request.removedMachines.empty() && request.readyMachines.empty(),
        "reconcile_explicit_seed_addition_preserves_three_identities");
    if (request.adoptedMachines.size() == 1) three.machines[0] = request.adoptedMachines[0];
    local.machines.erase(local.machines.begin());
    changed = false; request = {}; failure.clear();
    built = mothershipBuildDesiredClusterReconcileRequest(local, local, three, request, changed, &failure, &three.machines[0], true);
    suite.expect(built && !changed && request.removedMachines.empty() && request.adoptedMachines.empty() &&
        three.machines.size() == 3 && three.machines[0].addresses.publicAddresses.size() == 2,
        "reconcile_canonical_local_spec_retains_seed_address_without_change");
  }

  cluster.machines[0].ssh.address.assign("203.0.113.99"_ctv);
  suite.expect(cluster.machines[0].ssh.address.equals("203.0.113.99"_ctv), "reconcile_explicit_uuid_changed_identity_setup_holds");
  request = {};
  failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built == false, "reconcile_explicit_uuid_rejects_changed_identity");
  suite.expect(failure.equals("adopted explicit UUID requires an unchanged known machine"_ctv), "reconcile_explicit_uuid_changed_identity_reason");
  suite.expect(request.adoptedMachines.empty(), "reconcile_explicit_uuid_changed_identity_has_no_request");
  cluster.machines[0].ssh.address = duplicateAdopted.ssh.address;

  MothershipProdigyClusterMachine sameNatOtherMachine = cluster.machines[0];
  sameNatOtherMachine.uuid = 0x3003;
  sameNatOtherMachine.cloud.cloudID.assign("789654123000333"_ctv);
  sameNatOtherMachine.ssh.address.assign("fd72:6e61:6d65:2::10"_ctv);
  suite.expect(sameNatOtherMachine.cloud.cloudID.equals("789654123000333"_ctv) && sameNatOtherMachine.ssh.address.equals("fd72:6e61:6d65:2::10"_ctv),
      "reconcile_same_nat_other_machine_setup_holds");
  sameNatOtherMachine.addresses.privateAddresses.clear();
  prodigyAppendUniqueClusterMachineAddress(sameNatOtherMachine.addresses.privateAddresses, "10.0.2.15"_ctv, 24, "10.0.2.2"_ctv);
  cluster.machines.push_back(sameNatOtherMachine);
  request = {};
  failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built, "reconcile_explicit_uuid_distinguishes_shared_nat");
  suite.expect(request.adoptedMachines.size() == 1 && request.adoptedMachines[0].uuid == sameNatOtherMachine.uuid,
               "reconcile_explicit_uuid_shared_nat_added");
  cluster.machines.pop_back();

  cluster.machines[0].uuid = 0; // Preserve legacy address-only rack validation.
  cluster.machines[0].rackUUID = 89;
  cluster.machines[0].addresses.privateAddresses[0].address.assign("10.0.0.99"_ctv);
  request = {};
  failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built == false, "reconcile_known_identity_rack_update_rejects_address_change");
  suite.expect(failure.equals("adopted rack update requires an unchanged known machine"_ctv), "reconcile_known_identity_rack_update_address_reason");
  suite.expect(request.adoptedMachines.empty(), "reconcile_known_identity_rack_update_address_has_no_request");
  cluster.machines[0].addresses.privateAddresses[0].address.assign("10.0.0.10"_ctv);
  cluster.machines[0].rackUUID = 77;
  cluster.machines[0].uuid = duplicateAdopted.uuid;

  cluster.nBrains = 5;
  createdSchema.budget = 1;
  cluster.machineSchemas.clear();
  cluster.machineSchemas.push_back(createdSchema);

  request = {};
  failure.clear();
  built = mothershipBuildClusterAddMachinesRequest(cluster, topology, request, &failure);
  suite.expect(built, "reconcile_machine_schemas_ignored_by_manual_request");
  suite.expect(failure.size() == 0, "reconcile_machine_schemas_ignored_no_failure");
  suite.expect(request.adoptedMachines.size() == 0, "reconcile_machine_schemas_ignored_no_adopted");

  {
    MothershipProdigyCluster remoteCluster = {};
    remoteCluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    remoteCluster.nBrains = 1;
    remoteCluster.machineSchemas.push_back(MothershipProdigyClusterMachineSchema {
        .schema = "vm-worker"_ctv,
        .kind = MachineConfig::MachineKind::vm,
        .lifetime = MachineLifetime::ondemand,
        .providerMachineType = "n2-standard-8"_ctv,
        .budget = 1});

    ClusterTopology remoteTopology = {};

    ClusterMachine orphanCreated = {};
    orphanCreated.source = ClusterMachineSource::created;
    orphanCreated.backing = ClusterMachineBacking::cloud;
    orphanCreated.kind = MachineConfig::MachineKind::vm;
    orphanCreated.lifetime = MachineLifetime::ondemand;
    orphanCreated.isBrain = true;
    orphanCreated.cloud.schema = "vm-legacy"_ctv;
    orphanCreated.cloud.providerMachineType = "legacy-type"_ctv;
    orphanCreated.cloud.cloudID = "i-legacy"_ctv;
    orphanCreated.creationTimeMs = 10;
    remoteTopology.machines.push_back(orphanCreated);

    ClusterMachine excessCreated = {};
    excessCreated.source = ClusterMachineSource::created;
    excessCreated.backing = ClusterMachineBacking::cloud;
    excessCreated.kind = MachineConfig::MachineKind::vm;
    excessCreated.lifetime = MachineLifetime::ondemand;
    excessCreated.isBrain = false;
    excessCreated.cloud.schema = "vm-worker"_ctv;
    excessCreated.cloud.providerMachineType = "n2-standard-8"_ctv;
    excessCreated.cloud.cloudID = "i-worker-a"_ctv;
    excessCreated.creationTimeMs = 20;
    remoteTopology.machines.push_back(excessCreated);

    ClusterMachine extraCreated = excessCreated;
    extraCreated.cloud.cloudID = "i-worker-b"_ctv;
    extraCreated.creationTimeMs = 21;
    remoteTopology.machines.push_back(extraCreated);

    request = {};
    failure.clear();
    built = mothershipBuildClusterAddMachinesRequest(remoteCluster, remoteTopology, request, &failure);
    suite.expect(built, "reconcile_remote_created_machines_ignored_build");
    suite.expect(failure.size() == 0, "reconcile_remote_created_machines_ignored_no_failure");
    suite.expect(request.removedMachines.size() == 0, "reconcile_remote_created_machines_ignored_no_removals");
  }

  {
    MothershipProdigyCluster localControlCluster = {};
    localControlCluster.deploymentMode = MothershipClusterDeploymentMode::local;
    localControlCluster.includeLocalMachine = true;
    localControlCluster.nBrains = 1;

    MothershipProdigyCluster localDesiredCluster = localControlCluster;
    localDesiredCluster.includeLocalMachine = false;
    localDesiredCluster.machines.push_back(adoptedBrain);

    ClusterMachine localMachine = {};
    localMachine.source = ClusterMachineSource::adopted;
    localMachine.backing = ClusterMachineBacking::owned;
    localMachine.kind = MachineConfig::MachineKind::vm;
    localMachine.lifetime = MachineLifetime::owned;
    localMachine.isBrain = true;
    prodigyAppendUniqueClusterMachineAddress(localMachine.addresses.privateAddresses, "10.0.0.5"_ctv);
    localMachine.ssh.address = "10.0.0.5"_ctv;
    localMachine.ssh.user = "root"_ctv;
    localMachine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
    localMachine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;

    ClusterTopology localTopology = {};
    localTopology.machines.push_back(localMachine);
    ClusterMachine existingDesiredAdopted = {};
    mothershipFillAdoptedClusterMachine(adoptedBrain, existingDesiredAdopted);
    localTopology.machines.push_back(existingDesiredAdopted);

    request = {};
    failure.clear();
    bool changed = false;
    built = mothershipBuildDesiredClusterReconcileRequest(
        localControlCluster,
        localDesiredCluster,
        localTopology,
        request,
        changed,
        &failure,
        &localMachine,
        true);
    suite.expect(built, "reconcile_local_remove_builds");
    suite.expect(failure.size() == 0, "reconcile_local_remove_no_failure");
    suite.expect(changed, "reconcile_local_remove_changed");
    suite.expect(request.removedMachines.size() == 1, "reconcile_local_remove_marks_local_machine");
    suite.expect(request.removedMachines[0].sameIdentityAs(localMachine), "reconcile_local_remove_matches_local_machine");
    suite.expect(request.adoptedMachines.size() == 0, "reconcile_local_remove_keeps_present_adopted_machine");
  }

  {
    MothershipProdigyCluster localControlCluster = {};
    localControlCluster.deploymentMode = MothershipClusterDeploymentMode::local;
    localControlCluster.includeLocalMachine = false;
    localControlCluster.nBrains = 1;
    localControlCluster.machines.push_back(adoptedBrain);

    MothershipProdigyCluster localDesiredCluster = localControlCluster;
    localDesiredCluster.includeLocalMachine = true;

    ClusterMachine localMachine = {};
    localMachine.source = ClusterMachineSource::adopted;
    localMachine.backing = ClusterMachineBacking::owned;
    localMachine.kind = MachineConfig::MachineKind::vm;
    localMachine.lifetime = MachineLifetime::owned;
    localMachine.isBrain = true;
    prodigyAppendUniqueClusterMachineAddress(localMachine.addresses.privateAddresses, "10.0.0.5"_ctv);
    localMachine.ssh.address = "10.0.0.5"_ctv;
    localMachine.ssh.user = "root"_ctv;
    localMachine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
    localMachine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;

    ClusterTopology remoteOnlyTopology = {};
    ClusterMachine existingDesiredAdopted = {};
    mothershipFillAdoptedClusterMachine(adoptedBrain, existingDesiredAdopted);
    remoteOnlyTopology.machines.push_back(existingDesiredAdopted);

    request = {};
    failure.clear();
    bool changed = false;
    built = mothershipBuildDesiredClusterReconcileRequest(
        localControlCluster,
        localDesiredCluster,
        remoteOnlyTopology,
        request,
        changed,
        &failure,
        &localMachine,
        false);
    // Only the Brain can issue the credentials that a new member needs.
    suite.expect(built == false && changed == false, "reconcile_local_add_to_existing_cluster_refused");
    suite.expect(request.readyMachines.empty() && request.adoptedMachines.empty(), "reconcile_local_add_requests_nothing");
    suite.expect(std::strstr(failure.c_str(), "List other machines in machines") != nullptr, "reconcile_local_add_names_the_way_to_add_it");

    built = mothershipBuildDesiredClusterReconcileRequest(
        localControlCluster, localDesiredCluster, remoteOnlyTopology, request, changed, &failure, &localMachine, true);
    suite.expect(built && changed == false && failure.empty(), "reconcile_local_member_needs_no_change");
  }

  {
    // Which of the names and addresses that SSH may be given are this machine.
    std::string pattern = (std::filesystem::temp_directory_path() / "prodigy-host-keys-XXXXXX").string();
    const std::filesystem::path hostKeys = ::mkdtemp(pattern.data());
    std::ofstream(hostKeys / "ssh_host_rsa_key.pub") << "ssh-rsa AAAArsa root@here\n";
    std::ofstream(hostKeys / "ssh_host_ed25519_key.pub") << "ssh-ed25519 AAAAhere root@here\n";
    std::ofstream(hostKeys / "known_guest.pub") << "ssh-ed25519 AAAAguest root@guest\n";
    const auto own = [&](const String& address, uint16_t port = 22, const String& hostKey = "ssh-ed25519 AAAAguest"_ctv) {
      ClusterMachineSSH ssh = {};
      ssh.address = address;
      ssh.port = port;
      ssh.hostPublicKeyOpenSSH = hostKey;
      return mothershipSSHReachesThisMachine(ssh, hostKeys);
    };
    suite.expect(own("127.0.0.1"_ctv) && own("127.0.1.1"_ctv) && own("::1"_ctv) && own("localhost"_ctv), "own_machine_loopback");
    suite.expect(own("192.0.2.77"_ctv) == false && own("2001:db8::77"_ctv) == false && own({}) == false, "own_machine_not_another");
    suite.expect(own("127.0.0.1"_ctv, 2222) == false && own("127.0.0.1"_ctv, 2222, {}) == false, "own_machine_not_a_loopback_port_of_a_guest");
    suite.expect(own("127.0.0.1"_ctv, 2222, "ssh-ed25519 AAAAhere"_ctv) && own("127.0.0.1"_ctv, 2222, "ssh-rsa AAAArsa other comment\n"_ctv), "own_machine_loopback_port_with_its_host_key");
    suite.expect(own("192.0.2.77"_ctv, 2222, "ssh-ed25519 AAAAhere"_ctv) == false, "own_machine_not_another_address_with_its_host_key");
    Vector<ClusterMachinePeerAddress> addresses = {};
    prodigyCollectLocalPeerAddressCandidates(""_ctv, {}, addresses);
    bool usual = true, guest = false, proven = true;
    for (const ClusterMachinePeerAddress& candidate : addresses)
    {
      usual = usual && own(candidate.address);
      guest = guest || own(candidate.address, 2222);
      proven = proven && own(candidate.address, 2222, "ssh-ed25519 AAAAhere"_ctv);
    }
    suite.expect(addresses.empty() == false && usual, "own_machine_every_interface_address");
    suite.expect(guest == false, "own_machine_not_an_interface_port_of_a_guest");
    suite.expect(proven, "own_machine_interface_port_with_its_host_key");
    std::filesystem::remove_all(hostKeys);

    Vector<MothershipProdigyClusterMachine> machines = {adoptedBrain}, stored = {};
    failure.clear();
    suite.expect(mothershipRefuseOwnMachine(machines, stored, &failure) && failure.empty(), "own_machine_others_are_accepted");
    machines.push_back(adoptedBrain);
    machines[1].ssh.address = "127.0.0.1"_ctv;
    machines[1].ssh.port = 22;
    suite.expect(mothershipRefuseOwnMachine(machines, stored, &failure) == false && std::strstr(failure.c_str(), "127.0.0.1 is the machine that runs Mothership") != nullptr,
                 "own_machine_refused_by_address");
    suite.expect(mothershipRefuseOwnMachine(machines, machines, &failure), "own_machine_of_an_older_cluster_stays");
  }

  {
    // The registry of a cluster that includes "the local machine" moved.
    MothershipProdigyCluster cluster = {};
    cluster.name = "old"_ctv;
    cluster.clusterUUID = 0xC1;
    cluster.deploymentMode = MothershipClusterDeploymentMode::local;
    cluster.includeLocalMachine = true;
    cluster.machines.push_back(adoptedBrain);
    ClusterMachine declared = {}, member = {}, found = {};
    mothershipFillAdoptedClusterMachine(adoptedBrain, declared);
    member.uuid = 0xD2;
    member.isBrain = true;
    prodigyAppendUniqueClusterMachineAddress(member.addresses.privateAddresses, "10.9.0.5"_ctv);
    prodigyAppendUniqueClusterMachinePeerAddress(member.peerAddresses, ClusterMachinePeerAddress {"10.9.0.5"_ctv, 24});
    cluster.topology.machines.push_back(declared);
    cluster.topology.machines.push_back(member);
    suite.expect(mothershipFindIncludedLocalMember(cluster, found) && found.uuid == 0xD2, "local_member_is_the_undeclared_one");

    MothershipThisMachine here = {};
    prodigyAppendUniqueClusterMachinePeerAddress(here.probe.peerAddresses, ClusterMachinePeerAddress {"10.9.0.6"_ctv, 24});
    suite.expect(mothershipThisMachineIsLocalMember(cluster, here) == false, "local_member_not_a_machine_without_state");
    here.hasState = true;
    here.ownerClusterUUID = 0xC2;
    here.probe.peerAddresses[0].address = "10.9.0.5"_ctv;
    suite.expect(mothershipThisMachineIsLocalMember(cluster, here) == false, "local_member_not_a_machine_of_another_cluster_with_its_address");
    here.ownerClusterUUID = 0xC1;
    here.probe.peerAddresses[0].address = "10.9.0.6"_ctv;
    suite.expect(mothershipThisMachineIsLocalMember(cluster, here), "local_member_after_its_address_changed");
    here = {};
    prodigyAppendUniqueClusterMachinePeerAddress(here.probe.peerAddresses, ClusterMachinePeerAddress {"10.9.0.5"_ctv, 24});
    suite.expect(mothershipThisMachineIsLocalMember(cluster, here), "local_member_that_was_wiped_already");

    String text = {};
    mothershipDescribeAbsentLocalMember(cluster, found, text);
    suite.expect(std::strstr(text.c_str(), "10.9.0.5") != nullptr && std::strstr(text.c_str(), "still has the cluster's keys and data") != nullptr, "local_member_is_named_with_its_address");

    // From elsewhere the member can stay or leave, and is wiped like others.
    MothershipProdigyCluster desired = cluster;
    AddMachines built = {};
    bool changed = true;
    suite.expect(mothershipBuildDesiredClusterReconcileRequest(cluster, desired, cluster.topology, built, changed, &failure, &found, true) && changed == false,
                 "local_member_stays_when_managed_from_elsewhere");
    desired.includeLocalMachine = false;
    suite.expect(mothershipBuildDesiredClusterReconcileRequest(cluster, desired, cluster.topology, built, changed, &failure, &found, true) &&
                     built.removedMachines.size() == 1 && built.removedMachines[0].uuid == 0xD2,
                 "local_member_leaves_when_managed_from_elsewhere");
  }

  {
    MothershipProdigyCluster localControlCluster = {};
    localControlCluster.deploymentMode = MothershipClusterDeploymentMode::local;
    localControlCluster.includeLocalMachine = false;
    localControlCluster.nBrains = 1;
    localControlCluster.machines.push_back(adoptedBrain);

    MothershipProdigyCluster localDesiredCluster = localControlCluster;
    localDesiredCluster.machines.clear();

    ClusterTopology remoteOnlyTopology = {};
    remoteOnlyTopology.machines.push_back(existingBrain);

    request = {};
    failure.clear();
    bool changed = false;
    built = mothershipBuildDesiredClusterReconcileRequest(
        localControlCluster,
        localDesiredCluster,
        remoteOnlyTopology,
        request,
        changed,
        &failure);
    suite.expect(built, "reconcile_remove_adopted_builds");
    suite.expect(failure.size() == 0, "reconcile_remove_adopted_no_failure");
    suite.expect(changed, "reconcile_remove_adopted_changed");
    suite.expect(request.removedMachines.size() == 1, "reconcile_remove_adopted_marks_machine");
    suite.expect(request.removedMachines[0].sameIdentityAs(existingBrain), "reconcile_remove_adopted_matches_machine");
    suite.expect(request.adoptedMachines.size() == 0, "reconcile_remove_adopted_no_missing_adds");
  }

  {
    // Beside a running Prodigy the probe has addresses, but no UUID.
    ClusterTopology topology = {};
    for (const char *address : {"10.0.0.5", "10.0.0.6"})
    {
      ClusterMachine& member = topology.machines.emplace_back();
      member.uuid = 0x51 + topology.machines.size();
      prodigyAppendUniqueClusterMachineAddress(member.addresses.privateAddresses, String(address));
    }
    ClusterMachine probe = {}, found = {};
    prodigyAppendUniqueClusterMachineAddress(probe.addresses.privateAddresses, "10.0.0.6"_ctv);
    failure.assign("stale"_ctv);
    suite.expect(mothershipFindLocalMachineInTopology(topology, probe, true, found, &failure) && found.uuid == topology.machines[1].uuid && failure.empty(),
                 "find_local_machine_by_address_beside_a_running_prodigy");

    ClusterMachine stranger = {};
    prodigyAppendUniqueClusterMachineAddress(stranger.addresses.privateAddresses, "10.0.0.7"_ctv);
    suite.expect(mothershipFindLocalMachineInTopology(topology, stranger, true, found, &failure) == false && failure.size() > 0,
                 "find_local_machine_running_prodigy_without_a_match_is_unknown");
    suite.expect(mothershipFindLocalMachineInTopology(topology, stranger, false, found, &failure) == false && failure.empty(),
                 "find_local_machine_without_prodigy_is_no_member");
    stranger = probe;
    stranger.uuid = 0x99;
    suite.expect(mothershipFindLocalMachineInTopology(topology, stranger, false, found, &failure) == false && failure.empty() && found.uuid == 0x99,
                 "find_local_machine_goes_by_its_uuid_if_known");

    topology.machines.push_back(topology.machines[1]);
    topology.machines[2].uuid = 0x77;
    suite.expect(mothershipFindLocalMachineInTopology(topology, probe, true, found, &failure) == false && failure.size() > 0,
                 "find_local_machine_refuses_an_ambiguous_address");
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
