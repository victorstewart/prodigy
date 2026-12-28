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
    int64_t clockMs = 1'000, responseMs = 0;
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
            clockMs += responseMs;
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
  Run shortWait = {.states = {State::busy, State::empty}, .waitSeconds = 1};
  suite.expect(!shortWait.go() && shortWait.clockMs == 2'000 && shortWait.asks == 1 && shortWait.kept == 1,
               "leave_does_not_poll_again_after_the_deadline");
  Run late = {.states = {State::empty}, .waitSeconds = 1, .responseMs = 1'001};
  suite.expect(!late.go() && late.kept == 1, "leave_does_not_accept_a_late_empty_reply");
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
    // A member got another address, and the cluster recorded it.
    const auto declare = [&](const String& ssh, std::initializer_list<const char *> addresses, const String& key) {
      MothershipProdigyClusterMachine machine = {};
      machine.source = MothershipClusterMachineSource::adopted;
      machine.backing = ClusterMachineBacking::owned;
      machine.ssh.address = ssh;
      machine.ssh.user = "root"_ctv;
      machine.ssh.hostPublicKeyOpenSSH = key;
      for (const char *address : addresses) machine.addresses.privateAddresses.push_back(ClusterMachineAddress {String(address), 24, {}});
      return machine;
    };
    const auto member = [&](uint128_t uuid, const MothershipProdigyClusterMachine& machine) {
      ClusterMachine entry = {};
      mothershipFillAdoptedClusterMachine(machine, entry);
      entry.uuid = uuid;
      return entry;
    };
    const auto text = [](MothershipProdigyClusterMachine& machine) {
      std::string out = machine.ssh.address.c_str();
      for (ClusterMachineAddress& address : machine.addresses.privateAddresses) out += std::string(" ") + address.address.c_str();
      return out;
    };
    const String keyA = "ssh-ed25519 AAAAa"_ctv, keyB = "ssh-ed25519 AAAAb"_ctv;
    const auto follow = [&](MothershipProdigyClusterMachine machine, const MothershipProdigyClusterMachine& now, uint128_t uuid = 0) {
      Vector<MothershipProdigyClusterMachine> machines = {machine, declare("10.0.0.6"_ctv, {"10.0.0.6"}, keyB)};
      machines[0].uuid = uuid;
      ClusterTopology topology = {};
      topology.machines.push_back(member(0xA1, now));
      topology.machines.push_back(member(0xB1, machines[1]));
      const bool followed = mothershipFollowMovedAdoptedMachines(machines, topology);
      return followed ? text(machines[0]) : std::string("same");
    };
    const auto moved = declare("10.0.0.9"_ctv, {"10.0.0.9"}, "ssh-ed25519 AAAAa root@a"_ctv);
    suite.expect(follow(declare("10.0.0.5"_ctv, {"10.0.0.5"}, keyA), moved) == "10.0.0.9 10.0.0.9", "declared_machine_follows_its_recorded_address");
    suite.expect(follow(declare("10.0.0.5"_ctv, {}, keyA), moved) == "10.0.0.9", "declared_ssh_address_follows_alone");
    suite.expect(follow(declare("203.0.113.5"_ctv, {"10.0.0.5"}, keyA), moved) == "203.0.113.5 10.0.0.9", "declared_public_ssh_address_stays");
    suite.expect(follow(declare("a.example"_ctv, {"10.0.0.5"}, keyA), moved) == "a.example 10.0.0.9", "declared_ssh_name_stays");
    suite.expect(follow(declare("10.0.0.6"_ctv, {"10.0.0.6"}, keyA), moved) == "10.0.0.9 10.0.0.9", "declared_machine_is_not_the_one_that_took_its_address");
    suite.expect(follow(declare("10.0.0.9"_ctv, {"10.0.0.9", "fd00::9"}, keyA), moved) == "same", "declared_new_address_stays");
    suite.expect(follow(declare("10.0.0.5"_ctv, {"10.0.0.5"}, keyA), moved, 0xA2) == "same", "declared_uuid_of_another_machine_follows_nothing");
    suite.expect(follow(declare("10.0.0.5"_ctv, {"10.0.0.5"}, keyA), moved, 0xA1) == "10.0.0.9 10.0.0.9", "declared_uuid_follows_its_machine");
    suite.expect(follow(declare("10.0.0.5"_ctv, {"10.0.0.5"}, keyB), moved) == "same", "declared_machines_with_one_host_key_follow_nothing");

    MothershipProdigyCluster cluster = {};
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.machines = {declare("10.0.0.5"_ctv, {"10.0.0.5"}, keyA)};
    ClusterTopology topology = {};
    topology.machines.push_back(member(0xA1, moved));
    bool changed = false;
    failure.clear();
    suite.expect(mothershipBuildDesiredClusterReconcileRequest(cluster, cluster, topology, request, changed, &failure) == false && request.removedMachines.empty() &&
                     std::strstr(failure.c_str(), "Declare it at 10.0.0.9") != nullptr,
                 "moved_machine_is_never_removed_as_another_one");
    suite.expect(mothershipFollowMovedAdoptedMachines(cluster.machines, topology) &&
                     mothershipBuildDesiredClusterReconcileRequest(cluster, cluster, topology, request, changed, &failure) && changed == false,
                 "followed_machine_needs_no_change");
    {
      // C took the address that the cluster still has on record for B.
      const String keyC = "ssh-ed25519 AAAAc"_ctv;
      const auto a = declare("10.0.0.10"_ctv, {"10.0.0.10"}, keyA), b = declare("10.0.0.11"_ctv, {"10.0.0.11"}, keyB), c = declare("10.0.0.12"_ctv, {"10.0.0.12"}, keyC),
                 taken = declare("10.0.0.11"_ctv, {"10.0.0.11"}, keyC);
      MothershipProdigyCluster local = {};
      local.deploymentMode = MothershipClusterDeploymentMode::local;
      local.includeLocalMachine = false;
      local.machines = {a, c};
      for (const bool awayFirst : {true, false})
      {
        ClusterTopology held = {};
        held.machines.push_back(member(0xA1, a));
        held.machines.push_back(awayFirst ? member(0xB1, b) : member(0xC1, taken));
        held.machines.push_back(awayFirst ? member(0xC1, taken) : member(0xB1, b));
        MothershipProdigyCluster desired = local;
        suite.expect(mothershipFollowMovedAdoptedMachines(desired.machines, held) && mothershipBuildDesiredClusterReconcileRequest(local, desired, held, request, changed, &failure) && changed &&
                         request.adoptedMachines.empty() && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xB1,
                     "member_away_is_removed_though_another_has_its_address");
        desired.machines = {a, b, c};
        suite.expect(mothershipFollowMovedAdoptedMachines(desired.machines, held) && mothershipBuildDesiredClusterReconcileRequest(local, desired, held, request, changed, &failure) && changed == false,
                     "members_with_one_recorded_address_both_stay");
      }

      // A and B are clones with one host key. B moved, and C took its address.
      ClusterTopology clones = {};
      clones.machines.push_back(member(0xA1, a));
      clones.machines.push_back(member(0xB1, declare("10.0.0.20"_ctv, {"10.0.0.20"}, keyA)));
      clones.machines.push_back(member(0xC1, taken));
      MothershipProdigyCluster desired = local;
      desired.machines = {a, declare("10.0.0.11"_ctv, {"10.0.0.11"}, keyA), c};
      (void)mothershipFollowMovedAdoptedMachines(desired.machines, clones);
      failure.clear();
      suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, clones, request, changed, &failure) == false && request.removedMachines.empty() && std::strstr(failure.c_str(), "Declare it at 10.0.0.20") != nullptr,
                   "moved_clone_is_never_removed_for_the_machine_at_its_address");
      desired.machines = {a, c};
      (void)mothershipFollowMovedAdoptedMachines(desired.machines, clones);
      suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, clones, request, changed, &failure) && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xB1,
                   "clone_that_is_not_declared_is_removed");
      MothershipProdigyClusterMachine wiped = declare("10.0.0.20"_ctv, {"10.0.0.20"}, keyA);
      wiped.uuid = 0xB1;
      const ClusterMachine *twin = mothershipMemberWithHostKeyOf(wiped, clones.machines);
      suite.expect(twin != nullptr && twin->uuid == 0xA1, "removed_clone_is_not_wiped_at_an_address_that_its_twin_can_have");
      wiped.ssh.hostPublicKeyOpenSSH = keyB;
      suite.expect(mothershipMemberWithHostKeyOf(wiped, clones.machines) == nullptr, "removed_machine_with_its_own_host_key_is_wiped");

      // B got a new host key, which the cluster does not have. Then B moved,
      // and C took its address.
      ClusterTopology repinned = {};
      repinned.machines.push_back(member(0xA1, a));
      repinned.machines.push_back(member(0xB1, declare("10.0.0.20"_ctv, {"10.0.0.20"}, keyB)));
      repinned.machines.push_back(member(0xC1, taken));
      const String newKeyB = "ssh-ed25519 AAAAb2"_ctv;
      desired.machines = {a, declare("10.0.0.11"_ctv, {"10.0.0.11"}, newKeyB), c};
      (void)mothershipFollowMovedAdoptedMachines(desired.machines, repinned);
      failure.clear();
      suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, repinned, request, changed, &failure) == false && request.removedMachines.empty() && std::strstr(failure.c_str(), "would leave the cluster: 10.0.0.20") != nullptr,
                   "machine_with_a_new_host_key_is_never_removed_for_the_one_at_its_address");
      desired.machines = {a, declare("10.0.0.20"_ctv, {"10.0.0.20"}, newKeyB), c};
      (void)mothershipFollowMovedAdoptedMachines(desired.machines, repinned);
      suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, repinned, request, changed, &failure) && changed == false, "machine_with_a_new_host_key_stays_at_its_recorded_address");
      // B is away and still on record at the address that C has.
      repinned.machines[1] = member(0xB1, b);
      repinned.machines.push_back(member(0xD1, declare("10.0.0.13"_ctv, {"10.0.0.13"}, "ssh-ed25519 AAAAd"_ctv)));
      desired.machines = {a, declare("10.0.0.11"_ctv, {"10.0.0.11"}, newKeyB), c};
      (void)mothershipFollowMovedAdoptedMachines(desired.machines, repinned);
      suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, repinned, request, changed, &failure) && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xD1,
                   "member_with_a_new_host_key_and_a_shared_address_blocks_no_removal");

      // The stored record, from before the move, tells which member is meant.
      const auto recorded = [&](const MothershipProdigyClusterMachine& declaredB, const MothershipProdigyClusterMachine& memberB) {
        MothershipProdigyCluster stored = local;
        stored.machines = {a, declaredB, c};
        stored.topology.version = 4;
        stored.topology.machines.push_back(member(0xA1, a));
        stored.topology.machines.push_back(member(0xB1, memberB));
        stored.topology.machines.push_back(member(0xC1, c));
        return stored;
      };
      const auto liveWith = [&](const String& keyOfB) {
        ClusterTopology live = {};
        live.version = 5;
        live.machines.push_back(member(0xA1, a));
        live.machines.push_back(member(0xB1, declare("10.0.0.20"_ctv, {"10.0.0.20"}, keyOfB)));
        live.machines.push_back(member(0xC1, taken));
        return live;
      };
      const auto bAt = [&](const char *address, const String& key) { return declare(String(address), {address}, key); };
      for (const bool clone : {false, true})
      {
        const String& declaredKey = clone ? keyA : newKeyB;
        const String& memberKey = clone ? keyA : keyB;
        const MothershipProdigyCluster stored = recorded(bAt("10.0.0.11", declaredKey), bAt("10.0.0.11", memberKey));
        const ClusterTopology live = liveWith(memberKey);
        desired.machines = stored.machines;
        suite.expect(mothershipFollowMovedAdoptedMachines(desired.machines, live, &stored) && text(desired.machines[0]) == "10.0.0.10 10.0.0.10" &&
                         text(desired.machines[1]) == "10.0.0.20 10.0.0.20" && text(desired.machines[2]) == "10.0.0.11 10.0.0.11",
                     clone ? "moved_clone_is_followed_from_its_recorded_address" : "moved_machine_with_a_new_host_key_is_followed_from_its_recorded_address");
        suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, live, request, changed, &failure) && changed == false,
                     clone ? "followed_clone_needs_no_change" : "followed_machine_with_a_new_host_key_needs_no_change");
        desired.machines = stored.machines;
        desired.machines[1] = bAt("10.0.0.30", declaredKey);
        (void)mothershipFollowMovedAdoptedMachines(desired.machines, live, &stored);
        suite.expect(text(desired.machines[1]) == "10.0.0.30 10.0.0.30", clone ? "clone_declared_elsewhere_follows_nothing" : "new_host_key_declared_elsewhere_follows_nothing");

        // The same before a removal, which takes over addresses only.
        MothershipProdigyCluster removed = stored;
        ClusterTopology without = live;
        without.machines.pop_back();
        suite.expect(mothershipTakeMemberAddresses(removed, without) && removed.topology.version == 4 && removed.topology.machines.size() == 3 &&
                         removed.topology.machines[1].ssh.address.equals("10.0.0.20"_ctv) && removed.topology.machines[2].ssh.address.equals("10.0.0.12"_ctv) &&
                         text(removed.machines[1]) == "10.0.0.20 10.0.0.20" && text(removed.machines[2]) == "10.0.0.12 10.0.0.12",
                     clone ? "removal_takes_the_address_of_a_moved_clone" : "removal_takes_the_address_of_a_moved_machine_with_a_new_host_key");
        suite.expect(mothershipTakeMemberAddresses(removed, without) == false, "removal_takes_the_same_addresses_once");
        without.version = 3;
        removed = stored;
        suite.expect(mothershipTakeMemberAddresses(removed, without) == false && removed.topology == stored.topology && text(removed.machines[1]) == "10.0.0.11 10.0.0.11",
                     "removal_takes_no_addresses_from_an_older_topology");
      }

      // The local member of an older cluster is the one that nothing declares.
      // A clone that is declared where it is now is not that one.
      MothershipProdigyCluster older = recorded(bAt("10.0.0.11", keyA), bAt("10.0.0.11", keyA));
      older.includeLocalMachine = true;
      older.topology = liveWith(keyA);
      older.topology.machines.push_back(member(0xD1, declare("10.0.0.13"_ctv, {"10.0.0.13"}, "ssh-ed25519 AAAAd"_ctv)));
      ClusterMachine localMember = {};
      suite.expect(mothershipFindIncludedLocalMember(older, localMember) == false, "moved_clone_hides_the_local_member");
      mothershipAddRedeclaredMachines(older.machines, {a, bAt("10.0.0.20", keyA), bAt("10.0.0.13", "ssh-ed25519 AAAAd"_ctv)});
      suite.expect(older.machines.size() == 5 && mothershipFindIncludedLocalMember(older, localMember) && localMember.uuid == 0xD1,
                   "redeclared_clone_is_not_the_local_member");

      // A removal wiped the clone B at its new address. The entry of an earlier
      // cleanup has the same host key.
      const ClusterTopology wipedFrom = liveWith(keyA);
      const Vector<uint128_t> wipedMembers = mothershipMembersOf({bAt("10.0.0.20", keyA)}, wipedFrom.machines);
      suite.expect(wipedMembers.size() == 1 && wipedMembers[0] == 0xB1 && mothershipMembersOf({taken}, wipedFrom.machines) == Vector<uint128_t> {0xC1} &&
                       mothershipMembersOf({bAt("10.0.0.40", keyA)}, wipedFrom.machines).empty(),
                   "wiped_machines_are_the_members_at_their_addresses");
      MothershipProdigyClusterMachine earlier = bAt("10.0.0.21", keyA);
      earlier.uuid = 0xE1;
      const Vector<uint128_t> everyTwin = {0xA1, 0xB1};
      twin = mothershipMemberWithHostKeyOf(earlier, wipedFrom.machines, wipedMembers);
      suite.expect(twin != nullptr && twin->uuid == 0xA1 && mothershipMemberWithHostKeyOf(earlier, wipedFrom.machines, everyTwin) == nullptr,
                   "member_that_was_wiped_elsewhere_is_no_twin");
      earlier.ssh.address = "10.0.0.20"_ctv;
      twin = mothershipMemberWithHostKeyOf(earlier, wipedFrom.machines, everyTwin);
      suite.expect(twin != nullptr && twin->uuid == 0xB1, "member_that_was_wiped_at_this_address_is_a_twin");

      // B was removed and confirmed gone. C lives on at B's address.
      MothershipProdigyClusterMachine gone = b;
      gone.uuid = 0xB1;
      const auto isGone = [&](const MothershipProdigyClusterMachine& machine, const MothershipProdigyClusterMachine& gone, const Vector<ClusterMachine>& members, Vector<MothershipProdigyClusterMachine> machines = {}) {
        if (machines.empty()) machines.push_back(machine);
        mothershipDropGoneMachines(machines, {gone}, members);
        return std::none_of(machines.begin(), machines.end(), [&](const auto& left) { return left.ssh.address.equals(machine.ssh.address) && left.ssh.hostPublicKeyOpenSSH.equals(machine.ssh.hostPublicKeyOpenSSH); });
      };
      Vector<ClusterMachine> members = {member(0xA1, a), member(0xC1, taken)};
      suite.expect(isGone(taken, gone, members) == false, "living_machine_at_the_address_of_one_that_is_gone_is_still_wiped");
      suite.expect(isGone(b, gone, members), "gone_machine_without_a_member_is_known_by_address_and_host_key");
      members.push_back(member(0xB1, b));
      suite.expect(isGone(b, gone, members) && isGone(declare("10.0.0.11"_ctv, {"10.0.0.11"}, keyB), gone, members), "gone_machine_is_known_by_its_member");
      gone.ssh.hostPublicKeyOpenSSH = "ssh-ed25519 AAAAold"_ctv;
      suite.expect(isGone(b, gone, members), "gone_machine_with_an_older_host_key_is_known_by_its_member");

      // Its declaration has another address or another host key by now.
      gone.ssh.hostPublicKeyOpenSSH = keyB;
      members = {member(0xA1, a), member(0xC1, taken)};
      const auto movedB = bAt("10.0.0.30", keyB), repinnedB = bAt("10.0.0.11", newKeyB);
      suite.expect(isGone(movedB, gone, members, {a, movedB, c}), "gone_machine_declared_at_another_address_is_known_by_its_host_key");
      suite.expect(isGone(movedB, gone, members, {a, movedB, bAt("10.0.0.31", keyB)}) == false, "host_key_of_two_declared_machines_proves_none_gone");
      suite.expect(isGone(bAt("10.0.0.10", newKeyB), gone, members) == false && isGone(repinnedB, gone, members) == false,
                   "address_that_a_member_has_proves_nothing_gone");
      {
        const auto otherA = bAt("10.0.0.31", keyA);
        MothershipProdigyClusterMachine goneA = a;
        goneA.uuid = 0xA1;
        suite.expect(isGone(a, goneA, members, {a, otherA, c}) && isGone(otherA, goneA, members, {a, otherA, c}) == false, "gone_member_stands_for_one_declared_machine");
        suite.expect(isGone(c, goneA, members, {a, otherA, c}) == false && isGone(c, gone, members, {a, movedB, c}) == false, "other_machines_stay_when_one_is_gone");
      }
      members = {member(0xA1, a), member(0xC1, c)};
      suite.expect(isGone(repinnedB, gone, members), "gone_machine_with_a_new_host_key_is_known_by_its_address");
      members.push_back(member(0xB2, bAt("10.0.0.31", keyB)));
      suite.expect(isGone(movedB, gone, members) == false, "host_key_of_a_member_proves_nothing_gone");

      // A moved to the address that is on record for its clone B, which is away.
      {
        const auto oldA = bAt("10.0.0.21", keyA), cloneB = bAt("10.0.0.10", keyA);
        MothershipProdigyCluster stored = local;
        stored.machines = {oldA, cloneB, c};
        stored.topology.version = 4;
        stored.topology.machines = {member(0xA1, oldA), member(0xB1, cloneB), member(0xC1, c)};
        ClusterTopology live = stored.topology;
        live.version = 5;
        live.machines[0] = member(0xA1, a);
        MothershipProdigyCluster removed = stored;
        (void)mothershipTakeMemberAddresses(removed, live);
        suite.expect(text(removed.machines[0]) == "10.0.0.21 10.0.0.21" && text(removed.machines[1]) == "10.0.0.10 10.0.0.10" && removed.topology.machines[0].ssh.address.equals("10.0.0.10"_ctv),
                     "clone_is_never_declared_like_its_twin");
        failure.clear();
        const Vector<ClusterMachine>& both = live.machines;
        suite.expect(mothershipMembersOf({cloneB}, both).empty() && mothershipMembersOf({oldA}, both).empty() && mothershipMembersOf({c}, both) == Vector<uint128_t> {0xC1}, "wiped_clone_stands_for_none_of_two_members");
        desired.machines = {cloneB, c};
        suite.expect(mothershipBuildDesiredClusterReconcileRequest(stored, desired, live, request, changed, &failure) == false && request.removedMachines.empty() &&
                         std::strstr(failure.c_str(), "0xa1, 0xb1") != nullptr,
                     "one_address_for_two_members_is_refused");
        desired.machines[0].uuid = 0xA1;
        suite.expect(mothershipBuildDesiredClusterReconcileRequest(stored, desired, live, request, changed, &failure) && request.adoptedMachines.empty() && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xB1,
                     "uuid_tells_which_of_two_members_stays");

        // Both are confirmed gone, or only the one that is away.
        MothershipProdigyClusterMachine goneA = a, goneB = cloneB;
        goneA.uuid = 0xA1;
        goneB.uuid = 0xB1;
        Vector<MothershipProdigyClusterMachine> machines = stored.machines;
        mothershipDropGoneMachines(machines, {goneA, goneB}, both);
        suite.expect(machines.size() == 1 && text(machines[0]) == text(stored.machines[2]), "two_clones_that_are_gone_are_both_known");
        machines = stored.machines;
        mothershipDropGoneMachines(machines, {goneB}, both);
        suite.expect(machines.size() == 2 && text(machines[0]) == "10.0.0.10 10.0.0.10" && text(machines[1]) == text(stored.machines[2]), "clone_that_is_gone_leaves_its_twin");

        // Both moved, B to a new address. An address names two of them then.
        const MothershipProdigyCluster away = removed;
        live.machines[1] = member(0xB1, bAt("10.0.0.22", keyA));
        machines = away.machines;
        suite.expect(mothershipFollowMovedAdoptedMachines(machines, live, &away) == false && mothershipFollowMovedAdoptedMachines(machines, live, &away, true) && text(machines[0]) == "10.0.0.22 10.0.0.22" &&
                         text(machines[1]) == "10.0.0.10 10.0.0.10",
                     "clone_that_is_back_is_the_one_that_is_left");
        machines = away.machines;
        machines.push_back(bAt("10.0.0.23", keyA));
        suite.expect(mothershipFollowMovedAdoptedMachines(machines, live, &away, true) == false, "two_unknown_clones_follow_nothing");
        machines = stored.machines;
        suite.expect(mothershipFollowMovedAdoptedMachines(machines, live, &stored) && text(machines[0]) == "10.0.0.10 10.0.0.10" && text(machines[1]) == "10.0.0.22 10.0.0.22", "two_moved_clones_are_both_followed");
        failure.clear();
        suite.expect(mothershipRefuseAddressOfTwoMembers({cloneB, c}, live, stored.topology, &failure) == false && std::strstr(failure.c_str(), "0xa1 has that address now, and 0xb1 had it") != nullptr,
                     "address_that_names_another_clone_by_now_is_refused");
        MothershipProdigyCluster now = stored;
        now.machines = machines;
        now.topology = live;
        suite.expect(mothershipRefuseAddressOfTwoMembers({cloneB, c}, live, now.topology, &failure) && mothershipRefuseAddressOfTwoMembers({bAt("10.0.0.22", keyA), c}, live, stored.topology, &failure) &&
                         mothershipRefuseAddressOfTwoMembers({bAt("10.0.0.21", keyA), c}, live, stored.topology, &failure),
                     "address_that_names_one_clone_is_accepted");
        desired.machines = {cloneB, c};
        suite.expect(mothershipBuildDesiredClusterReconcileRequest(now, desired, live, request, changed, &failure) && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xB1, "clone_at_its_current_address_stays");
      }

      // B got a new host key and moved to the address on record for C, which is
      // away. So the address of B's entry names two members.
      {
        const auto movedB = bAt("10.0.0.12", keyB), newB = bAt("10.0.0.12", newKeyB);
        ClusterTopology live = {};
        for (const bool awayFirst : {true, false})
        {
          live.machines = awayFirst ? Vector<ClusterMachine> {member(0xC1, c), member(0xB1, movedB)} : Vector<ClusterMachine> {member(0xB1, movedB), member(0xC1, c)};
          suite.expect(mothershipMembersOf({newB, c}, live.machines) == Vector<uint128_t> {0xB1, 0xC1} && mothershipMembersOf({newB}, live.machines, {c}) == Vector<uint128_t> {0xB1} &&
                           mothershipMembersOf({newB}, live.machines).empty() && mothershipMembersOf({newB}, {member(0xC1, c)}, {c}).empty(),
                       "machine_with_a_new_host_key_is_the_member_that_is_left");
          suite.expect(isGone(c, [&] { auto machine = c; machine.uuid = 0xC1; return machine; }(), live.machines, {newB, c}), "gone_machine_leaves_the_one_with_a_new_host_key");
          suite.expect(isGone(newB, [&] { auto machine = movedB; machine.uuid = 0xB1; return machine; }(), live.machines, {newB, c}), "gone_machine_with_a_new_host_key_leaves_the_other");
          suite.expect(isGone(newB, [&] { auto machine = c; machine.uuid = 0xC1; return machine; }(), live.machines, {newB}) == false, "machine_at_the_address_of_one_that_is_gone_stays");
          desired.machines = {newB, c};
          suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, live, request, changed, &failure) && changed == false, "both_members_with_one_recorded_address_are_wanted");
          desired.machines = {newB};
          failure.clear();
          suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, live, request, changed, &failure) == false && std::strstr(failure.c_str(), "Add the uuid of the one that you mean") != nullptr,
                       "member_that_is_not_declared_is_never_kept_in_silence");
          desired.machines[0].uuid = 0xB1;
          suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, live, request, changed, &failure) && request.adoptedMachines.empty() && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xC1 &&
                           desired.machines[0].ssh.hostPublicKeyOpenSSH == newKeyB,
                       "uuid_names_the_member_with_a_new_host_key");
          desired.machines = {c};
          suite.expect(mothershipBuildDesiredClusterReconcileRequest(local, desired, live, request, changed, &failure) && request.removedMachines.size() == 1 && request.removedMachines[0].uuid == 0xB1, "member_at_a_shared_address_is_removed");

          // B moves on. Only the exclusive match tells which one its entry was.
          MothershipProdigyCluster stored = local;
          stored.machines = {newB, c};
          stored.topology = live;
          ClusterTopology moved = live;
          moved.machines[awayFirst ? 1 : 0] = member(0xB1, bAt("10.0.0.20", keyB));
          desired.machines = stored.machines;
          (void)mothershipFollowMovedAdoptedMachines(desired.machines, moved, &stored);
          suite.expect(text(desired.machines[0]) == "10.0.0.20 10.0.0.20" && text(desired.machines[1]) == "10.0.0.12 10.0.0.12", "machine_with_a_new_host_key_is_followed_from_a_shared_address");
        }
      }

      // B has the host key and the address of C, which leaves.
      {
        auto rekeyed = bAt("10.0.0.12", keyC);
        rekeyed.uuid = 0xB1;
        auto leaving = c;
        leaving.uuid = 0xC1;
        const Vector<ClusterMachine> staying = {member(0xB1, bAt("10.0.0.12", keyB))};
        const ClusterMachine *twin = mothershipMemberWithHostKeyOf(leaving, mothershipMembersUnderEveryKey({rekeyed}, staying));
        suite.expect(twin != nullptr && twin->uuid == 0xB1, "leaving_machine_is_never_wiped_through_one_that_got_its_host_key");
        suite.expect(mothershipMembersUnderEveryKey({a, b, c}, topology.machines).size() == topology.machines.size() && mothershipMembersUnderEveryKey({rekeyed}, {}).empty(), "members_keep_one_host_key_unless_another_is_declared");
      }

      // A clone that joined unrecorded is not the one that never became a member.
      {
        const auto cloneD = declare("10.0.0.16"_ctv, {"10.0.0.16"}, keyA), joined = declare("10.0.0.11"_ctv, {"10.0.0.11"}, keyA);
        MothershipProdigyCluster stored = local;
        stored.machines = {a, cloneD};
        stored.topology.machines = {member(0xA1, a)};
        ClusterTopology live = stored.topology;
        live.machines.push_back(member(0xB1, joined));
        for (const bool known : {false, true})
        {
          Vector<MothershipProdigyClusterMachine> machines = stored.machines;
          suite.expect(mothershipFollowMovedAdoptedMachines(machines, live, &stored, true) == false && text(machines[1]) == "10.0.0.16 10.0.0.16", "clone_that_joined_unrecorded_takes_no_other_entry");
          if (known == false) stored.topology = live;
        }
      }

      const auto declaredAs = [&](const MothershipProdigyClusterMachine& machine, uint128_t uuid = 0) {
        return member(uuid, machine);
      };
      const Vector<ClusterMachine>& known = clones.machines;
      const auto cloneOfA = declare("10.0.0.11"_ctv, {"10.0.0.11"}, keyA);
      suite.expect(mothershipAreDifferentMembers(declaredAs(cloneOfA), known, declaredAs(taken), known) && mothershipAreDifferentMembers(declaredAs(cloneOfA, 0xB1), known, declaredAs(taken), known),
                   "clone_or_uuid_does_not_make_two_members_one");
      suite.expect(mothershipAreDifferentMembers(declaredAs(cloneOfA), known, declaredAs(a), known) == false && mothershipAreDifferentMembers(declaredAs(taken, 0xC1), known, declaredAs(cloneOfA, 0xC1), known) == false &&
                       mothershipAreDifferentMembers(declaredAs(taken), known, declaredAs(b), known) == false && mothershipAreDifferentMembers(declaredAs(taken), known, declaredAs(cloneOfA), {}) == false,
                   "same_key_same_uuid_or_a_key_without_a_member_does_not_tell_machines_apart");
    }
    // Where Mothership looks for it when no recorded address answers.
    Vector<ProdigyInterfaceAddress> held = {};
    for (const auto& [interface, address] : std::initializer_list<std::pair<const char *, IPAddress>> {
             {"lo0", IPAddress("fe80::1", true)}, {"en0", IPAddress("10.0.0.40", false)}, {"en0", IPAddress("fe80::40", true)}, {"awdl0", IPAddress("fe80::41", true)}})
    {
      ProdigyInterfaceAddress entry = {};
      entry.interface.assign(interface);
      entry.address = address;
      entry.loopback = std::strcmp(interface, "lo0") == 0;
      held.push_back(entry);
    }
    ClusterMachine reachable = topology.machines[0];
    MachineNicHardwareProfile nic = {};
    for (const IPAddress& address : {IPAddress("10.0.0.5", false), IPAddress("fe80::5", true)})
    {
      MachineNicSubnetHardwareProfile entry = {};
      entry.address = address;
      nic.subnets.push_back(entry);
    }
    reachable.hardware.network.nics.push_back(nic);
    const auto linkLocal = [&](const String& address, uint16_t port, bool cloud) {
      ClusterMachine machine = reachable;
      machine.hasCloud = true; // an owned machine can have a schema too
      machine.backing = cloud ? ClusterMachineBacking::cloud : ClusterMachineBacking::owned;
      ClusterMachineSSH ssh = {};
      ssh.address = address;
      ssh.port = port;
      Vector<String> addresses = {};
      mothershipLinkLocalSSHAddresses(machine, ssh, held, addresses);
      std::string out;
      for (String& entry : addresses) out += std::string(entry.c_str()) + " ";
      return out;
    };
    suite.expect(linkLocal("10.0.0.5"_ctv, 22, false) == "fe80::5%en0 ", "own_network_offers_a_link_local_ssh_address");
    suite.expect(linkLocal("203.0.113.5"_ctv, 22, false).empty() && linkLocal("a.example"_ctv, 22, false).empty() && linkLocal("10.0.0.5"_ctv, 2222, false).empty() &&
                     linkLocal("10.0.0.5"_ctv, 22, true).empty(),
                 "machine_elsewhere_offers_no_link_local_ssh_address");

    cluster.machines = {declare("10.0.0.7"_ctv, {"10.0.0.7"}, keyB)};
    suite.expect(mothershipBuildDesiredClusterReconcileRequest(cluster, cluster, topology, request, changed, &failure) && request.adoptedMachines.size() == 1 && request.removedMachines.size() == 1,
                 "machine_with_another_host_key_replaces_one");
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
    {
      Vector<ClusterMachine> members = cluster.topology.machines;
      const uint32_t index = std::find_if(members.begin(), members.end(), [&](const ClusterMachine& member) { return member.sameIdentityAs(here.probe); }) - members.begin();
      members[index].uuid = 0x77;
      suite.expect(mothershipThisMachineAmongMembers(members, here) == 0x77, "local_member_is_known_by_its_uuid");
      members.push_back(members[index]);
      members.back().uuid = 0x78;
      suite.expect(mothershipThisMachineAmongMembers(members, here) == 0 && mothershipThisMachineAmongMembers({}, here) == 0, "local_member_is_never_guessed");
    }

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
