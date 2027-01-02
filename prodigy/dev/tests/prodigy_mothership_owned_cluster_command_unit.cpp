// A cluster of owned machines, without a provider, through the real Mothership
// binary: SSH to loopback addresses reaches a stand-in master Brain, and every
// command that a machine is asked to run is noted instead of being run.

#include <prodigy/dev/tests/prodigy_test_sshd.h>
#include <prodigy/dev/tests/prodigy_test_stand_in_brain.h>
#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.daemon.h>
#include <services/debug.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

static int failures = 0;
static std::string scratch;
static int exitCode = 0;

static void expect(bool ok, const char *name, const std::string& detail = {})
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (ok) return;
  ++failures;
  if (!detail.empty()) std::fprintf(stderr, "%s\n", detail.c_str());
}

static std::string run(const std::string& arguments)
{
  std::string output, command = "PRODIGY_MOTHERSHIP_TIDESDB_PATH=" + scratch + "/db " PRODIGY_TEST_BINARY_DIR "/mothership " + arguments + " 2>&1";
  FILE *pipe = ::popen(command.c_str(), "r");
  char buffer[4096];
  while (size_t got = std::fread(buffer, 1, sizeof(buffer), pipe)) output.append(buffer, got);
  exitCode = ::pclose(pipe);
  return output;
}

static bool has(const std::string& text, const std::string& part)
{
  return text.find(part) != std::string::npos;
}

// What the machines were asked to run since the last look, one block each,
// starting with the address that was reached.
static std::string asked(void)
{
  const std::string path = scratch + "/asked";
  std::ifstream file(path);
  std::string text((std::istreambuf_iterator<char>(file)), {});
  std::filesystem::resize_file(path, 0);
  return text;
}

static std::string machine(const std::string& address, uint16_t port, const std::string& hostKey, bool isBrain)
{
  return "{\"source\":\"adopted\",\"backing\":\"owned\",\"kind\":\"bareMetal\",\"lifetime\":\"owned\",\"isBrain\":" + std::string(isBrain ? "true" : "false") +
         ",\"ssh\":{\"address\":\"" + address + "\",\"port\":" + std::to_string(port) + ",\"user\":\"root\",\"hostPublicKeyOpenSSH\":\"" + hostKey +
         "\"},\"addresses\":{\"private\":[{\"address\":\"" + address + "\",\"cidr\":8}]},\"ownership\":{\"mode\":\"wholeMachine\"}}";
}

int main(void)
{
  scratch = prodigyTestScratchTemplate("owned-cmd-XXXXXX");
  if (::mkdtemp(scratch.data()) == nullptr) return 1;
  ::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", (scratch + "/db").c_str(), 1);
  std::filesystem::create_directories(scratch + "/db");
  const std::string note = scratch + "/note";
  std::ofstream(scratch + "/asked");
  std::ofstream(note) << "#!/bin/sh\nset -- $SSH_CONNECTION\nprintf '%s: %s\\n' \"$3\" \"$SSH_ORIGINAL_COMMAND\" >>'" << scratch << "/asked'\n"
                      << "case \"$SSH_ORIGINAL_COMMAND\" in\n*'AUTH='*) cat '" << scratch << "/key' >>\"$(cat '" << scratch << "/authorized')\";;\n"
                      << "*mothership-prodigy-removal-postcondition-complete*) echo mothership-prodigy-removal-postcondition-complete;;\nesac\n";
  std::filesystem::permissions(note, std::filesystem::perms::owner_all);
  MothershipDaemon::installClient(PRODIGY_TEST_BINARY_DIR "/mothership");
  {
    // 127.0.0.13 is a machine that is off.
    ScopedControlSSHD sshd({"127.0.0.11", "127.0.0.12", "127.0.0.15", "127.0.0.14", "127.0.0.16"}, note.c_str(), "127.0.0.14", true);
    expect(sshd.ready(), "machines_are_reachable", std::string(sshd.failure.c_str()));
    if (!sshd.ready()) return 1;
    StandInBrain brain(scratch + "/one.sock");
    // Every machine has a host key of its own, the one that is off as well.
    sshd.machineHostKeys["127.0.0.13"] = sshd.hostPublicKeyOpenSSH;
    auto listed = [&](const char *address, bool isBrain = true) {
      const String& hostKey = sshd.machineHostKeys.at(address);
      return machine(address, sshd.port, std::string(reinterpret_cast<const char *>(hostKey.data()), size_t(hostKey.size())), isBrain);
    };
    const std::string first = listed("127.0.0.11"), off = listed("127.0.0.13", false), worker = listed("127.0.0.14", false);
    const std::string brains = first + "," + listed("127.0.0.12") + "," + listed("127.0.0.15");
    const std::string operatorKey = ",\"bootstrapSshPrivateKeyPath\":\"" + std::string(prodigyTestClientSSHPrivateKeyPath().c_str()) + "\"";
    auto set = [&](const std::string& machines, const std::string& more = {}) {
      return run("setClusterMachines homelab '{\"machines\":[" + machines + "]" + more + "}'");
    };

    MothershipProdigyCluster cluster = {}, stored = {};
    cluster.name = "homelab"_ctv;
    cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
    cluster.architecture = prodigyCurrentBuildMachineArchitecture();
    cluster.nBrains = 3;
    cluster.environmentConfigured = true;
    cluster.bootstrapSshUser = "root"_ctv;
    // The cluster has a key of its own, as every new one does.
    String failure = {};
    if (!prodigyReadSSHKeyPackageFromPrivateKeyPath(prodigyTestBootstrapSeedSSHPrivateKeyPath(), cluster.bootstrapSshKeyPackage, &failure)) return 1;
    cluster.remoteProdigyPath = "/root/prodigy"_ctv;
    MothershipProdigyClusterControl control = {};
    control.kind = MothershipClusterControlKind::unixSocket;
    control.path.assign(brain.path.c_str());
    cluster.controls.push_back(control);
    cluster.bgp.specified = cluster.bgp.config.enabled = true;
    NeuronBGPPeerConfig router = {};
    router.peerASN = 64'512;
    router.peerAddress = IPAddress("127.0.0.1", false);
    cluster.bgp.config.peers.push_back(router);
    for (const char *address : {"127.0.0.11", "127.0.0.12", "127.0.0.15", "127.0.0.13"})
    {
      MothershipProdigyClusterMachine& member = cluster.machines.emplace_back();
      member.source = MothershipClusterMachineSource::adopted;
      member.backing = ClusterMachineBacking::owned;
      member.kind = MachineConfig::MachineKind::bareMetal;
      member.lifetime = MachineLifetime::owned;
      member.isBrain = std::strcmp(address, "127.0.0.13") != 0;
      member.ssh.address.assign(address);
      member.ssh.port = sshd.port;
      member.ssh.user = "root"_ctv;
      member.ssh.hostPublicKeyOpenSSH = sshd.machineHostKeys.at(address);
      prodigyAppendUniqueClusterMachineAddress(member.addresses.privateAddresses, String(address), 8);
      member.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
    }
    const bool registered = MothershipClusterRegistry().createCluster(cluster, &stored, &failure);
    expect(registered, "the_cluster_is_registered", std::string(failure.c_str()));
    if (!registered) return 1;
    brain.clusterUUID = stored.clusterUUID;
    // These machines hold the cluster's own key since its creation. The first
    // contact with another one installs it there.
    std::ofstream(sshd.authorizedKeysPath.c_str(), std::ios::app) << stored.bootstrapSshKeyPackage.publicKeyOpenSSH.c_str() << "\n";
    std::ofstream(scratch + "/key") << stored.bootstrapSshKeyPackage.publicKeyOpenSSH.c_str() << "\n";
    std::ofstream(scratch + "/authorized") << sshd.newcomerKeysPath.c_str();

    std::string output = set(brains + "," + off, operatorKey);
    expect(exitCode == 0 && has(output, "success=1 name=homelab") && has(output, "adoptedAdded=4 readyAdded=0 removed=0") && has(output, "topologyMachines=4"),
           "the_listed_machines_join", output);
    (void)asked();
    output = set(brains + "," + off);
    expect(exitCode == 0 && has(output, "changed=0") && asked().empty(), "the_same_list_changes_nothing", output);

    output = set(brains + "," + off + "," + worker);
    expect(exitCode != 0 && has(output, "require an operator ssh key"), "a_new_machine_needs_a_key", output);
    output = set(brains + "," + off + "," + worker, operatorKey);
    std::string commands = asked();
    expect(exitCode == 0 && has(output, "adoptedAdded=1") && has(output, "topologyMachines=5") && has(commands, "127.0.0.14: ") && has(commands, "AUTH=") &&
               !has(commands, "127.0.0.11: "), "a_machine_is_added", output + commands);

    // What runs on it moves off first. If that takes too long it stays.
    auto forgetRequests = [&](void) {
      std::lock_guard guard(brain.mutex);
      brain.leaves.clear();
      brain.changes.clear();
    };
    auto brainSaw = [&](uint32_t drains, uint32_t keeps, uint32_t abandons, std::vector<std::pair<uint32_t, uint32_t>> changes) {
      std::unique_lock guard(brain.mutex);
      uint32_t seen[3] = {};
      for (const ProdigyMachinesLeave& leave : brain.leaves) ++seen[size_t(leave.action)];
      const bool ok = seen[0] == drains && seen[1] == keeps && seen[2] == abandons && brain.changes == changes;
      if (!ok) std::fprintf(stderr, "the brain saw drains=%u keeps=%u abandons=%u changes=%zu\n", seen[0], seen[1], seen[2], brain.changes.size());
      guard.unlock();
      forgetRequests();
      return ok;
    };
    auto brainWaits = [&](uint32_t looks, ProdigyMachineLeaveState state) {
      std::lock_guard guard(brain.mutex);
      brain.busyLooks = looks;
      brain.leaveState = state;
    };
    auto setWith = [&](const std::string& machines, const char *option, const std::string& more = {}) {
      return run("setClusterMachines homelab '{\"machines\":[" + machines + "]" + more + "}' " + option);
    };
    forgetRequests();
    brainWaits(1000, ProdigyMachineLeaveState::busy);
    output = setWith(brains + "," + off, "--wait=1");
    // One second expires before the next two-second poll. Only keep may follow.
    expect(exitCode != 0 && has(output, "no machine was removed") && has(output, "not empty after 1 s") &&
               has(output, "still runs 2 containers: stand-in reason") && has(output, "--now") &&
               asked().empty() && brainSaw(1, 1, 0, {}), "a_machine_that_does_not_empty_stays", output);
    output = setWith(brains + "," + off, "--soon");
    expect(exitCode != 0 && has(output, "--accept-data-loss") && brainSaw(0, 0, 0, {}), "an_unknown_option_is_refused", output);
    {
      std::lock_guard guard(brain.mutex);
      brain.busyLooks = 1;
    }
    output = set(brains + "," + off);
    commands = asked();
    expect(brainSaw(2, 0, 0, {{0, 1}}), "a_machine_is_emptied_before_it_leaves", output);
    expect(exitCode == 0 && has(output, "removed=1") && has(output, "topologyMachines=4") && has(commands, "127.0.0.14: ") && has(commands, "rm -rf") &&
               !has(commands, "127.0.0.11: ") && !has(commands, "127.0.0.12: "), "a_machine_that_leaves_is_wiped", output + commands);

    // A machine that is off cannot be wiped, and the operator says what became of it.
    uint128_t offUUID = 0;
    {
      std::lock_guard guard(brain.mutex);
      for (const ClusterMachine& member : brain.topology.machines)
        if (member.ssh.address.equals("127.0.0.13"_ctv)) offUUID = member.uuid;
    }
    String offText = {};
    offText.assignItoh(offUUID);
    output = set(brains);
    expect(exitCode != 0 && has(output, "127.0.0.13") && has(output, "confirmMachineGone homelab"), "a_machine_that_is_off_is_named", output);
    output = run("confirmMachineGone homelab " + std::string(offText.c_str()));
    expect(exitCode == 0 && has(output, "success=1") && has(output, "wiped=0"), "it_is_confirmed_gone", output);
    output = set(brains);
    expect(exitCode == 0 && has(output, "topologyMachines=3"), "and_the_removal_ends", output);
    (void)asked();

    // Without a wait, and with an older Brain that knows none.
    auto rejoin = [&](void) {
      output = set(brains + "," + worker, operatorKey);
      (void)asked();
      return exitCode == 0;
    };
    forgetRequests();
    bool ready = rejoin();
    output = setWith(brains, "--now");
    expect(ready && exitCode == 0 && has(output, "removed=1") && brainSaw(0, 0, 0, {{1, 0}, {0, 1}}), "now_does_not_wait", output);
    ready = rejoin();
    output = setWith(brains, "--accept-data-loss");
    expect(ready && exitCode == 0 && has(output, "removed=1") && brainSaw(0, 0, 1, {{1, 0}, {0, 1}}), "accepted_data_loss_is_told_to_the_brain", output);
    ready = rejoin();
    {
      std::lock_guard guard(brain.mutex);
      brain.version = ProdigyMachineLeaveMinimumVersion - 1;
    }
    output = set(brains);
    expect(ready && exitCode == 0 && has(output, "removed=1") && has(output, "older Prodigy") && brainSaw(0, 0, 0, {{1, 0}, {0, 1}}), "an_older_brain_removes_as_before", output);
    {
      std::lock_guard guard(brain.mutex);
      brain.version = ProdigyBinaryVersion;
    }
    // A machine that replaces another joins before the other one empties.
    ready = rejoin();
    output = set(brains + "," + listed("127.0.0.16", false), operatorKey);
    expect(ready && exitCode == 0 && brainSaw(1, 0, 0, {{1, 0}, {1, 0}, {0, 1}}), "a_replacement_joins_first", output);
    output = set(brains);
    expect(exitCode == 0 && brainSaw(1, 0, 0, {{0, 1}}), "the_replacement_leaves_again", output);
    (void)asked();

    // Nothing can be bought.
    std::string cloud = worker;
    cloud.replace(cloud.find("\"backing\":\"owned\""), 17, "\"backing\":\"cloud\"");
    output = set(brains + "," + cloud, operatorKey);
    expect(exitCode != 0 && has(output, "backing=owned and lifetime=owned"), "a_cloud_machine_is_refused", output);
    expect(std::filesystem::file_size(scratch + "/asked") == 0, "a_cloud_machine_is_refused_before_first_contact");
    output = set("");
    expect(exitCode != 0 && has(output, "at least one machine that you own"), "one_machine_stays", output);
    for (const char *command : {"upsertMachineSchemas homelab '[{\"schema\":\"vm\",\"budget\":1}]'", "deltaMachineBudget homelab '{\"schema\":\"vm\",\"delta\":1}'",
                                "deleteMachineSchema homelab '{\"schema\":\"vm\"}'"})
    {
      output = run(command);
      expect(exitCode != 0 && has(output, "no provider to buy machines from") && has(output, "setClusterMachines"), command, output);
    }
    output = run("setLocalClusterMembership homelab '{\"includeLocalMachine\":false,\"machines\":[" + first + "]}'");
    expect(exitCode != 0 && has(output, "requires deploymentMode=local"), "the_local_command_is_for_local_clusters", output);
    {
      MothershipProdigyCluster local = {}, unused = {};
      local.name = "desk"_ctv;
      local.deploymentMode = MothershipClusterDeploymentMode::local;
      local.includeLocalMachine = true;
      local.controls.push_back(control);
      local.bgp.specified = true;
      local.desiredEnvironment = ProdigyEnvironmentKind::dev;
      MothershipProdigyClusterMachineSchema schema = {};
      schema.schema = "local-dev"_ctv;
      schema.kind = MachineConfig::MachineKind::bareMetal;
      local.machineSchemas.push_back(schema);
      const bool created = MothershipClusterRegistry().createCluster(local, &unused, &failure);
      output = run("setClusterMachines desk '{\"machines\":[" + first + "]}'");
      expect(created && exitCode != 0 && has(output, "requires a remote cluster without a provider"), "another_cluster_is_refused", output);
    }

    // The fleet does not ask what kind of cluster it is.
    output = run("createFleet 2602:fac0::/40");
    expect(exitCode == 0, "a_fleet_is_created", output);
    output = run("addFleetCluster homelab");
    expect(exitCode == 0 && has(output, "success=1 cluster=homelab") && has(output, "clustersNotTold=0"), "it_joins_a_fleet", output);
    output = run("fleetStatus");
    expect(exitCode == 0 && has(output, "state=serving"), "it_serves_in_the_fleet", output);
    output = run("removeCluster homelab");
    expect(exitCode != 0 && has(output, "removeFleetCluster homelab first") && asked().empty(), "a_member_is_not_destroyed", output);
    output = run("removeFleetCluster homelab --force");
    expect(exitCode == 0 && has(output, "state=removed"), "it_leaves_the_fleet", output);

    output = run("removeCluster homelab");
    commands = asked();
    expect(exitCode == 0 && has(commands, "127.0.0.11: ") && has(commands, "127.0.0.12: ") && has(commands, "127.0.0.15: ") &&
               !has(commands, "127.0.0.14: "), "removal_wipes_what_is_left", output + commands);
    expect(brain.trouble.empty(), "every_request_was_expected", brain.trouble);
    sshd.printLogIf(failures != 0, "owned cluster");
  }
  // The daemon also serves this process, so "stop" would wait for it. It ends
  // by itself once its state is gone and this process has exited.
  std::error_code error = {};
  std::filesystem::remove_all(scratch, error);
  std::printf("%s\n", failures == 0 ? "prodigy_mothership_owned_cluster_command_unit: all passed" : "prodigy_mothership_owned_cluster_command_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
