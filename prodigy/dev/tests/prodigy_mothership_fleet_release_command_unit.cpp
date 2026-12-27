// Deploying to a fleet through the real Mothership binary. The clusters are the
// simulated ones of prodigy_fleet_world.h, whose rules are those of a real
// master Brain; they answer on Unix sockets, and some seconds pass for them
// with every request.

#include <prodigy/dev/tests/prodigy_fleet_world.h>
#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/container.contract.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.daemon.h>
#include <prodigy/mothership/mothership.fleet.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/operator.monitoring.h>

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

class Datacenters {
public:

  struct Door {
    std::string path;
    int listener = -1;
    uint128_t clusterUUID = 0;
    bool open = true;
    uint32_t images = 0;
  };

  World world {0};
  std::map<uint8_t, Door> doors;
  std::mutex mutex; // guards everything above and `trouble`
  std::string trouble;

  Datacenters(const std::string& directory, uint8_t count)
  {
    for (uint8_t tag = 1; tag <= count; ++tag)
    {
      Door& door = doors[tag];
      door.path = directory + "/c" + std::to_string(tag) + ".sock";
      prodigyTestRequireSocketPathFits(door.path);
      struct sockaddr_un address = {};
      address.sun_family = AF_UNIX;
      std::memcpy(address.sun_path, door.path.c_str(), door.path.size());
      door.listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (::bind(door.listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 || ::listen(door.listener, 16) != 0) std::abort();
      world.clusters[tag] = std::make_unique<Cluster>(world, tag);
      world[tag].inFleet = false;
      world[tag].newMaster();
    }
    for (auto& [tag, door] : doors) world.isolate(tag);
    thread = std::thread([this] {
      while (!stopping)
      {
        std::vector<struct pollfd> ready;
        for (auto& [tag, door] : doors) ready.push_back({door.listener, POLLIN, 0});
        if (::poll(ready.data(), ready.size(), 50) <= 0) continue;
        uint32_t index = 0;
        for (auto& [tag, door] : doors)
        {
          if (ready[index++].revents == 0) continue;
          const int fd = ::accept4(door.listener, nullptr, nullptr, SOCK_CLOEXEC);
          if (fd < 0) continue;
          while (!stopping && serve(tag, door, fd)) {}
          ::close(fd);
        }
      }
    });
  }

  ~Datacenters()
  {
    stopping = true;
    thread.join();
    for (auto& [tag, door] : doors) ::close(door.listener);
  }

  // The whole site, or only its way to Mothership and the others.
  void away(uint8_t tag, bool gone)
  {
    std::lock_guard guard(mutex);
    doors[tag].open = !gone;
    if (gone) world.isolate(tag);
    else link(tag);
  }

private:

  // Two clusters talk once both know the fleet.
  void link(uint8_t tag)
  {
    for (auto& [other, door] : doors)
      if (other != tag && door.open && doors[tag].open && world[other].inFleet && world[tag].inFleet) world.join(tag, other);
  }

  std::atomic<bool> stopping = false;
  std::thread thread;

  bool receive(int fd, uint8_t *data, size_t size)
  {
    while (size > 0)
    {
      struct pollfd ready = {fd, POLLIN, 0};
      if (stopping) return false;
      if (::poll(&ready, 1, 50) == 0) continue;
      const ssize_t got = ::recv(fd, data, size, 0);
      if (got <= 0) return false;
      data += got;
      size -= size_t(got);
    }
    return true;
  }

  template <typename Payload>
  static bool read(Message *message, Payload& payload)
  {
    uint8_t *args = message->args;
    String serialized = {};
    return ProdigyIngressValidation::extractVariableStringView(args, message->terminal(), serialized) && args == message->terminal() &&
           BitseryEngine::deserializeSafe(serialized, payload);
  }

  static bool send(int fd, const String& frame)
  {
    return ::send(fd, frame.data(), frame.size(), MSG_NOSIGNAL) == ssize_t(frame.size());
  }

  template <typename Payload>
  static bool answer(int fd, uint16_t topic, Payload& payload)
  {
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, payload);
    Message::construct(frame, MothershipTopic(topic), serialized);
    return send(fd, frame);
  }

  bool serve(uint8_t tag, Door& door, int fd)
  {
    uint32_t size = 0;
    if (!receive(fd, reinterpret_cast<uint8_t *>(&size), sizeof(size)) || size < sizeof(Message) || size > (8u << 20)) return false;
    String frame = {};
    frame.reserve(size);
    frame.resize(size);
    std::memcpy(frame.data(), &size, sizeof(size));
    if (!receive(fd, frame.data() + sizeof(size), size - sizeof(size))) return false;
    Message *message = reinterpret_cast<Message *>(frame.data());
    std::lock_guard guard(mutex);
    if (!door.open) return false;
    if (!ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()))
    {
      trouble += "malformed request " + std::to_string(message->topic) + "\n";
      return false;
    }
    Cluster& cluster = world[tag];
    world.run(5);
    switch (MothershipTopic(message->topic))
    {
      case MothershipTopic::credentialExpiryNotices:
        {
          ApiCredentialExpiryNoticePayload notices = {};
          notices.clusterUUID = door.clusterUUID;
          notices.snapshotComplete = true;
          return answer(fd, message->topic, notices);
        }
      case MothershipTopic::configureFleet:
        {
          ProdigyFleetConfigure request = {}, reply = {};
          if (!read(message, request)) break;
          if (prodigyManagementNonZero(request.clusterPrivateKey.data(), 32)) world.mothership.publicKey = request.fleetPublicKey;
          ProdigyFleetRoster next = {};
          if (prodigyVerifyFleetRoster(request.roster, world.mothership.publicKey, next, &reply.failure))
          {
            if (next.generation > world.mothership.roster.generation || next.fleetUUID != world.mothership.roster.fleetUUID) world.mothership.roster = next;
            const bool joins = !cluster.inFleet;
            cluster.inFleet = true;
            for (auto& [other, each] : world.clusters) each->releases->fleetChanged();
            if (joins) link(tag);
            reply.success = true;
            reply.appliedGeneration = next.generation;
          }
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullFleetStatus:
        {
          ProdigyFleetStatus reply = {};
          if (cluster.inFleet)
          {
            reply.tag = tag;
            reply.rosterGeneration = world.mothership.roster.generation;
          }
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullApplicationIDs:
        {
          ProdigyReservedApplications reply = {};
          reply.success = true;
          ProdigyReservedApplication& store = reply.applications.emplace_back();
          store.applicationID = app;
          store.name.assign("Store"_ctv);
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullRoutableSubnets:
        {
          RoutableSubnetRegistryReport reply = {};
          reply.success = true;
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullRoutableResourceLeases:
        {
          RoutableResourceLeaseReport reply = {};
          reply.success = true;
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::measureApplication:
        {
          String measured = {};
          Message::construct(measured, MothershipTopic::measureApplication, uint32_t(3), uint32_t(1), cluster.fits);
          return send(fd, measured);
        }
      case MothershipTopic::publishFleetRelease:
        {
          ProdigyFleetPublish request = {};
          ProdigyFleetPublishReply reply = {};
          if (!read(message, request)) break;
          if (!request.artifact.empty())
          {
            ++door.images;
            cluster.hold(request.artifact);
          }
          reply.success = cluster.releases->publish(request.entries, reply.failure);
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::pullFleetReleases:
        {
          ProdigyFleetPull request = {};
          ProdigyFleetPullReply reply = {};
          if (!read(message, request)) break;
          cluster.releases->pull(request, reply);
          return answer(fd, message->topic, reply);
        }
      case MothershipTopic::monitorCluster:
        {
          OperatorMonitoring request = {};
          if (!read(message, request) || !operatorMonitoringRequestValid(request) || request.action != OperatorMonitoring::Action::budgets) break;
          request.success = true;
          OperatorMachineBudget& budget = request.budgets.emplace_back();
          budget.schema.assign("big"_ctv);
          budget.budget = 3 * tag;
          budget.machines = tag;
          return answer(fd, message->topic, request);
        }
      default: break;
    }
    trouble += "unexpected request " + std::to_string(message->topic) + "\n";
    return false;
  }
};

static std::string scratch;
static int exitCode = 0;

static std::string run(const std::string& arguments)
{
  std::string output, command = "PRODIGY_MOTHERSHIP_TIDESDB_PATH=" + scratch + "/db timeout 60 " PRODIGY_TEST_BINARY_DIR "/mothership " + arguments + " 2>&1";
  FILE *pipe = ::popen(command.c_str(), "r");
  char buffer[4096];
  while (size_t got = std::fread(buffer, 1, sizeof(buffer), pipe)) output.append(buffer, got);
  exitCode = ::pclose(pipe);
  return output;
}

static void check(bool ok, const char *name, const std::string& output)
{
  expect(ok, name);
  if (!ok) std::fprintf(stderr, "%s\n", output.c_str());
}

static bool has(const std::string& output, const char *part)
{
  return output.find(part) != std::string::npos;
}

static bool registerCluster(const std::string& name, Datacenters::Door& door)
{
  MothershipProdigyCluster cluster = {}, stored = {};
  cluster.name.assign(name.c_str());
  cluster.deploymentMode = MothershipClusterDeploymentMode::local;
  cluster.includeLocalMachine = true;
  MothershipProdigyClusterControl control = {};
  control.kind = MothershipClusterControlKind::unixSocket;
  control.path.assign(door.path.c_str());
  cluster.controls.push_back(control);
  MothershipProdigyClusterMachineSchema schema = {};
  schema.schema = "local-dev"_ctv;
  schema.kind = MachineConfig::MachineKind::bareMetal;
  cluster.machineSchemas.push_back(schema);
  cluster.bgp.specified = true;
  cluster.desiredEnvironment = ProdigyEnvironmentKind::dev;
  cluster.environmentConfigured = true;
  String failure = {};
  if (!MothershipClusterRegistry().createCluster(cluster, &stored, &failure)) return false;
  door.clusterUUID = stored.clusterUUID;
  return true;
}

static std::string plan(const char *fleet, const char *credentials = "")
{
  static uint32_t count = 0;
  const std::string path = scratch + "/plan" + std::to_string(++count) + ".json";
  std::string text = R"({"name":"Store","config":{"type":"ApplicationType::stateless","architecture":")";
  text += machineCpuArchitectureName(prodigyCurrentBuildMachineArchitecture());
  text += R"(","filesystemMB":64,"storageMB":64,"memoryMB":128,"nLogicalCores":1,"msTilHealthy":10000,"sTilHealthcheck":15,"sTilKillable":30},)";
  text += std::string(R"("apiCredentials":{"requiredCredentialNames":[)") + credentials + "]},";
  text += R"("minimumSubscriberCapacity":1024,"isStateful":false,"stateless":{"nBase":3,"maxPerRackRatio":1.0,"maxPerMachineRatio":1.0,"moveableDuringCompaction":true},)";
  text += R"("useHostNetworkNamespace":false,"subscriptions":[],"advertisements":[],"moveConstructively":true,"requiresDatacenterUniqueTag":false)";
  if (*fleet != '\0') text += std::string(",\"fleet\":") + fleet;
  text += "}";
  std::ofstream(path) << text;
  return "@" + path;
}

static std::string blob(const char *content)
{
  const std::string path = scratch + "/" + content + ".container.zst";
  const String header = prodigyDiscombobulatorBlobHeaderText();
  std::ofstream file(path, std::ios::binary);
  file.write(reinterpret_cast<const char *>(header.data()), std::streamsize(header.size()));
  file << content;
  return path;
}

int main(void)
{
  std::setvbuf(stdout, nullptr, _IOLBF, 0);
  scratch = prodigyTestScratchTemplate("fleet-rel-XXXXXX");
  if (::mkdtemp(scratch.data()) == nullptr) return 1;
  ::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", (scratch + "/db").c_str(), 1);
  std::filesystem::create_directories(scratch + "/db");
  MothershipDaemon::installClient(PRODIGY_TEST_BINARY_DIR "/mothership");
  {
    Datacenters sites(scratch, 3);
    auto admissions = [&](uint8_t tag) {
      std::lock_guard guard(sites.mutex);
      return sites.world[tag].admissions;
    };
    expect(!registerCluster("fleet", sites.doors[1]), "no_cluster_takes_the_word_for_all_of_them");
    bool ready = true;
    for (uint8_t tag = 1; tag <= 3; ++tag) ready = ready && registerCluster("c" + std::to_string(tag), sites.doors[tag]);
    std::string output = run("deploy fleet " + plan(R"({"clusters":"every"})") + " " + blob("one"));
    check(exitCode != 0 && has(output, "createFleet first"), "a_deployment_needs_a_fleet", output);
    output = run("createFleet 2602:fac0::/40");
    ready = ready && exitCode == 0;
    output += run("addFleetCluster c1") + run("addFleetCluster c2");
    check(ready && exitCode == 0, "a_fleet_of_two_is_ready", output);

    const std::string every = plan(R"({"clusters":"every"})", "\"mail\"");
    output = run("deploy c1 " + every + " " + blob("one"));
    check(exitCode != 0 && has(output, "use the target \"fleet\""), "one_cluster_does_not_stand_for_all", output);
    output = run("deploy fleet " + plan("") + " " + blob("one"));
    check(exitCode != 0 && has(output, "needs a plan with a fleet section"), "the_section_is_needed", output);
    output = run("deploy fleet " + every + " " + blob("one"));
    check(exitCode != 0 && has(output, "needs the credential mail") && admissions(1) == 0, "a_missing_credential_stops_it", output);
    output = run("upsertApiCredentialSet fleet '{\"applicationID\":40,\"upsertCredentials\":[{\"name\":\"mail\",\"provider\":\"x\",\"material\":\"one\"}]}'");
    check(exitCode == 0 && has(output, "success=1"), "credentials_are_given_to_the_fleet", output);

    output = run("deploy fleet " + every + " " + blob("one"));
    {
      std::lock_guard guard(sites.mutex);
      check(exitCode == 0 && has(output, "cluster c1: healthy") && has(output, "cluster c2: healthy") && has(output, "finished=1"), "it_runs_everywhere", output);
      expect(sites.world[1].admissions == 1 && sites.world[2].admissions == 1 && sites.doors[1].images + sites.doors[2].images == 1,
             "the_image_is_uploaded_once");
      expect(sites.world[1].credentialSet.credentials.size() == 1 && sites.world[2].credentialSet.credentials.size() == 1 &&
             sites.world[1].credentialSet.credentials[0].generation == sites.world[2].credentialSet.credentials[0].generation,
             "both_have_the_same_credentials");
    }
    output = run("deploy fleet " + every + " " + blob("one"));
    check(exitCode == 0 && admissions(1) == 1 && admissions(2) == 1, "the_same_command_changes_nothing", output);

    sites.away(2, true);
    output = run("deploy fleet " + every + " " + blob("two"));
    check(exitCode == 0 && has(output, "cluster c2 is out of reach") && admissions(1) == 2, "a_cluster_that_is_away_holds_up_nothing", output);
    sites.away(2, false);
    output = run("applicationReport fleet Store") + run("applicationReport fleet Store");
    {
      std::lock_guard guard(sites.mutex);
      expect(sites.world.until(120, [&] { return sites.world[2].is(ProdigyFleetReleaseState::healthy); }) >= 0 && sites.world[2].admissions == 2, "it_catches_up_by_itself");
    }
    output = run("applicationReport fleet");
    check(exitCode == 0 && has(output, "Store applicationID=40") && has(output, "clusters=every") && has(output, "cluster c2: healthy"), "a_report_shows_all_clusters", output);
    output = run("applicationReport fleet Nothing");
    check(exitCode != 0 && has(output, "has no application Nothing"), "an_unknown_application_is_named", output);

    output = run("addFleetCluster c3");
    {
      std::lock_guard guard(sites.mutex);
      check(exitCode == 0 && sites.world.until(120, [&] { return sites.world[3].is(ProdigyFleetReleaseState::healthy); }) >= 0, "a_cluster_that_joins_gets_it", output);
    }
    output = run("deploy fleet " + plan(R"({"clusters":{"count":2}})", "\"mail\"") + " " + blob("two"));
    {
      std::lock_guard guard(sites.mutex);
      sites.world.run(60);
      const uint32_t stops = sites.world[1].stops + sites.world[2].stops + sites.world[3].stops;
      check(exitCode == 0 && stops == 1, "a_number_of_clusters_leaves_one_out", output);
      expect(sites.world[1].admissions + sites.world[2].admissions + sites.world[3].admissions == 5, "and_restarts_nothing");
    }
    output = run("fleetBudgets");
    check(exitCode == 0 && has(output, "cluster=c1 tag=1 schema=big") && has(output, "cluster=c3 tag=3 schema=big") && has(output, "budget=9 machines=3"),
          "budgets_are_shown_together", output);

    // A bad release stays in one cluster.
    {
      std::lock_guard guard(sites.mutex);
      for (auto& [tag, cluster] : sites.world.clusters) cluster->breaks = true;
    }
    const uint32_t before = admissions(1) + admissions(2) + admissions(3);
    output = run("deploy fleet " + every + " " + blob("three"));
    check(exitCode != 0 && has(output, "is unhealthy in cluster") && admissions(1) + admissions(2) + admissions(3) == before + 1, "a_bad_release_stops_at_the_first", output);

    output = run("withdrawFleetApplication Store");
    check(exitCode == 0 && has(output, "success=1"), "it_is_withdrawn", output);
    {
      std::lock_guard guard(sites.mutex);
      sites.world.run(120);
      bool none = true;
      for (auto& [tag, cluster] : sites.world.clusters) none = none && cluster->deployments.empty();
      expect(none, "and_runs_nowhere");
      check(sites.trouble.empty(), "every_request_was_expected", sites.trouble);
    }
  }
  std::error_code error = {};
  std::filesystem::remove_all(scratch, error);
  std::printf("%s\n", failures == 0 ? "prodigy_mothership_fleet_release_command_unit: all passed" : "prodigy_mothership_fleet_release_command_unit: FAILED");
  return failures == 0 ? 0 : 1;
}
