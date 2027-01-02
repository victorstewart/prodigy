// What the fleet's releases do to a real Brain: taking and storing them,
// deploying through its own admission, and removing an application.

#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/brain/brain.h>
#include <prodigy/dev/tests/machine_inventory_fixture.h>

#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>

static int failures = 0;
static void expect(bool ok, const char *name)
{
  std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++failures;
}

class NoopIaaS final : public BrainIaaS {
public:
  void boot(void) override {}
  void spinMachines(CoroutineStack *, MachineLifetime, const MachineConfig&, uint32_t, bytell_hash_set<Machine *>&, String& error) override { error.clear(); }
  void getMachines(CoroutineStack *, const String&, bytell_hash_set<Machine *>&, String&) override {}
  void getBrains(CoroutineStack *, uint128_t, bool& selfIsBrain, bytell_hash_set<BrainView *>&, String&) override { selfIsBrain = false; }
  void hardRebootMachine(CoroutineStack *, const String&, String& failure) override { failure.clear(); }
  void reportHardwareFailure(uint128_t, const String&) override {}
  void checkForSpotTerminations(CoroutineStack *, Vector<String>&) override {}
  void destroyMachine(CoroutineStack *, const String&, String& failure) override { failure.clear(); }
  uint32_t supportedMachineKindsMask() const override { return 0; }
};

class TestBrain final : public Brain {
public:
  uint32_t persisted = 0;

  void armMachineNeuronControl(Machine *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  bool persistLocalRuntimeState(void) override
  {
    ++persisted;
    return true;
  }
  // No machine but this one has a Brain.
  bool loadAuthoritativeClusterTopology(ClusterTopology& topology) const override
  {
    topology = {};
    return true;
  }
  void lead(uint64_t epoch)
  {
    weAreMaster = true;
    noMasterYet = false;
    masterAuthorityEpoch = epoch;
  }
};

template <typename Each>
static void eachMessage(String& buffer, Each&& each)
{
  uint8_t *cursor = buffer.data();
  while (cursor < buffer.data() + buffer.size())
  {
    Message *message = reinterpret_cast<Message *>(cursor);
    each(message);
    cursor += message->size;
  }
}

static DeploymentPlan planOf(uint16_t applicationID, uint64_t versionID)
{
  DeploymentPlan plan = {};
  plan.config.type = ApplicationType::stateless;
  plan.config.applicationID = applicationID;
  plan.config.versionID = versionID;
  plan.config.filesystemMB = 64;
  plan.config.storageMB = 128;
  plan.config.memoryMB = 256;
  plan.config.nLogicalCores = 1;
  plan.config.msTilHealthy = 10'000;
  plan.config.sTilHealthcheck = 15;
  plan.config.sTilKillable = 30;
  plan.minimumSubscriberCapacity = 1;
  plan.stateless.nBase = 2;
  plan.stateless.maxPerRackRatio = 1.0f;
  plan.stateless.maxPerMachineRatio = 1.0f;
  plan.hasApiCredentialPolicy = true;
  plan.apiCredentialPolicy.applicationID = applicationID;
  return plan;
}

// One cluster with two machines.
struct Fixture {
  TestBrain brain;
  Rack rack = {};
  Machine machines[2];
  BrainView peer = {};
  uint128_t nextUUID = 0x9000;

  Fixture()
  {
    thisBrain = &brain;
    brain.iaas = new NoopIaaS();
    brain.ignited = true;
    brain.brainConfig.datacenterFragment = 1;
    brain.nBrains = 2;
    brain.lead(3);
    peer.uuid = 0x77;
    peer.connected = peer.registrationFresh = peer.isFixedFile = true;
    peer.fslot = 90;
    brain.brains.insert(&peer);
    rack.uuid = 5;
    brain.racks.insert_or_assign(rack.uuid, &rack);
    for (uint32_t index = 0; index < 2; ++index)
    {
      Machine& machine = machines[index];
      machine.uuid = 0x100 + index;
      machine.private4 = 0x0a000001 + index;
      machine.rack = &rack;
      machine.state = MachineState::healthy;
      machine.lifetime = MachineLifetime::owned;
      machine.runtimeReady = true;
      machine.ownedLogicalCores = machine.totalLogicalCores = 8;
      machine.nLogicalCores_available = 8;
      machine.memoryMB_available = 8192;
      machine.storageMB_available = 4096;
      machine.neuron.machine = &machine;
      machine.neuron.connected = machine.neuron.isFixedFile = true;
      machine.neuron.fslot = 80 + index;
      rack.machines.insert(&machine);
      brain.machines.insert(&machine);
      brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
      brain.neurons.insert(&machine.neuron);
      reported(index);
    }
  }

  ~Fixture()
  {
    Vector<ApplicationDeployment *> left;
    for (const auto& [id, deployment] : brain.deployments) left.push_back(deployment);
    for (ApplicationDeployment *deployment : left) brain.releaseGoneDeployment(deployment);
    brain.neurons.clear();
    brain.machinesByUUID.clear();
    brain.machines.clear();
    brain.racks.clear();
    brain.brains.clear();
    thisBrain = nullptr;
  }

  // The machine's stream has said what it runs.
  void reported(uint32_t index)
  {
    auto& inventory = brain.containerRetirementInventoryByMachine[machines[index].uuid];
    inventory.authorityEpoch = brain.masterAuthorityEpoch;
    inventory.ioGeneration = machines[index].neuron.ioGeneration;
  }

  ApplicationDeployment *deploy(uint16_t applicationID, uint64_t versionID, DeploymentState state)
  {
    auto *deployment = new ApplicationDeployment();
    deployment->plan = planOf(applicationID, versionID);
    deployment->state = state;
    const uint64_t id = deployment->plan.config.deploymentID();
    if (auto head = brain.deploymentsByApp.find(applicationID); head != brain.deploymentsByApp.end())
    {
      deployment->previous = head->second;
      head->second->next = deployment;
    }
    brain.deployments.insert_or_assign(id, deployment);
    brain.deploymentsByApp.insert_or_assign(applicationID, deployment);
    brain.deploymentPlans.insert_or_assign(id, deployment->plan);
    return deployment;
  }

  uint128_t run(ApplicationDeployment *deployment, uint32_t index, ContainerState state)
  {
    auto *container = new ContainerView();
    container->uuid = ++nextUUID;
    container->deploymentID = deployment->plan.config.deploymentID();
    container->applicationID = deployment->plan.config.applicationID;
    container->machine = &machines[index];
    container->state = state;
    container->lifetime = ApplicationLifetime::base;
    deployment->containers.insert(container);
    deployment->countPerMachine[&machines[index]] += 1;
    deployment->countPerRack[&rack] += 1;
    deployment->nDeployedBase += 1;
    if (state == ContainerState::healthy) deployment->nHealthyBase += 1;
    prodigyDebitMachineScalarResources(&machines[index], deployment->plan.config, 1);
    machines[index].upsertContainerIndexEntry(container->deploymentID, container);
    brain.containers.insert_or_assign(container->uuid, container);
    return container->uuid;
  }

  // The kills asked of a machine since the last call.
  Vector<uint128_t> kills(uint32_t index)
  {
    Vector<uint128_t> asked;
    eachMessage(machines[index].neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::killContainer) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      asked.push_back(uuid);
    });
    machines[index].neuron.wBuffer.clear();
    return asked;
  }

  void acknowledge(uint32_t index, uint128_t uuid)
  {
    String frame = {};
    Message::construct(frame, NeuronTopic::killContainer, uuid);
    brain.neuronHandler(&machines[index].neuron, reinterpret_cast<Message *>(frame.data()));
  }

  uint32_t culls(void)
  {
    uint32_t count = 0;
    eachMessage(peer.wBuffer, [&](Message *message) { count += BrainTopic(message->topic) == BrainTopic::cullDeployment; });
    return count;
  }
};

static constexpr uint16_t app = 40, other = 41;

static void removes(void)
{
  Fixture fx;
  Brain& brain = fx.brain;
  ApplicationDeployment *kept = fx.deploy(other, 1, DeploymentState::running);
  const uint128_t keptContainer = fx.run(kept, 0, ContainerState::healthy);
  const uint32_t coresFree[2] = {uint32_t(fx.machines[0].nLogicalCores_available), uint32_t(fx.machines[1].nLogicalCores_available)};

  // A rollout is under way: the old version serves, the new one starts.
  ApplicationDeployment *before = fx.deploy(app, 1, DeploymentState::running);
  const uint64_t beforeID = before->plan.config.deploymentID();
  const uint128_t serving = fx.run(before, 0, ContainerState::healthy);
  ApplicationDeployment *after = fx.deploy(app, 2, DeploymentState::deploying);
  const uint64_t afterID = after->plan.config.deploymentID();
  const uint128_t starting = fx.run(after, 1, ContainerState::scheduled);
  const uint128_t planned = fx.run(after, 0, ContainerState::planned);

  expect(!brain.deploymentLaunchFenced(afterID), "an_application_may_start_before_it_is_removed");
  expect(!brain.removeApplication(app), "removal_waits_for_the_containers");
  expect(brain.deploymentLaunchFenced(afterID) && brain.deploymentLaunchFenced(beforeID) &&
         !brain.deploymentLaunchFenced(kept->plan.config.deploymentID()), "nothing_of_it_starts_any_more");
  const Vector<uint128_t> first = fx.kills(0), second = fx.kills(1);
  expect(first.size() == 1 && first[0] == serving && second.size() == 1 && second[0] == starting, "every_version_is_stopped_and_nothing_else");
  expect(!brain.removeApplication(app) && fx.kills(0).empty() && fx.kills(1).empty(), "a_machine_is_asked_once");

  // The order to the second machine is lost with its stream.
  fx.acknowledge(0, serving);
  expect(!brain.removeApplication(app) && brain.deployments.size() == 3 && brain.deploymentPlans.contains(beforeID) && fx.culls() == 0,
         "its_versions_stay_until_the_last_container_is_gone");
  fx.machines[1].neuron.connected = false;
  expect(!brain.removeApplication(app) && fx.kills(1).empty(), "a_machine_that_is_away_is_waited_for");
  fx.machines[1].neuron.connected = true;
  ++fx.machines[1].neuron.ioGeneration;
  expect(brain.outstandingKills(&fx.machines[1]).contains(starting) && !brain.outstandingKills(&fx.machines[0]).contains(serving),
         "a_returning_machine_does_not_bring_it_back");
  expect(!brain.removeApplication(app) && fx.kills(1).size() == 1, "it_is_asked_again");
  fx.acknowledge(1, starting);
  expect(!brain.removeApplication(app), "a_machine_that_has_not_reported_can_have_more");
  fx.reported(1);
  expect(!brain.removeApplication(app + 5) == false, "an_unknown_application_is_already_gone");

  const uint32_t persisted = fx.brain.persisted;
  expect(brain.removeApplication(app), "then_it_is_gone");
  expect(!brain.containers.contains(serving) && !brain.containers.contains(starting) && !brain.containers.contains(planned) &&
         brain.containers.contains(keptContainer), "with_its_containers");
  expect(brain.deployments.size() == 1 && brain.deploymentPlans.size() == 1 && brain.deploymentsByApp.size() == 1 &&
         brain.deployments.contains(kept->plan.config.deploymentID()), "with_its_versions");
  expect(uint32_t(fx.machines[0].nLogicalCores_available) == coresFree[0] && uint32_t(fx.machines[1].nLogicalCores_available) == coresFree[1],
         "its_room_is_free_again");
  expect(fx.culls() == 2 && fx.brain.persisted > persisted, "every_brain_forgets_it");
  expect(!brain.deploymentLaunchFenced(afterID) && brain.removeApplication(app), "and_it_may_be_deployed_again");
  expect(kept->containers.size() == 1 && kept->nHealthyBase == 1, "the_others_run_on");
}

static void changesMaster(void)
{
  Fixture fx;
  Brain& brain = fx.brain;
  ApplicationDeployment *deployment = fx.deploy(app, 1, DeploymentState::running);
  const uint64_t id = deployment->plan.config.deploymentID();
  const uint128_t container = fx.run(deployment, 0, ContainerState::healthy);
  expect(!brain.removeApplication(app), "a_master_begins");
  (void)fx.kills(0);
  brain.weAreMaster = false;
  expect(!brain.removeApplication(app) && !brain.deploymentLaunchFenced(id) && brain.outstandingKills(&fx.machines[0]).empty(),
         "a_former_master_holds_nothing_back");
  fx.brain.lead(4);
  expect(!brain.deploymentLaunchFenced(id), "what_an_earlier_term_began_is_over");
  fx.reported(0);
  fx.reported(1);
  expect(!brain.removeApplication(app) && fx.kills(0).size() == 1, "a_new_term_asks_again");
  fx.acknowledge(0, container);
  expect(brain.removeApplication(app) && brain.deployments.empty(), "and_ends_it");
}

// Mothership, and one cluster of a fleet that it speaks to.
struct FleetFixture : public Fixture {
  std::string directory;
  ProdigyFleetRoster roster = {};
  std::array<uint8_t, 32> signingKey = {}, publicKey = {};
  ProdigyManagementStaticKey keys = {};
  Mothership control;

  FleetFixture()
  {
    char pattern[] = "/tmp/prodigy-brain-fleet-XXXXXX";
    directory = ::mkdtemp(pattern);
    prodigyFleetGenerateSigningKey(signingKey, publicKey);
    expect(prodigyManagementGenerateStaticKey(keys), "a_cluster_has_a_key");
    // This cluster has one Brain.
    brain.brains.clear();
    brain.nBrains = 1;
    brain.brainConfig.clusterUUID = 0x4700;
    brain.brainConfig.datacenterFragment = 1;
    roster.fleetUUID = 0xf1ee7;
    roster.generation = 1;
    roster.aggregate = IPPrefix("2602:fd00:4700::", true, 40);
    ProdigyFleetCluster cluster = {};
    cluster.tag = 1;
    cluster.clusterUUID = 0x4700;
    cluster.name.assign("first"_ctv);
    cluster.publicKey = keys.publicKey;
    cluster.state = ProdigyFleetClusterState::serving;
    roster.clusters.push_back(cluster);
    control.isFixedFile = true;
    control.fslot = 20;
    control.pendingSend = true;
    expect(brain.activateMothershipConnection(&control), "mothership_connects");
    start();
  }

  ~FleetFixture()
  {
    brain.fleetReleases.reset();
    brain.stopArtifactIO();
    brain.activeMotherships.clear();
    std::filesystem::remove_all(directory);
  }

  void start(void)
  {
    brain.fleetReleases.reset();
    brain.startFleetReleases(String((directory + "/entries").c_str()), String((directory + "/images").c_str()));
  }

  void join(void)
  {
    ProdigyFleetConfigure request = {};
    String failure = {}, body = {}, frame = {};
    expect(prodigySignFleetRoster(roster, signingKey, request.roster, &failure), "the_roster_is_signed");
    request.fleetPublicKey = publicKey;
    request.clusterPrivateKey = keys.privateKey;
    BitseryEngine::serialize(body, request);
    Message::construct(frame, MothershipTopic::configureFleet, body);
    brain.mothershipHandler(&control, reinterpret_cast<Message *>(frame.data()));
    expect(brain.fleet.control.member(), "the_cluster_joins_the_fleet");
    control.wBuffer.clear();
  }

  template <typename Payload>
  ProdigySignedFleetEntry sign(ProdigyFleetEntryKind kind, uint64_t generation, Payload payload, uint16_t applicationID = app)
  {
    ProdigySignedFleetEntry output = {};
    expect(prodigySignFleetEntry(roster.fleetUUID, kind, applicationID, generation, payload, signingKey, output), "an_entry_is_signed");
    return output;
  }

  // Asks as Mothership does. The answer may take the Brain a while.
  template <typename Request, typename Reply>
  bool ask(MothershipTopic topic, Request& request, Reply& reply)
  {
    String body = {}, frame = {};
    BitseryEngine::serialize(body, request);
    Message::construct(frame, topic, body);
    Message *message = reinterpret_cast<Message *>(frame.data());
    expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()), "the_request_is_framed");
    control.wBuffer.clear();
    brain.mothershipHandler(&control, message);
    bool answered = false;
    until([&] {
      eachMessage(control.wBuffer, [&](Message *found) {
        if (MothershipTopic(found->topic) != topic) return;
        uint8_t *args = found->args;
        String bytes = {};
        Message::extractToStringView(args, bytes);
        answered = BitseryEngine::deserializeSafe(bytes, reply);
      });
      return answered;
    });
    return answered;
  }

  // Runs the Brain's Ring until `so`, for at most a few seconds.
  bool until(const std::function<bool(void)>& so)
  {
    struct Watch final : public TimeoutDispatcher {
      TimeoutPacket packet;
      std::function<bool(void)> look;
      int64_t deadlineMs = 0;
      void arm(void)
      {
        packet.clear();
        packet.setTimeoutMs(2);
        Ring::queueTimeout(&packet);
      }
      void dispatchTimeout(TimeoutPacket *) override
      {
        if (look() || Time::msSinceBoot() >= deadlineMs) Ring::exit = true;
        else arm();
      }
    } watch;
    bool ok = false;
    watch.packet.dispatcher = &watch;
    watch.deadlineMs = Time::msSinceBoot() + 5'000;
    watch.look = [&] {
      brain.fleet.tick();
      brain.tickFleetReleases();
      return ok = so();
    };
    if (watch.look()) return true;
    watch.arm();
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    return ok;
  }

  const ProdigyFleetReleaseProgress *row(uint16_t applicationID = app)
  {
    auto& rows = brain.fleetReleases->releases.progress;
    auto it = rows.find(applicationID);
    return it == rows.end() ? nullptr : &it->second;
  }
};

static ProdigyFleetRelease releaseOf(const DeploymentPlan& plan, const String& image, uint64_t generation)
{
  ProdigyFleetRelease release = {};
  release.applicationName.assign("Store"_ctv);
  release.plan = plan;
  release.plan.config.versionID = 0;
  release.plan.fleet.scope = DeploymentFleetScope::every;
  prodigyComputeSHA256Hex(image, release.artifactSHA256);
  release.artifactBytes = image.size();
  release.contentGeneration = generation;
  return release;
}

static void takesReleases(void)
{
  FleetFixture fx;
  Brain& brain = fx.brain;
  const String image = "a container image"_ctv;

  ProdigyFleetCredentials credentials = {};
  ApiCredential& key = credentials.credentials.emplace_back();
  key.name.assign("token"_ctv);
  key.provider.assign("example"_ctv);
  key.generation = 7;
  key.material.assign("secret"_ctv);
  DeploymentPlan plan = planOf(app, 0);
  plan.apiCredentialPolicy.requiredCredentialNames.push_back("token"_ctv);
  ProdigyFleetRelease release = releaseOf(plan, image, 1);
  release.credentialsGeneration = 1;

  ProdigyFleetPublish request = {};
  request.entries.push_back(fx.sign(ProdigyFleetEntryKind::credentials, 1, credentials));
  request.entries.push_back(fx.sign(ProdigyFleetEntryKind::release, 1, release));
  request.artifact.assign(image);
  ProdigyFleetPublishReply reply = {};
  expect(fx.ask(MothershipTopic::publishFleetRelease, request, reply) && !reply.success && !reply.failure.empty(), "a_cluster_in_no_fleet_refuses_releases");
  fx.join();
  for (Machine& machine : fx.machines) seedPlacementInventory(machine, 4096, 4096);
  reply = {};
  ProdigyFleetPublish wrong = request;
  wrong.artifact.assign("another container image"_ctv);
  expect(fx.ask(MothershipTopic::publishFleetRelease, wrong, reply) && !reply.success && !reply.failure.empty(), "an_image_that_no_release_names_is_refused");
  reply = {};
  expect(fx.ask(MothershipTopic::publishFleetRelease, request, reply) && reply.success, "a_release_is_taken");
  if (!reply.success) std::printf("  %s\n", reply.failure.c_str());

  expect(fx.until([&] { return brain.apiCredentialSetsByApp.contains(app); }), "its_credentials_come_first");
  const ApplicationApiCredentialSet& set = brain.apiCredentialSetsByApp[app];
  expect(set.credentials.size() == 1 && set.credentials[0].material.equals("secret"_ctv) && set.credentials[0].generation == 7, "with_the_material_and_generation_of_the_fleet");
  expect(brain.isApplicationIDReserved(app), "its_name_is_reserved");
  // The credentials have no way to reach a running container: the Brain's own
  // check refuses that, as it does for a deployment of this cluster.
  expect(fx.until([&] {
    return fx.row() != nullptr && fx.row()->state == ProdigyFleetReleaseState::refused && !fx.row()->detail.empty();
  }), "what_the_brain_refuses_is_reported");
  expect(brain.activeMotherships.size() == 1 && brain.deployments.empty(), "and_leaves_nothing_behind");

  ProdigyFleetPull pull = {};
  pull.includeEntries = true;
  ProdigyFleetPullReply report = {};
  expect(fx.ask(MothershipTopic::pullFleetReleases, pull, report) && report.success && report.tag == 1 && report.rosterGeneration == 1 &&
         report.entries.size() == 2 && report.clusters.size() == 1 && report.clusters[0].applications.size() == 1 &&
         !report.clusters[0].applications[0].detail.empty(), "mothership_reads_the_reason");

  // Only the fleet deploys it now.
  DeploymentPlan own = planOf(app, 9);
  expect(!brain.fleetAdmissionRefusal(own, &fx.control).empty(), "a_command_for_one_cluster_does_not_replace_it");
  own.config.applicationID = other;
  expect(brain.fleetAdmissionRefusal(own, &fx.control).empty(), "others_are_deployed_as_before");
  own.fleet.scope = DeploymentFleetScope::every;
  expect(!brain.fleetAdmissionRefusal(own, &fx.control).empty(), "a_plan_for_several_clusters_needs_the_fleet");

  // Another process of the same Brain.
  fx.start();
  expect(brain.fleetReleases->releases.catalogue.entries.size() == 2 && fx.row() != nullptr && fx.row()->credentialsGeneration == 1,
         "a_restarted_brain_has_all_of_it");

  const uint64_t generation = set.setGeneration;
  ApiCredentialSetUpsertRequest local = {};
  local.applicationID = app;
  local.upsertCredentials.push_back(key);
  local.upsertCredentials[0].generation = 8;
  local.upsertCredentials[0].material.assign("local"_ctv);
  ApiCredentialSetUpsertResponse result = {};
  expect(fx.ask(MothershipTopic::upsertApiCredentialSet, local, result) && !result.success && result.applicationID == app &&
         result.failure.equals("the fleet holds the credentials of this application, so change them with the target fleet"_ctv),
         "a_cluster_cannot_replace_fleet_credentials");
  const auto& kept = brain.apiCredentialSetsByApp[app];
  expect(kept.setGeneration == generation && kept.credentials.size() == 1 && kept.credentials[0].generation == 7 &&
         kept.credentials[0].material.equals(key.material), "the_credential_set_and_its_generation_are_unchanged");
  local.applicationID = other;
  result = {};
  expect(fx.ask(MothershipTopic::upsertApiCredentialSet, local, result) && result.success, "other_applications_keep_local_credentials");

  TlsVaultFactoryUpsertRequest tls = {};
  tls.applicationID = app;
  TlsVaultFactoryUpsertResponse created = {};
  expect(fx.ask(MothershipTopic::upsertTlsVaultFactory, tls, created) && created.success, "an_authority_can_still_be_local");
  ProdigyFleetAuthority authority = {};
  authority.scheme = uint8_t(CryptoScheme::p256);
  authority.rootCertPem = created.generatedRootCertPem;
  authority.rootKeyPem = created.generatedRootKeyPem;
  authority.intermediateCertPem = created.generatedIntermediateCertPem;
  authority.intermediateKeyPem = created.generatedIntermediateKeyPem;

  key.generation = 9;
  key.material.assign("rotated"_ctv);
  ProdigyFleetPublish update = {};
  update.entries.push_back(fx.sign(ProdigyFleetEntryKind::credentials, 2, credentials));
  update.entries.push_back(fx.sign(ProdigyFleetEntryKind::authority, 1, authority));
  reply = {};
  expect(fx.ask(MothershipTopic::publishFleetRelease, update, reply) && reply.success && fx.until([&] {
    return fx.row() != nullptr && fx.row()->credentialsGeneration == 2 && fx.row()->authorityGeneration == 1;
  }), "the_fleets_own_stream_can_still_change_both");
  const ApiCredential *rotated = brain.findApiCredential(brain.apiCredentialSetsByApp[app], key.name);
  expect(rotated != nullptr && rotated->generation == 9 && rotated->material.equals(key.material), "a_later_fleet_generation_is_applied");

  ApplicationTlsVaultFactory replacement = {};
  expect(Brain::generateManagedTlsVaultFactoryMaterial(replacement), "a_new_authority_is_available");
  tls.mode = prodigyTlsVaultImport;
  tls.importRootCertPem = replacement.rootCertPem;
  tls.importRootKeyPem = replacement.rootKeyPem;
  tls.importIntermediateCertPem = replacement.intermediateCertPem;
  tls.importIntermediateKeyPem = replacement.intermediateKeyPem;
  TlsVaultFactoryUpsertResponse refused = {};
  expect(fx.ask(MothershipTopic::upsertTlsVaultFactory, tls, refused) && !refused.success && refused.applicationID == app &&
         refused.failure.equals("the fleet holds the certificate authority of this application, so change it with the target fleet"_ctv),
         "a_cluster_cannot_replace_the_fleet_authority");
  tls.mode = prodigyTlsVaultImportAtOnce;
  TlsVaultFactoryUpsertResponse emergency = {};
  expect(fx.ask(MothershipTopic::upsertTlsVaultFactory, tls, emergency) && emergency.success &&
         brain.tlsVaultFactoriesByApp[app].rootCertPem.equals(replacement.rootCertPem), "an_emergency_import_can_drop_the_old_authority");
}

static void startsReleases(void)
{
  FleetFixture fx;
  Brain& brain = fx.brain;
  fx.join();
  for (Machine& machine : fx.machines) seedPlacementInventory(machine, 4096, 4096);
  auto publish = [&](uint64_t generation, const String& image) {
    ProdigyFleetPublish request = {};
    request.entries.push_back(fx.sign(ProdigyFleetEntryKind::release, generation, releaseOf(planOf(app, 0), image, generation)));
    request.artifact.assign(image);
    ProdigyFleetPublishReply reply = {};
    return fx.ask(MothershipTopic::publishFleetRelease, request, reply) && reply.success;
  };
  String image = prodigyDiscombobulatorBlobHeaderText();
  image.append("the first image"_ctv);
  expect(publish(1, image), "a_first_release_is_taken");
  expect(fx.until([&] { return brain.deployments.size() == 1; }), "its_deployment_starts");
  if (brain.deployments.empty())
  {
    if (fx.row() != nullptr) std::printf("  state %s: %s\n", prodigyFleetReleaseStateName(fx.row()->state), String(fx.row()->detail).c_str());
    return;
  }
  const uint64_t first = brain.deployments.begin()->first;
  const DeploymentPlan& plan = brain.deployments.begin()->second->plan;
  String sha256 = {};
  prodigyComputeSHA256Hex(image, sha256);
  expect(plan.config.applicationID == app && plan.config.versionID != 0 && plan.fleet.scope == DeploymentFleetScope::every &&
         plan.config.containerBlobSHA256.equals(sha256) && ContainerStore::contains(first), "with_its_plan_and_image");
  expect(fx.until([&] { return fx.row() != nullptr && fx.row()->state == ProdigyFleetReleaseState::rolling; }), "it_is_rolling");
  expect(brain.activeMotherships.size() == 1, "the_request_is_over");
  brain.servedDeploymentIDs.insert(first);
  expect(fx.until([&] { return fx.row()->state == ProdigyFleetReleaseState::healthy && fx.row()->runningGeneration == 1; }), "it_is_healthy_once_it_has_served");

  // A new master has a deployment of its own, and no longer the plan.
  brain.deploymentPlans.clear();
  Vector<String> needed;
  needed.push_back(sha256);
  brain.fleetReleases->keepOnlyImages(needed);
  expect(brain.fleetReleases->holdsImage(sha256, image.size()), "the_image_of_a_running_release_stays_at_hand");
  bool read = false;
  String copy = {};
  brain.fleetReleases->readImage(sha256, 0, image.size(), [&](bool ok, String&& bytes) {
    read = ok;
    copy.assign(bytes);
  });
  expect(fx.until([&] { return read; }) && copy.equals(image), "for_the_other_clusters_too");

  // The copy that every Brain keeps goes only once the deployment's own copy
  // would survive this master.
  auto outlives = [&] { return brain.fleetReleases->deployedImageOutlivesMaster(sha256, image.size()); };
  ApplicationDeployment *deployment = brain.deployments.begin()->second;
  expect(outlives(), "a_brain_that_is_alone_needs_one_copy");
  brain.nBrains = 3;
  expect(!outlives() && brain.fleetReleases->holdsImage(sha256, image.size()), "an_image_that_no_other_brain_stored_yet_is_kept");
  deployment->recoveredFromEarlierMaster = true;
  expect(outlives(), "one_that_survived_a_master_is_not_kept_twice");
  deployment->recoveredFromEarlierMaster = false;
  brain.nBrains = 1;
  brain.authorityCommitTimeoutMs = 1000;
  auto admission = std::make_shared<Brain::PendingMothershipSpinArtifact>();
  admission->phase = Brain::PendingMothershipSpinArtifact::Phase::awaitingCommit;
  brain.pendingMothershipSpinArtifacts.insert_or_assign(first, admission);
  expect(!outlives(), "nor_is_one_dropped_during_the_admission");
  brain.pendingMothershipSpinArtifacts.erase(first);
  brain.authorityCommitTimeoutMs = 0;

  // What a new master does not know yet is not gone.
  String detail = {};
  const uint64_t missing = first + 1;
  expect(brain.fleetReleases->knowsWhatRuns(app) && brain.fleetReleases->outcome(missing, detail) == ProdigyFleetReleasesHost::Outcome::unknown,
         "a_master_knows_what_runs");
  brain.copiesLackedAtPromotion.insert(missing);
  expect(!brain.fleetReleases->knowsWhatRuns(app) && brain.fleetReleases->knowsWhatRuns(other) &&
         brain.fleetReleases->outcome(missing, detail) == ProdigyFleetReleasesHost::Outcome::rolling, "but_not_while_it_fetches_a_plan");
  brain.copiesLackedAtPromotion.clear();
  brain.copiesLackedAtPromotion.insert(first - 1);
  expect(brain.fleetReleases->knowsWhatRuns(app), "a_replaced_version_that_nobody_fetches_is_no_gap");
  brain.copiesLackedAtPromotion.clear();
  brain.recoveringPersistedNeuronInventory = true;
  expect(!brain.fleetReleases->knowsWhatRuns(app), "nor_before_its_machines_answered");
  brain.recoveringPersistedNeuronInventory = false;

  // Another master finds it and starts nothing twice.
  fx.start();
  expect(!fx.until([&] { return brain.deployments.size() != 1; }) && fx.row()->state == ProdigyFleetReleaseState::healthy, "a_restarted_brain_starts_nothing_twice");
}

static void refusesClients(void)
{
  FleetFixture fx;
  Brain& brain = fx.brain;
  fx.join();
  ContainerView member = {}, client = {}, sibling = {};
  member.applicationID = sibling.applicationID = app;
  member.isStateful = sibling.isStateful = true;
  client.applicationID = other;
  expect(!brain.singleHolderPairingGated(&member, &client), "clients_are_paired");
  brain.fleetReleases->serveClients(app, false);
  expect(brain.singleHolderPairingGated(&member, &client) && !brain.singleHolderPairingGated(&member, &sibling), "a_leaving_application_takes_no_clients_but_its_own_members");
  brain.fleetReleases->serveClients(app, true);
  expect(!brain.singleHolderPairingGated(&member, &client), "clients_come_back");
}

int main(void)
{
  if (!ContainerStoreTestRoot::install()) return EXIT_FAILURE;
  RingDispatcher dispatcher;
  Ring::interfacer = &dispatcher;
  Ring::lifecycler = &dispatcher;
  Ring::createRing(64, 128, 32, 32, -1, -1, 8);
  removes();
  changesMaster();
  takesReleases();
  startsReleases();
  refusesClients();
  std::printf(failures == 0 ? "prodigy_brain_fleet_releases_unit: all passed\n" : "prodigy_brain_fleet_releases_unit: %d failed\n", failures);
  return failures == 0 ? 0 : 1;
}
