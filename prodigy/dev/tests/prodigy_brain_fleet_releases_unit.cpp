// What the fleet's releases do to a real Brain: removing an application.

#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/brain/brain.h>

#include <cstdio>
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
    for (uint32_t index = 0; index < 2; ++index)
    {
      Machine& machine = machines[index];
      machine.uuid = 0x100 + index;
      machine.private4 = 0x0a000001 + index;
      machine.rack = &rack;
      machine.state = MachineState::healthy;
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

int main(void)
{
  if (!ContainerStoreTestRoot::install()) return EXIT_FAILURE;
  Ring::createRing(8, 8, 32, 32, -1, -1, 0);
  removes();
  changesMaster();
  std::printf(failures == 0 ? "prodigy_brain_fleet_releases_unit: all passed\n" : "prodigy_brain_fleet_releases_unit: %d failed\n", failures);
  return failures == 0 ? 0 : 1;
}
