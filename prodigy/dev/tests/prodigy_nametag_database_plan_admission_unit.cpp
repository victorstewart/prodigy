// The checked-in Nametag database deployment plans are the only source of
// truth for their stores' shape.  Each one must pass through Mothership's
// deploy-plan parser and Brain's plan admission exactly as written.
#include <services/debug.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES
#define PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES ""
#endif

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main nametag_mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#undef main
#include <prodigy/deployment.plan.admission.h>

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
      failed += 1;
    }
  }
};

struct NametagDatabasePlanFixture {
  const char *file;
  uint16_t applicationID;
  StatefulWriterMode writerMode;
  bool neverShard;
  uint32_t horizontalScalers;
  uint32_t verticalScalers;
};

int main(void)
{
  TestSuite suite;

  // "local" plan preparation resolves a live control socket but never dials
  // it; a bound listener satisfies that without any Prodigy.
  char directory[] = "/tmp/prodigy-nametag-plan-XXXXXX";
  if (::mkdtemp(directory) == nullptr) return EXIT_FAILURE;
  std::string socketPath = std::string(directory) + "/control.sock";
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const bool listening = listener >= 0 &&
      ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 1) == 0;
  suite.expect(listening, "nametag_plan_admission_local_control_socket_listens");
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

  const NametagDatabasePlanFixture fixtures[] = {
      {"hot.deployment.plan.v1.json", MeshRegistry::Hot::applicationID, StatefulWriterMode::allMasters, false, 1, 0},
      {"cold.deployment.plan.v1.json", MeshRegistry::Cold::applicationID, StatefulWriterMode::allMasters, false, 1, 0},
      {"radar.deployment.plan.v1.json", MeshRegistry::Radar::applicationID, StatefulWriterMode::allMasters, true, 0, 2},
      {"pulse.deployment.plan.v1.json", MeshRegistry::Pulse::applicationID, StatefulWriterMode::allMasters, true, 0, 1},
      {"truth.deployment.plan.v1.json", MeshRegistry::Truth::applicationID, StatefulWriterMode::localSingleWriter, true, 0, 1},
  };

  Mothership mothership = {};
  for (const NametagDatabasePlanFixture& fixture : fixtures)
  {
    // The checked-in plan is fixture-verbatim.  Mothership requires every
    // deployment to name its target machine architecture, which Nametag's
    // render_deployment_plan.py supplies at deploy time; that is the only
    // field added here.
    std::ifstream source(std::string(PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES) + "/" + fixture.file);
    std::stringstream text;
    text << source.rdbuf();
    std::string json = text.str();
    const std::string configOpen = "\"config\": {";
    const size_t config = json.find(configOpen);
    suite.expect(source.is_open() && config != std::string::npos && json.find("\"architecture\"") == std::string::npos,
                 "nametag_database_plan_fixture_is_checked_in_without_a_deploy_target_architecture");
    if (config == std::string::npos) continue;
    json.insert(config + configOpen.size(), "\n    \"architecture\": \"x86_64\",");
    DeploymentPlan plan = {};
    String failure = {};
    const bool parsed = listening && mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    if (!parsed) basics_log("%s: mothership parse failure: %s\n", fixture.file, failure.c_str());
    suite.expect(parsed, "nametag_database_plan_parses_through_the_mothership_deploy_parser");
    if (!parsed) continue;

    // The plan reaches Brain as written: Prodigy overrides none of it.
    suite.expect(plan.config.applicationID == fixture.applicationID && plan.isStateful &&
                     plan.config.type == ApplicationType::stateful && plan.moveConstructively &&
                     plan.stateful.allowUpdateInPlace && plan.stateful.writerMode == fixture.writerMode &&
                     plan.stateful.neverShard == fixture.neverShard &&
                     plan.horizontalScalers.size() == fixture.horizontalScalers &&
                     plan.verticalScalers.size() == fixture.verticalScalers,
                 "nametag_database_plan_keeps_its_declared_shape_scalers_and_update_policy");
    if (fixture.horizontalScalers)
    {
      const HorizontalScaler& scaler = plan.horizontalScalers[0];
      suite.expect(scaler.lifetime == ApplicationLifetime::base && scaler.minValue == 9 && scaler.maxValue == 9,
                   "nametag_hot_cold_plan_keeps_its_whole_group_horizontal_bounds");
    }

    // Brain admits it through the plan admission spinApplication runs
    // (Brain::validateDeploymentPlanAdmission), then across the Bitsery wire
    // Mothership sends.
    String admission = {};
    suite.expect(prodigyValidateDeploymentPlanAdmission(plan, admission) && admission.empty(),
                 "nametag_database_plan_passes_brain_admission_as_written");
    String wire = {};
    DeploymentPlan received = {};
    const bool roundTrip = BitseryEngine::serialize(wire, plan) && BitseryEngine::deserializeSafe(wire, received);
    admission.clear();
    suite.expect(roundTrip && prodigyValidateDeploymentPlanAdmission(received, admission) &&
                     received.horizontalScalers.size() == fixture.horizontalScalers &&
                     received.verticalScalers.size() == fixture.verticalScalers,
                 "nametag_database_plan_passes_brain_admission_after_the_spin_wire");
    if (!admission.empty()) basics_log("%s: brain admission failure: %s\n", fixture.file, admission.c_str());
  }

  // A stateful horizontal scaler bounds replicas in whole shard groups, and the
  // mesh encoding expresses at most maxStatefulShardGroups of them.  Mothership
  // and Brain both admit the last expressible bound and reject the next one.
  {
    std::ifstream source(std::string(PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES) + "/hot.deployment.plan.v1.json");
    std::stringstream text;
    text << source.rdbuf();
    const std::string base = text.str();
    const std::string configOpen = "\"config\": {";
    const std::string maxField = "\"maxValue\": 9";
    const size_t config = base.find(configOpen);
    const size_t maxValue = base.find(maxField);
    suite.expect(source.is_open() && config != std::string::npos && maxValue != std::string::npos &&
                     maxStatefulHorizontalInstances == 3066u,
                 "stateful_scaler_ceiling_fixture_declares_a_bounded_base_scaler");
    auto parseWithMax = [&](uint32_t bound, DeploymentPlan& plan, String& failure) -> bool {
      std::string json = base;
      json.replace(maxValue, maxField.size(), "\"maxValue\": " + std::to_string(bound));
      json.insert(config + configOpen.size(), "\n    \"architecture\": \"x86_64\",");
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    if (config != std::string::npos && maxValue != std::string::npos)
    {
      DeploymentPlan atCeiling = {}, pastCeiling = {};
      String failure = {};
      const bool parsedAtCeiling = parseWithMax(maxStatefulHorizontalInstances, atCeiling, failure);
      if (!parsedAtCeiling) basics_log("stateful scaler ceiling parse failure: %s\n", failure.c_str());
      suite.expect(parsedAtCeiling && atCeiling.horizontalScalers.size() == 1 &&
                       atCeiling.horizontalScalers[0].maxValue == 3066u,
                   "mothership_admits_a_stateful_horizontal_scaler_max_of_3066");
      failure.clear();
      suite.expect(!parseWithMax(maxStatefulHorizontalInstances + 1u, pastCeiling, failure) && !failure.empty(),
                   "mothership_rejects_a_stateful_horizontal_scaler_max_of_3067");

      String admission = {};
      suite.expect(parsedAtCeiling && prodigyValidateDeploymentPlanAdmission(atCeiling, admission) && admission.empty(),
                   "brain_admits_a_stateful_horizontal_scaler_max_of_3066");
      DeploymentPlan brainPastMax = atCeiling;
      if (!brainPastMax.horizontalScalers.empty()) brainPastMax.horizontalScalers[0].maxValue = 3067u;
      admission.clear();
      suite.expect(parsedAtCeiling && !prodigyValidateDeploymentPlanAdmission(brainPastMax, admission) && !admission.empty(),
                   "brain_rejects_a_stateful_horizontal_scaler_max_of_3067");
      DeploymentPlan brainPastMin = atCeiling;
      if (!brainPastMin.horizontalScalers.empty())
      {
        brainPastMin.horizontalScalers[0].minValue = 3067u;
        brainPastMin.horizontalScalers[0].maxValue = 0;
      }
      admission.clear();
      suite.expect(parsedAtCeiling && !prodigyValidateDeploymentPlanAdmission(brainPastMin, admission) && !admission.empty(),
                   "brain_rejects_an_unbounded_stateful_horizontal_scaler_floor_of_3067");
    }
  }

  ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(directory);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
