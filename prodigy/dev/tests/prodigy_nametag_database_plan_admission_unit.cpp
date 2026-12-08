// The checked-in Nametag database deployment plans are the only source of
// truth for their stores' shape.  Each one must pass through Mothership's
// deploy-plan parser and Brain's plan admission exactly as written.  The plans
// name their application and ask for "+1": Mothership derives the application
// ID, the version, the stateful role prefixes and the API credential
// application, which this unit also covers for every plan.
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

// Stands in for Brain's reserveApplicationID (the reservation table starts
// with MeshRegistry's pre-seeded names) and pullApplicationReport.
struct FakeBrainIdentity {
  bytell_hash_map<String, uint16_t> reserved = MeshRegistry::applicationIDMappings;
  bytell_hash_map<uint16_t, uint64_t> currentVersion;
  uint16_t nextApplicationID = 11;
  uint32_t reserveRequests = 0;
  bool lastCreateIfMissing = false;
  uint16_t lastRequestedApplicationID = 0;

  void install(Mothership& mothership)
  {
    mothership.unitTestReserveApplicationID = [this](ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& response) {
      reserveRequests += 1;
      lastCreateIfMissing = request.createIfMissing;
      lastRequestedApplicationID = request.requestedApplicationID;
      response = {};
      response.applicationName.assign(request.applicationName);
      if (auto it = reserved.find(request.applicationName); it != reserved.end())
      {
        response.success = true;
        response.applicationID = it->second;
        return true;
      }
      if (request.createIfMissing == false)
      {
        response.failure.assign("applicationName not reserved"_ctv);
        return true;
      }
      uint16_t id = request.requestedApplicationID ? request.requestedApplicationID : nextApplicationID++;
      reserved.insert_or_assign(String(request.applicationName), id);
      response.success = true;
      response.created = true;
      response.applicationID = id;
      return true;
    };
    mothership.unitTestPullApplicationReport = [this](uint16_t applicationID, ApplicationStatusReport& report) {
      report = {};
      report.applicationID = applicationID;
      if (auto it = currentVersion.find(applicationID); it != currentVersion.end())
      {
        DeploymentStatusReport older = {};
        older.versionID = it->second > 1 ? it->second - 1 : it->second;
        DeploymentStatusReport head = {};
        head.versionID = it->second;
        report.deploymentReports.push_back(head);
        report.deploymentReports.push_back(older);
      }
      return true;
    };
  }
};

static std::string nametagFixtureWithArchitecture(const char *file)
{
  std::ifstream source(std::string(PRODIGY_NAMETAG_DATABASE_PLAN_FIXTURES) + "/" + file);
  std::stringstream text;
  text << source.rdbuf();
  std::string json = text.str();
  const std::string configOpen = "\"config\": {";
  const size_t config = json.find(configOpen);
  if (config == std::string::npos) return {};
  json.insert(config + configOpen.size(), "\n    \"architecture\": \"x86_64\",");
  return json;
}

static void replaceOnce(std::string& json, const std::string& from, const std::string& to)
{
  const size_t at = json.find(from);
  if (at != std::string::npos) json.replace(at, from.size(), to);
}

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
  FakeBrainIdentity brainIdentity;
  brainIdentity.install(mothership);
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

    // The plan reaches Brain as written, plus what Mothership derives: the
    // MeshRegistry application ID, version 1 of a never-deployed application,
    // the canonical role prefixes and the credential policy's application.
    suite.expect(plan.config.versionID == 1 && plan.apiCredentialPolicy.applicationID == fixture.applicationID &&
                     prodigyStatefulServicePrefixesDerived(plan.stateful, fixture.applicationID),
                 "nametag_database_plan_takes_derived_identity_version_and_prefixes");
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
      suite.expect(scaler.lifetime == ApplicationLifetime::base && scaler.minValue == 3 &&
                       scaler.maxValue == maxStatefulHorizontalInstances,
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
    const std::string maxField = "\"maxValue\": 3066";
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

  // Canonical role numbering for every stateful store: clients 1, siblings 2,
  // cousins 3, seeding 4, sharding 5 (absent under neverShard).  Truth's
  // seeding is slot 4 and its cousins slot 3.
  {
    const auto prefix = [](uint16_t app, uint8_t slot) -> uint64_t {
      return (uint64_t(app) << 48) | (uint64_t(slot) << 40) | 0x3ffu;
    };
    struct Expected { const char *file; uint16_t app; bool neverShard; };
    const Expected expected[] = {
        {"truth.deployment.plan.v1.json", 10, true}, {"pulse.deployment.plan.v1.json", 2, true},
        {"radar.deployment.plan.v1.json", 5, true}, {"hot.deployment.plan.v1.json", 3, false},
        {"cold.deployment.plan.v1.json", 4, false}};
    for (const Expected& e : expected)
    {
      DeploymentPlan plan = {};
      String failure = {};
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", nametagFixtureWithArchitecture(e.file).c_str(), plan, failure);
      suite.expect(parsed && plan.stateful.clientPrefix == prefix(e.app, 1) && plan.stateful.siblingPrefix == prefix(e.app, 2) &&
                       plan.stateful.cousinPrefix == prefix(e.app, 3) && plan.stateful.seedingPrefix == prefix(e.app, 4) &&
                       plan.stateful.shardingPrefix == (e.neverShard ? 0 : prefix(e.app, 5)),
                   "derived_stateful_prefixes_follow_the_canonical_role_numbering");
    }
    suite.expect(MeshRegistry::Truth::cousins == prefix(10, 3) && MeshRegistry::Truth::seeding == prefix(10, 4) &&
                     MeshRegistry::Pulse::seeding == prefix(2, 4) && MeshRegistry::Radar::seeding == prefix(5, 4) &&
                     MeshRegistry::Hot::cousins == prefix(3, 3) && MeshRegistry::Cold::sharding == prefix(4, 5),
                 "mesh_registry_uses_the_canonical_role_numbering");

    // Brain admits only the derivation: an authored (old Truth) numbering, a
    // sharding prefix under neverShard, or any prefix on a stateless plan.
    DeploymentPlan truth = {};
    String failure = {};
    if (mothership.unitTestPrepareDeploymentPlan("local", nametagFixtureWithArchitecture("truth.deployment.plan.v1.json").c_str(), truth, failure))
    {
      DeploymentPlan swapped = truth;
      std::swap(swapped.stateful.cousinPrefix, swapped.stateful.seedingPrefix);
      String admission = {};
      suite.expect(!prodigyValidateDeploymentPlanAdmission(swapped, admission) && !admission.empty(),
                   "brain_admission_rejects_authored_stateful_role_prefixes");
      DeploymentPlan sharded = truth;
      sharded.stateful.shardingPrefix = prefix(10, 5);
      admission.clear();
      suite.expect(!prodigyValidateDeploymentPlanAdmission(sharded, admission) && !admission.empty(),
                   "brain_admission_rejects_a_sharding_prefix_under_never_shard");
      DeploymentPlan live = truth;
      live.stateful.cousinPrefix = prefix(10, 4);
      live.stateful.seedingPrefix = prefix(10, 3);
      suite.expect(!prodigyStatefulServicePrefixesCompatible(live.stateful, truth.stateful) &&
                       prodigyStatefulServicePrefixesCompatible(truth.stateful, truth.stateful),
                   "a_live_old_truth_numbering_cannot_be_succeeded_by_the_derived_prefixes");
    }
    else
    {
      suite.expect(false, "truth_fixture_parses_for_prefix_admission");
    }
  }

  // Every plan field Mothership now derives is rejected when a plan carries it.
  {
    const std::string truth = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto rejects = [&](const std::string& json) {
      DeploymentPlan plan = {};
      String failure = {};
      const uint32_t requestsBefore = brainIdentity.reserveRequests;
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
      // A rejected plan never reaches Brain: nothing is reserved for it.
      return !parsed && brainIdentity.reserveRequests == requestsBefore;
    };

    std::string numeric = truth;
    replaceOnce(numeric, "\"${application:Truth}\"", "10");
    suite.expect(rejects(numeric), "numeric_config_application_id_is_rejected");
    std::string numericString = truth;
    replaceOnce(numericString, "\"${application:Truth}\"", "\"10\"");
    suite.expect(rejects(numericString), "unsymbolic_config_application_id_string_is_rejected");

    for (const char *field : {"clientPrefix", "siblingPrefix", "cousinPrefix", "seedingPrefix", "shardingPrefix"})
    {
      std::string authored = truth;
      replaceOnce(authored, "\"stateful\": {", std::string("\"stateful\": {\n    \"") + field + "\": 2815849278735359,");
      suite.expect(rejects(authored), "authored_stateful_role_prefix_is_rejected");
    }

    std::string credentials = truth;
    replaceOnce(credentials, "\"apiCredentials\": {", "\"apiCredentials\": {\n    \"applicationID\": \"${application:Truth}\",");
    suite.expect(rejects(credentials), "api_credentials_application_id_is_rejected");

    std::string badVersion = truth;
    replaceOnce(badVersion, "\"+1\"", "\"+2\"");
    suite.expect(rejects(badVersion), "version_strings_other_than_plus_one_are_rejected");
  }

  // tls.applicationID names the plan's own application and resolves to the
  // same derived ID; a numeric or foreign name is rejected.
  {
    const std::string truth = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto withTls = [&](const std::string& application, DeploymentPlan& plan) {
      std::string json = truth;
      replaceOnce(json, "\"apiCredentials\": {", "\"tls\": {\"applicationID\": " + application + "},\n  \"apiCredentials\": {");
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    DeploymentPlan named = {}, numeric = {}, foreign = {};
    suite.expect(withTls("\"${application:Truth}\"", named) && named.hasTlsIssuancePolicy &&
                     named.tlsIssuancePolicy.applicationID == MeshRegistry::Truth::applicationID,
                 "tls_application_name_resolves_to_the_derived_application_id");
    suite.expect(!withTls("10", numeric), "numeric_tls_application_id_is_rejected");
    suite.expect(!withTls("\"${application:Hot}\"", foreign), "tls_application_naming_another_application_is_rejected");
  }

  // Application identity: reserve-if-missing by name.
  {
    const std::string base = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto prepareAs = [&](const char *name, const char *version, DeploymentPlan& plan) {
      std::string json = base;
      replaceOnce(json, "${application:Truth}", std::string("${application:") + name + "}");
      replaceOnce(json, "\"+1\"", version);
      String failure = {};
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
      if (!parsed) basics_log("identity prepare %s %s failure: %s\n", name, version, failure.c_str());
      return parsed;
    };

    DeploymentPlan fresh = {};
    suite.expect(prepareAs("PlanIdentityFresh", "\"+1\"", fresh) && brainIdentity.lastCreateIfMissing &&
                     brainIdentity.lastRequestedApplicationID == 0 && fresh.config.applicationID >= 11 &&
                     !MeshRegistry::applicationNameMappings.contains(fresh.config.applicationID) &&
                     brainIdentity.reserved.contains("PlanIdentityFresh"_ctv),
                 "unreserved_application_name_is_reserved_if_missing_at_deploy");
    suite.expect(fresh.apiCredentialPolicy.applicationID == fresh.config.applicationID &&
                     prodigyStatefulServicePrefixesDerived(fresh.stateful, fresh.config.applicationID),
                 "reserved_application_id_drives_credentials_and_prefixes");
    DeploymentPlan freshAgain = {};
    suite.expect(prepareAs("PlanIdentityFresh", "\"+1\"", freshAgain) &&
                     freshAgain.config.applicationID == fresh.config.applicationID,
                 "reserved_application_name_resolves_to_the_same_id");

    // A battery pre-reserves name -> ID; the plan's name resolves to it.
    brainIdentity.reserved.insert_or_assign("profileSnapshotRenderer"_ctv, uint16_t(17));
    DeploymentPlan renderer = {};
    suite.expect(prepareAs("profileSnapshotRenderer", "\"+1\"", renderer) && renderer.config.applicationID == 17,
                 "pre_reserved_application_name_resolves_to_its_reserved_id");
    DeploymentPlan pulse = {};
    suite.expect(prepareAs("Pulse", "\"+1\"", pulse) && pulse.config.applicationID == MeshRegistry::Pulse::applicationID,
                 "mesh_registry_application_name_keeps_its_pre_seeded_id");
  }

  // Sequential versions from Brain's reported current version.
  {
    const std::string base = nametagFixtureWithArchitecture("truth.deployment.plan.v1.json");
    auto prepareVersion = [&](const std::string& version, DeploymentPlan& plan) {
      std::string json = base;
      replaceOnce(json, "\"+1\"", version);
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    brainIdentity.currentVersion.erase(MeshRegistry::Truth::applicationID);
    DeploymentPlan first = {};
    suite.expect(prepareVersion("\"+1\"", first) && first.config.versionID == 1,
                 "plus_one_version_of_a_never_deployed_application_is_1");
    brainIdentity.currentVersion.insert_or_assign(MeshRegistry::Truth::applicationID, uint64_t(7));
    DeploymentPlan next = {};
    suite.expect(prepareVersion("\"+1\"", next) && next.config.versionID == 8,
                 "plus_one_version_is_the_current_version_plus_one");
    DeploymentPlan explicitNext = {};
    suite.expect(prepareVersion("9", explicitNext) && explicitNext.config.versionID == 9,
                 "explicit_version_above_current_is_accepted");
    DeploymentPlan same = {}, lower = {};
    suite.expect(!prepareVersion("7", same), "explicit_version_equal_to_current_is_rejected");
    suite.expect(!prepareVersion("3", lower), "explicit_version_below_current_is_rejected");

    // A task replays its current version through Brain's fingerprinted record.
    MothershipDeploymentPlanVersionRequest replay = {};
    replay.explicitVersionID = 7;
    uint64_t resolved = 0;
    suite.expect(mothershipResolveDeploymentPlanVersionID(replay, ApplicationType::task, 7, resolved) && resolved == 7 &&
                     !mothershipResolveDeploymentPlanVersionID(replay, ApplicationType::stateless, 7, resolved),
                 "only_a_task_may_resubmit_its_current_version");
    brainIdentity.currentVersion.erase(MeshRegistry::Truth::applicationID);
  }

  ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(directory);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
