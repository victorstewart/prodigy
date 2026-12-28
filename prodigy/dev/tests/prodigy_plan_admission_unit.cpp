// Exercise deployment selectors and role resolution independently of any
// application. A selected mesh preset can add its own plan fixtures below.
#include <services/debug.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>
#include <string_view>

#include <sys/socket.h>
#include <sys/un.h>
#include <dirent.h>
#include <algorithm>
#include <unistd.h>

#define PRODIGY_MOTHERSHIP_TEST_ACCESS 1
#define main mothership_main_disabled
#include <prodigy/mothership/mothership.cpp>
#include <prodigy/dev/tests/container_store_test_root.h>
#undef main
#include <prodigy/deployment.plan.admission.h>
#include <prodigy/dev/tests/test_scratch.h>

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
// with MeshRegistry's pre-seeded names) and reserveDeploymentVersionID, which
// answers with whatever version the test sets and records each request.
struct FakeBrainIdentity {
  bytell_hash_map<String, uint16_t> reserved = MeshRegistry::applicationIDMappings;
  uint64_t nextVersionID = 1;
  bool versionCreated = true;
  String versionFailure;
  uint32_t versionRequests = 0;
  DeploymentVersionReserveRequest lastVersionRequest;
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
    mothership.unitTestReserveDeploymentVersionID = [this](DeploymentVersionReserveRequest& request,
                                                           DeploymentVersionReserveResponse& response) {
      versionRequests += 1;
      lastVersionRequest = request;
      response = {};
      response.applicationID = request.applicationID;
      if (versionFailure.size() > 0)
      {
        response.failure.assign(versionFailure);
        return true;
      }
      response.success = true;
      response.versionID = nextVersionID;
      response.created = versionCreated;
      return true;
    };
  }
};

static void replaceOnce(std::string& json, const std::string& from, const std::string& to)
{
  const size_t at = json.find(from);
  if (at != std::string::npos) json.replace(at, from.size(), to);
}

static bool failureContains(const String& failure, const char *text)
{
  return std::string_view(reinterpret_cast<const char *>(failure.data()), failure.size()).find(text) != std::string_view::npos;
}

// A stateless plan that subscribes to the given service references.
static std::string roleReferencePlan(const char *name, std::initializer_list<const char *> references)
{
  std::string subscriptions;
  for (const char *reference : references)
  {
    if (!subscriptions.empty()) subscriptions += ",";
    subscriptions += std::string("{\"service\": \"") + reference +
        "\", \"startAt\": \"ContainerState::scheduled\", \"stopAt\": \"ContainerState::destroying\", "
        "\"nature\": \"SubscriptionNature::any\"}";
  }
  return std::string(R"({
  "name": ")") + name + R"(",
  "config": {
    "type": "ApplicationType::stateless",
    "architecture": "x86_64",
    "filesystemMB": 64,
    "storageMB": 64,
    "memoryMB": 256,
    "nLogicalCores": 1,
    "msTilHealthy": 10000,
    "sTilHealthcheck": 15,
    "sTilKillable": 30
  },
  "apiCredentials": {"requiredCredentialNames": []},
  "minimumSubscriberCapacity": 1024,
  "isStateful": false,
  "stateless": {"nBase": 1, "maxPerRackRatio": 1.0, "maxPerMachineRatio": 1.0, "moveableDuringCompaction": true},
  "subscriptions": [)" + subscriptions + R"(],
  "advertisements": [],
  "moveConstructively": true,
  "requiresDatacenterUniqueTag": false
})";
}

// ${service:App/<role>[.groupN]} resolves to App's role service with no
// deployment check and no reserved service row; any other name is refused.
static void testServiceReferenceRoles(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity)
{
  struct RoleName { const char *name; uint8_t role; };
  const RoleName roles[] = {{"clients", 1}, {"siblings", 2}, {"cousins", 3}, {"seeding", 4}, {"sharding", 5}};
  bool helperResolves = true;
  for (const RoleName& role : roles)
  {
    for (const uint16_t applicationID : {uint16_t(7), uint16_t(4'321), uint16_t(UINT16_MAX)})
    {
      uint64_t service = 0;
      String failure = {};
      helperResolves = helperResolves && mothershipResolveRoleService(String(role.name), false, 0, applicationID, service, failure) &&
          service == MeshServices::generateStatefulService(applicationID, role.role) && failure.empty();
      uint64_t shard = 0;
      helperResolves = helperResolves && mothershipResolveRoleService(String(role.name), true, 3, applicationID, shard, failure) &&
          shard == MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(applicationID, role.role), 3) &&
          MeshServices::isShard(shard) && (shard & 0x3ffu) == 4u;
    }
  }
  suite.expect(helperResolves, "service_reference_every_role_and_group_resolves_to_the_role_service");

  bool namesRejected = true;
  for (const char *name : {"server", "http", "resolver", "Clients", "client", "topologyBridge", "clients "})
  {
    uint64_t service = 0xfeed;
    String failure = {};
    namesRejected = namesRejected && !mothershipResolveRoleService(String(name), false, 0, 7, service, failure) &&
        service == 0xfeed && failureContains(failure, "is not a role");
  }
  {
    uint64_t service = 0xfeed;
    String failure = {};
    namesRejected = namesRejected && !mothershipResolveRoleService("clients"_ctv, false, 0, 0, service, failure) &&
        service == 0xfeed && failureContains(failure, "not reserved");
  }
  suite.expect(namesRejected, "service_reference_non_role_names_are_rejected_with_their_reason");

  // Every ${service:...} form the checked-in plans, scripts and SDK examples
  // use is App/clients. It resolves to App's clients role service.
  bool inUseForms = true;
  for (const char *form : {"${service:CMeshPingPongAdvertiser/clients}", "${service:CppMeshPingPongAdvertiser/clients}",
                           "${service:ExampleName/clients}", "${service:GoMeshPingPongAdvertiser/clients}",
                           "${service:HelloProdigy/clients}", "${service:HarnessApp.40/clients}",
                           "${service:PythonMeshPingPongAdvertiser/clients}", "${service:RustMeshPingPongAdvertiser/clients}",
                           "${service:TypeScriptMeshPingPongAdvertiser/clients}", "${svc:ExampleName/clients.group2}"})
  {
    String applicationName = {}, serviceName = {}, failure = {};
    bool hasGroup = false;
    uint32_t group = 0;
    uint64_t service = 0;
    inUseForms = inUseForms && parseServiceReferenceSymbol(String(form), applicationName, serviceName, hasGroup, group) &&
        mothershipResolveRoleService(serviceName, hasGroup, group, 1'234, service, failure) &&
        service == (hasGroup ? MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(1'234, 1), group)
                             : MeshServices::generateStatefulService(1'234, 1)) &&
        service == (hasGroup ? ((uint64_t(1'234) << 48) | (uint64_t(1) << 40) | (group + 1)) : ((uint64_t(1'234) << 48) | (uint64_t(1) << 40) | 0x3ffu));
  }
  suite.expect(inUseForms, "service_reference_in_use_clients_forms_resolve_to_the_clients_role_service");

  // A role names the same number an application manifest gives that role.
  // The neutral fixture manifest is expanded here with local macros, so the
  // unit itself compiles no application into MeshRegistry.
  bool registryAgrees = true;
  uint32_t registryRoles = 0;
  {
    uint16_t manifestApplicationID = 0;
    auto agree = [&](const char *roleName, uint64_t expected) {
      uint64_t service = 0;
      String failure = {};
      registryAgrees = registryAgrees && mothershipResolveRoleService(String(roleName), false, 0, manifestApplicationID, service, failure) &&
          service == expected;
      registryRoles += 1;
    };
#define PRODIGY_MESH_APPLICATION(app, id) manifestApplicationID = (id);
#define PRODIGY_MESH_ROLE(app, role) agree(#role, MeshServices::generateStatefulService(manifestApplicationID, MeshStatefulRole::role));
#include <prodigy/dev/tests/fixtures/mesh.presets.fixture.inc>
#undef PRODIGY_MESH_ROLE
#undef PRODIGY_MESH_APPLICATION
  }
  suite.expect(registryAgrees && registryRoles > 0, "service_reference_roles_match_the_manifest_role_values");

  // Through the deploy parser: roles of a stateful and of a stateless
  // reserved application, a group, and a never-reserved application, which
  // is reserved at deploy. Every referenced application other than the plan's
  // own is checked for a deployment.
  brainIdentity.reserved.insert_or_assign("RoleStore"_ctv, uint16_t(40'001));
  brainIdentity.reserved.insert_or_assign("RolePeer"_ctv, uint16_t(40'002));
  Vector<uint16_t> reportRequests = {};
  mothership.unitTestPullApplicationReport = [&](uint16_t applicationID, ApplicationStatusReport& report) {
    reportRequests.push_back(applicationID);
    report = {};
    report.applicationID = applicationID;
    if (applicationID == 40'001 || applicationID == 40'002)
    {
      DeploymentStatusReport& deployment = report.deploymentReports.emplace_back();
      deployment.versionID = 1;
      deployment.deploymentID = (uint64_t(applicationID) << 48) | 1;
      deployment.state = DeploymentState::running;
      deployment.isStateful = applicationID == 40'001;
    }
    return true;
  };
  for (const RoleName& role : roles)
  {
    const std::string storeReference = std::string("${service:RoleStore/") + role.name + "}";
    const std::string peerReference = std::string("${service:RolePeer/") + role.name + "}";
    const std::string groupReference = std::string("${service:RoleStore/") + role.name + ".group2}";
    DeploymentPlan plan = {};
    String failure = {};
    reportRequests.clear();
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local",
        roleReferencePlan("RoleClient", {storeReference.c_str(), peerReference.c_str(), groupReference.c_str()}).c_str(), plan, failure);
    suite.expect(parsed && plan.subscriptions.size() == 3 &&
                     plan.subscriptions[0].service == MeshServices::generateStatefulService(40'001, role.role) &&
                     plan.subscriptions[1].service == MeshServices::generateStatefulService(40'002, role.role) &&
                     plan.subscriptions[2].service ==
                         MeshServices::constrainPrefixToGroup(MeshServices::generateStatefulService(40'001, role.role), 2) &&
                     reportRequests.size() == 2,
                 "deploy_resolves_each_role_of_a_stateful_and_a_stateless_application_without_a_service_row");
    if (!parsed) basics_log("role plan %s: %s\n", role.name, failure.c_str());
  }

  {
    DeploymentPlan plan = {};
    String failure = {};
    reportRequests.clear();
    brainIdentity.reserved.erase("RoleLater"_ctv);
    const uint32_t requestsBefore = brainIdentity.reserveRequests;
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local",
        roleReferencePlan("RoleClient", {"${service:RoleLater/clients}", "${service:RoleClient/clients}"}).c_str(), plan, failure);
    const auto later = brainIdentity.reserved.find("RoleLater"_ctv);
    suite.expect(parsed && later != brainIdentity.reserved.end() && brainIdentity.lastCreateIfMissing &&
                     brainIdentity.reserveRequests == requestsBefore + 3 &&
                     plan.subscriptions[0].service == MeshServices::generateStatefulService(later->second, 1) &&
                     plan.subscriptions[1].service == MeshServices::generateStatefulService(plan.config.applicationID, 1) &&
                     reportRequests.size() == 1 && reportRequests[0] == later->second,
                 "deploy_reserves_a_referenced_application_that_is_not_reserved_and_checks_it_for_a_deployment");
    // The warning names the referenced application and the plan.
    {
      const char *tmp = std::getenv("TMPDIR");
      std::string pattern = std::string(tmp && *tmp ? tmp : "/tmp") + "/prodigy-reserve-warning-XXXXXX";
      std::vector<char> name(pattern.begin(), pattern.end());
      name.push_back('\0');
      const int capture = ::mkstemp(name.data());
      std::fflush(stderr);
      const int saved = ::dup(STDERR_FILENO);
      ::dup2(capture, STDERR_FILENO);
      DeploymentPlan again = {};
      String againFailure = {};
      const bool reparsed = mothership.unitTestPrepareDeploymentPlan("local",
          roleReferencePlan("RoleClient", {"${service:RoleLater/clients}"}).c_str(), again, againFailure);
      std::fflush(stderr);
      ::dup2(saved, STDERR_FILENO);
      ::close(saved);
      std::string captured(size_t(::lseek(capture, 0, SEEK_END)), '\0');
      (void)::pread(capture, captured.data(), captured.size(), 0);
      ::close(capture);
      ::unlink(name.data());
      suite.expect(reparsed && captured.find("warning: application RoleLater referenced by RoleClient has no deployment") !=
                                   std::string::npos,
                   "deploy_warns_by_name_about_a_referenced_application_with_no_deployment");
    }
    ApplicationStatusReport empty = {}, failedOnly = {}, live = {};
    failedOnly.deploymentReports.emplace_back().state = DeploymentState::failed;
    live.deploymentReports.emplace_back().state = DeploymentState::deploying;
    suite.expect(!mothershipApplicationReportHasDeployment(empty) && !mothershipApplicationReportHasDeployment(failedOnly) &&
                     mothershipApplicationReportHasDeployment(live),
                 "a_referenced_application_without_a_live_deployment_is_warned_about");
  }

  {
    // Plan A may subscribe to B's role but never advertise it: B's
    // subscribers would be paired with A's containers.
    auto advertising = [&](const char *reference) {
      std::string json = roleReferencePlan("RoleClient", {});
      replaceOnce(json, "\"advertisements\": [],",
                  std::string("\"advertisements\": [{\"service\": \"") + reference +
                      "\", \"startAt\": \"ContainerState::scheduled\", \"stopAt\": \"ContainerState::destroying\", \"port\": 7000}],");
      DeploymentPlan plan = {};
      String failure = {};
      return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    };
    brainIdentity.reserved.erase("RoleForeign"_ctv);
    const uint32_t requestsBefore = brainIdentity.reserveRequests;
    const bool foreignRefused = !advertising("${service:RoleForeign/clients}");
    suite.expect(foreignRefused && brainIdentity.reserved.find("RoleForeign"_ctv) == brainIdentity.reserved.end() &&
                     brainIdentity.reserveRequests == requestsBefore + 1,
                 "deploy_refuses_advertising_another_applications_role_before_reserving_it");
    suite.expect(advertising("${service:RoleClient/clients}") && !advertising("${service:RoleStore/clients}"),
                 "deploy_refuses_a_plan_advertising_another_applications_role");
    DeploymentPlan foreign = {};
    foreign.config.applicationID = 40'003;
    foreign.advertisements.emplace_back().service = MeshServices::generateStatefulService(40'001, 1);
    String failure = {};
    const bool ownRefused = !prodigyValidatePlanAdvertisesOwnApplication(foreign, failure);
    foreign.advertisements[0].service = MeshServices::generateStatefulService(40'003, 1);
    suite.expect(ownRefused && prodigyValidatePlanAdvertisesOwnApplication(foreign, failure),
                 "brain_admission_refuses_an_advertisement_of_another_application");
  }

  {
    // A lookup answered for another application must not bind the reference
    // to that application's ID.
    auto honest = mothership.unitTestReserveApplicationID;
    mothership.unitTestReserveApplicationID = [&](ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& response) {
      const bool exchanged = honest(request, response);
      if (request.applicationName.equals("RoleMisanswered"_ctv)) response.applicationName.assign("RoleStore"_ctv);
      return exchanged;
    };
    DeploymentPlan plan = {};
    String failure = {};
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local",
        roleReferencePlan("RoleClient", {"${service:RoleMisanswered/clients}"}).c_str(), plan, failure);
    mothership.unitTestReserveApplicationID = honest;
    suite.expect(!parsed, "deploy_refuses_a_service_reference_lookup_answered_for_another_application");
  }

  {
    auto refused = [&](std::initializer_list<const char *> references) {
      DeploymentPlan plan = {};
      String failure = {};
      const uint32_t requestsBefore = brainIdentity.reserveRequests;
      const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", roleReferencePlan("RoleRefused", references).c_str(), plan, failure);
      return !parsed && brainIdentity.reserveRequests == requestsBefore &&
          brainIdentity.reserved.find("RoleRefused"_ctv) == brainIdentity.reserved.end();
    };
    suite.expect(refused({"${service:RoleStore/server}"}) && refused({"${service:RoleStore/http}"}) &&
                     refused({"${service:RoleStore/clients.group99999}"}) && refused({"${service:RoleStore}"}) &&
                     refused({"${service:bad name/clients}"}) && refused({"${application:RoleStore}"}),
                 "deploy_refuses_a_non_role_service_reference_before_reserving_anything");
    // A plan Mothership refuses for another reason reserves no referenced name.
    std::string unnamed = roleReferencePlan("RoleRefused", {"${service:RoleNeverReserved/clients}"});
    replaceOnce(unnamed, "\"apiCredentials\": {\"requiredCredentialNames\": []},", "");
    const uint32_t requestsBefore = brainIdentity.reserveRequests;
    DeploymentPlan plan = {};
    String failure = {};
    suite.expect(!mothership.unitTestPrepareDeploymentPlan("local", unnamed.c_str(), plan, failure) &&
                     brainIdentity.reserveRequests == requestsBefore &&
                     brainIdentity.reserved.find("RoleNeverReserved"_ctv) == brainIdentity.reserved.end(),
                 "a_refused_plan_reserves_no_referenced_application");
  }

  {
    // A comparison looks names up and leaves no trace, even of a name that
    // nobody has reserved yet.
    auto compared = [&](const char *name, std::initializer_list<const char *> references, DeploymentPlan& plan, String& failure) {
      return mothership.unitTestPrepareDeploymentPlan("local", roleReferencePlan(name, references).c_str(), plan, failure, false);
    };
    const auto reservedBefore = brainIdentity.reserved.size();
    const uint32_t versionsBefore = brainIdentity.versionRequests;
    DeploymentPlan plan = {};
    String unknownPlan = {}, unknownReference = {}, failure = {};
    const bool refused = !compared("RoleUnseen", {}, plan, unknownPlan) &&
        !compared("RoleClient", {"${service:RoleUnseenPeer/clients}"}, plan, unknownReference);
    suite.expect(refused && failureContains(unknownPlan, "RoleUnseen is not reserved on this cluster yet") &&
                     failureContains(unknownReference, "RoleUnseenPeer is not reserved on this cluster yet"),
                 "compare_names_an_application_that_is_not_reserved_yet");
    const bool resolved = compared("RoleClient", {"${service:RoleStore/clients}"}, plan, failure);
    suite.expect(resolved && plan.config.applicationID == brainIdentity.reserved.find("RoleClient"_ctv)->second &&
                     plan.config.versionID == 0 && plan.subscriptions.size() == 1 &&
                     plan.subscriptions[0].service == MeshServices::generateStatefulService(brainIdentity.reserved.find("RoleStore"_ctv)->second, 1),
                 "compare_resolves_reserved_names");
    suite.expect(!brainIdentity.lastCreateIfMissing && brainIdentity.reserved.size() == reservedBefore &&
                     brainIdentity.versionRequests == versionsBefore,
                 "compare_reserves_nothing");
  }

  mothership.unitTestPullApplicationReport = nullptr;
}

// The pre-82 layout for a plan without panels, independent of the current
// serializer. Its digest is the release identity before the new lists.
struct LegacyPlanWithoutPanels {
  DeploymentPlan plan;
};

template <typename S>
static void serialize(S&& serializer, LegacyPlanWithoutPanels& legacy)
{
  auto& plan = legacy.plan;
  serializer.object(plan.config);
  serializer.value4b(plan.minimumSubscriberCapacity);
  serializer.object(plan.horizontalScalers);
  serializer.object(plan.verticalScalers);

  serializer.value1b(plan.isStateful);
  serializer.object(plan.stateful);
  serializer.object(plan.stateless);

  serializer.value4b(plan.canaryCount);
  serializer.value4b(plan.canariesMustLiveForMinutes);

  serializer.object(plan.wormholes);
  serializer.object(plan.publicTLS);

  serializer.object(plan.whiteholes);
  serializer.value1b(plan.networkAccess);
  serializer.value1b(plan.useHostNetworkNamespace);

  serializer.object(plan.subscriptions);
  serializer.object(plan.advertisements);

  serializer.value1b(plan.moveConstructively);
  serializer.value1b(plan.requiresDatacenterUniqueTag);

  serializer.value1b(plan.hasTlsIssuancePolicy);
  serializer.object(plan.tlsIssuancePolicy);
  serializer.value1b(plan.hasApiCredentialPolicy);
  serializer.object(plan.apiCredentialPolicy);
  serializer.object(plan.verticalFloor);
}

// The two branches appended separate sections to the same body. Use their
// layouts independently of serialize(DeploymentPlan), with no panels or
// wormholes. The fleet section still carries its key-chain presence byte.
struct StoredPlanSections {
  LegacyPlanWithoutPanels body;
};

template <typename S>
static void serialize(S&& serializer, StoredPlanSections& stored)
{
  auto& plan = stored.body.plan;
  if constexpr (ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
    plan.networkAccess = ContainerNetworkAccess(uint8_t(plan.networkAccess) |
        (plan.fleet.absent() ? 0 : 0x40) | (plan.machineTypes.empty() ? 0 : 0x20));
  serializer.object(stored.body);
  const uint8_t flags = uint8_t(plan.networkAccess);
  plan.networkAccess = ContainerNetworkAccess(flags & ~0x60);
  if (flags & 0x40)
  {
    serializer.object(plan.fleet);
    bool chains = false;
    serializer.value1b(chains);
  }
  if (flags & 0x20)
  {
    auto name = [](auto& nested, String& slug) { nested.text1b(slug, prodigyMachineBudgetSchemaMaximumBytes); };
    serializer.container(plan.machineTypes.allowed, MachineTypePolicy::maximumNames, name);
    serializer.container(plan.machineTypes.preferred, MachineTypePolicy::maximumNames, name);
  }
}

static void testStoredPlanSections(TestSuite& suite)
{
  DeploymentPlan combined = {};
  combined.networkAccess = ContainerNetworkAccess::declaredOnly;
  combined.fleet.scope = DeploymentFleetScope::named;
  combined.fleet.tags.push_back(3);
  // The reader reuses these strings. Give it writable storage.
  combined.machineTypes.allowed.emplace_back().assign("type-a"_ctv);
  combined.machineTypes.allowed.emplace_back().assign("type-b"_ctv);
  combined.machineTypes.preferred.emplace_back().assign("type-a"_ctv);
  auto compatible = [&](DeploymentPlan plan) {
    StoredPlanSections reference{{plan}}, decoded = {};
    DeploymentPlan restored = combined; // Reading either old layout must clear the other section.
    String expected, wire, expectedDigest, digest;
    auto matches = [&](const DeploymentPlan& actual) {
      return actual.networkAccess == plan.networkAccess && actual.fleet == plan.fleet && actual.machineTypes == plan.machineTypes;
    };
    return BitseryEngine::serialize(expected, reference) && BitseryEngine::deserializeSafe(expected, restored) && matches(restored) &&
           BitseryEngine::serialize(wire, plan) && wire.equals(expected) &&
           BitseryEngine::deserializeSafe(wire, decoded) && matches(decoded.body.plan) &&
           prodigyComputeSHA256Hex(expected, expectedDigest) && mothershipDeploymentPlanReleaseSHA256(plan, digest) && digest.equals(expectedDigest);
  };
  DeploymentPlan fleet = combined, placement = combined;
  fleet.machineTypes = {};
  placement.fleet = {};
  suite.expect(compatible(fleet), "fleet_only_plan_keeps_its_bytes_in_both_directions");
  suite.expect(compatible(placement), "machine_types_only_plan_keeps_its_bytes_in_both_directions");
  suite.expect(compatible(combined), "stored_fleet_section_precedes_machine_types");
}

static void testMachineTypes(TestSuite& suite, Mothership& mothership)
{
  auto parse = [&](const std::string& policy, DeploymentPlan& plan) {
    std::string json = roleReferencePlan("PlacementClient", {});
    if (!policy.empty()) json.insert(1, R"("machineTypes":)" + policy + ",");
    String failure;
    return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
  };

  DeploymentPlan plain = {}, empty = {}, selected = {};
  suite.expect(parse("", plain) && parse(R"({"allowed":[],"preferred":[]})", empty) && empty.machineTypes.empty(),
               "machine_types_absent_and_empty_are_valid");
  LegacyPlanWithoutPanels legacy{plain};
  String before, after, noLists;
  suite.expect(BitseryEngine::serialize(before, legacy) && BitseryEngine::serialize(after, plain) &&
                   BitseryEngine::serialize(noLists, empty) && before.equals(after) && before.equals(noLists),
               "machine_types_absent_preserves_pre_82_wire_bytes");
  // A release excludes the version and artifact identity even on a pre-82 writer.
  legacy.plan.config.versionID = 0;
  legacy.plan.config.containerBlobSHA256.clear();
  legacy.plan.config.containerBlobBytes = 0;
  String release, beforeDigest, afterDigest, emptyDigest;
  suite.expect(BitseryEngine::serialize(release, legacy) && prodigyComputeSHA256Hex(release, beforeDigest) &&
                   mothershipDeploymentPlanReleaseSHA256(plain, afterDigest) && beforeDigest.equals(afterDigest) &&
                   mothershipDeploymentPlanReleaseSHA256(empty, emptyDigest) && beforeDigest.equals(emptyDigest),
               "machine_types_absent_preserves_pre_82_bytes_and_digest");

  const String a("type-a"_ctv), b("type-b"_ctv), missing = {};
  suite.expect(parse(R"({"allowed":[],"preferred":["type-a"]})", selected) && selected.machineTypes.allows(missing) &&
                   selected.machineTypes.allows(b) && selected.machineTypes.preference(a) == 0,
               "machine_types_empty_allowed_permits_every_machine");
  suite.expect(parse(R"({"preferred":["type-b","type-a"],"allowed":["type-a","type-b"]})", selected) &&
                   selected.machineTypes.allows(a) && !selected.machineTypes.allows(missing) &&
                   selected.machineTypes.preference(b) == 0 && selected.machineTypes.preference(a) == 1 &&
                   selected.machineTypes.preference(missing) == SIZE_MAX,
               "machine_types_preserve_order_and_exclude_untyped_machines");
  String wire, digest;
  DeploymentPlan restored = {};
  suite.expect(BitseryEngine::serialize(wire, selected) && BitseryEngine::deserializeSafe(wire, restored) &&
                   restored.machineTypes == selected.machineTypes && !BitseryEngine::deserializeSafe(wire, legacy) &&
                   mothershipDeploymentPlanReleaseSHA256(selected, digest) && !beforeDigest.equals(digest),
               "machine_types_change_the_digest_and_require_a_new_reader");
  auto& panel = selected.panels.emplace_back();
  panel.title.assign("Usage"_ctv);
  panel.path.assign("/usage/"_ctv);
  selected.networkAccess = ContainerNetworkAccess::declaredOnly;
  suite.expect(BitseryEngine::serialize(wire, selected) && BitseryEngine::deserializeSafe(wire, restored) &&
                   restored.machineTypes == selected.machineTypes && restored.panels.size() == 1 &&
                   restored.networkAccess == ContainerNetworkAccess::declaredOnly &&
                   BitseryEngine::deserializeSafe(before, restored) && restored.machineTypes.empty(),
               "machine_types_coexist_with_panels_and_clear_on_legacy_read");

  for (const char *invalid : {
           "null", "[]", R"({"extra":[]})", R"({},"machineTypes":{})",
           R"({"allowed":[],"allowed":[]})", R"({"preferred":[],"preferred":[]})",
           R"({"allowed":"a"})", R"({"preferred":[1]})", R"({"allowed":[""]})",
           R"({"allowed":["a","a"]})", R"({"preferred":["a","a"]})",
           R"({"allowed":["a"],"preferred":["b"]})"})
    suite.expect(!parse(invalid, selected), "machine_types_reject_invalid_object_or_lists");

  std::string names;
  for (unsigned index = 0; index < 16; ++index)
    names += std::string(index ? ",\"" : "\"") + std::to_string(index) + "\"";
  for (const char *list : {"allowed", "preferred"})
  {
    const std::string start = std::string("{\"") + list + "\":[";
    suite.expect(parse(start + names + "]}", selected) && !parse(start + names + ",\"16\"]}", selected) &&
                     !parse(start + "\"" + std::string(257, 'a') + "\"]}", selected),
                 "machine_types_bound_each_list_and_name");
  }
  plain.machineTypes.allowed.push_back(a);
  plain.machineTypes.preferred.push_back(b);
  String failure;
  suite.expect(!prodigyValidateDeploymentPlanAdmission(plain, failure) && failureContains(failure, "machineTypes") &&
                   BitseryEngine::serialize(wire, plain) && !BitseryEngine::deserializeSafe(wire, restored),
               "machine_types_refuse_invalid_policy_on_admission_and_wire");
}

// A plan missing a field it cannot run without, or carrying a number its field
// cannot hold, is refused rather than deployed as zero or a wrapped value.
static void testPlanFieldsAreCompleteAndInRange(TestSuite& suite, Mothership& mothership)
{
  auto parses = [&](const std::string& from, const std::string& to, DeploymentPlan *parsedPlan = nullptr) {
    std::string json = roleReferencePlan("FieldClient", {});
    if (!from.empty()) replaceOnce(json, from, to);
    DeploymentPlan plan = {};
    String failure = {};
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure);
    if (parsedPlan) *parsedPlan = plan;
    return parsed;
  };
  suite.expect(parses("", ""), "plan_fields_complete_plan_is_accepted");
  suite.expect(!parses("\"memoryMB\": 256,", "") && !parses("\"msTilHealthy\": 10000,", "") && !parses("\"nBase\": 1, ", ""),
               "plan_fields_missing_required_field_is_refused");

  const std::string capacity = "\"minimumSubscriberCapacity\": 1024";
  DeploymentPlan widest = {};
  suite.expect(parses(capacity, "\"minimumSubscriberCapacity\": 4294967295", &widest) && widest.minimumSubscriberCapacity == UINT32_MAX &&
                   !parses(capacity, "\"minimumSubscriberCapacity\": 4294968320") &&
                   !parses("\"nBase\": 1", "\"nBase\": 4294967297") &&
                   !parses("\"moveConstructively\": true", "\"moveConstructively\": true, \"canaryCount\": 4294967297") &&
                   !parses("\"moveConstructively\": true",
                           "\"moveConstructively\": true, \"canariesMustLiveForMinutes\": 4294967297"),
               "plan_fields_number_wider_than_its_field_is_refused");

  // A canary needs its soak time wherever the two keys stand.
  const std::string base = "\"nBase\": 1", stateless = "\"stateless\": {", tail = "\"moveConstructively\": true";
  bool canariesAccepted = true;
  for (const auto& [from, to] : {std::pair<std::string, std::string> {stateless, "\"canaryCount\": 1, \"canariesMustLiveForMinutes\": 5, " + stateless},
                                 {stateless, "\"canaryCount\": 1, " + stateless + "\"canariesMustLiveForMinutes\": 5, "},
                                 {tail, tail + ", \"canariesMustLiveForMinutes\": 5, \"canaryCount\": 1"},
                                 {base, base + ", \"canariesMustLiveForMinutes\": 5, \"canaryCount\": 1"}})
  {
    DeploymentPlan canary = {};
    canariesAccepted = canariesAccepted && parses(from, to, &canary) && canary.canaryCount == 1 && canary.canariesMustLiveForMinutes == 5;
  }
  std::string split = roleReferencePlan("FieldClient", {});
  replaceOnce(split, base, base + ", \"canaryCount\": 1");
  replaceOnce(split, tail, tail + ", \"canariesMustLiveForMinutes\": 5");
  DeploymentPlan canary = {};
  String canaryFailure = {};
  suite.expect(canariesAccepted && mothership.unitTestPrepareDeploymentPlan("local", split.c_str(), canary, canaryFailure) &&
                   canary.canaryCount == 1 && canary.canariesMustLiveForMinutes == 5,
               "plan_fields_canary_soak_time_is_accepted_in_any_order");
  suite.expect(!parses(base, base + ", \"canaryCount\": 1") && !parses(tail, tail + ", \"canaryCount\": 1") &&
                   !parses(tail, tail + ", \"canaryCount\": 1, \"canariesMustLiveForMinutes\": 0"),
               "plan_fields_canary_without_soak_time_is_refused");

  bool portsChecked = true;
  simdjson::dom::parser parser;
  for (const auto& [text, valid] : {std::pair<const char *, bool> {"1", true}, {"65535", true}, {"0", false}, {"65536", false},
                                    {"65616", false}, {"-1", false}, {"\"80\"", false}})
  {
    simdjson::dom::element value;
    uint16_t port = 7;
    portsChecked = portsChecked && parser.parse(std::string(text)).get(value) == simdjson::SUCCESS &&
        mothershipParseJSONPort(value, port) == valid && (valid ? port > 0 : port == 0);
  }
  suite.expect(portsChecked, "plan_fields_port_accepts_exactly_1_to_65535");

  const std::string advertisement = "{\"service\": \"${service:FieldClient/clients}\", \"startAt\": \"ContainerState::scheduled\", "
                                    "\"stopAt\": \"ContainerState::destroying\", \"port\": ";
  suite.expect(parses("\"advertisements\": []", "\"advertisements\": [" + advertisement + "7000}]") &&
                   !parses("\"advertisements\": []", "\"advertisements\": [" + advertisement + "7000}, " + advertisement + "7001}]"),
               "plan_fields_repeated_advertisement_of_one_service_is_refused");

  // Two wormholes that ask for the same public certificate name.
  auto wormhole = [](const char *name, const char *address, const char *containerPort, const char *identityName) {
    return std::string("{\"name\": \"") + name + "\", \"source\": \"registeredRoutablePrefix\", " +
        "\"routablePrefixUUID\": \"00000000000000000000000000dd4401\", \"externalAddress\": \"" + address +
        "\", \"externalPort\": 443, \"containerPort\": " + containerPort + ", \"layer4\": \"TCP\", " +
        "\"dns\": {\"provider\": \"cloudflare\", \"credentialName\": \"prod-dns\", \"zone\": \"example.com\", \"name\": \"" + name +
        ".example.com\", \"ttl\": 300}, " +
        "\"publicTLS\": {\"enabled\": true, \"identityName\": \"" + identityName + "\"}}";
  };
  auto parsesWormholes = [&](const char *secondIdentityName, String& reason) {
    std::string json = roleReferencePlan("FieldClient", {});
    replaceOnce(json, "\"advertisements\": []",
                "\"advertisements\": [], \"wormholes\": [" + wormhole("api", "203.0.113.10", "8443", "api-public") + ", " +
                    wormhole("api2", "203.0.113.11", "9443", secondIdentityName) + "]");
    DeploymentPlan parsedPlan = {};
    return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), parsedPlan, reason);
  };
  String reason = {};
  suite.expect(parsesWormholes("api2-public", reason), "plan_fields_public_tls_names_of_their_own_are_accepted");
  suite.expect(!parsesWormholes("api-public", reason) &&
                   reason.equals("publicTLS.identityName api-public is used by wormholes api and api2; each needs its own"_ctv),
               "plan_fields_repeated_public_tls_name_is_refused_with_both_wormholes");

  for (const auto& [spelling, protocol] : {std::pair<const char *, int> {"\"TCP\"", IPPROTO_TCP}, {"\"tcp\"", IPPROTO_TCP}, {"\"UDP\"", IPPROTO_UDP}, {"\"udp\"", IPPROTO_UDP},
                                           {"\"Tcp\"", 0}, {"\"sctp\"", 0}, {"\"\"", 0}, {"6", 0}, {"null", 0}})
  {
    std::string json = roleReferencePlan("FieldClient", {});
    replaceOnce(json, "\"advertisements\": []",
                std::string("\"advertisements\": [], \"wormholes\": [{\"name\": \"api\", \"source\": \"registeredRoutablePrefix\", ") +
                    "\"routablePrefixUUID\": \"00000000000000000000000000dd4401\", \"externalAddress\": \"203.0.113.10\", " +
                    "\"externalPort\": 443, \"containerPort\": 8443, \"layer4\": " + spelling + "}]");
    DeploymentPlan parsedPlan = {};
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), parsedPlan, reason);
    suite.expect(parsed == (protocol != 0) && (parsed == false || (parsedPlan.wormholes.size() == 1 && parsedPlan.wormholes[0].layer4 == protocol)),
                 (std::string("plan_fields_wormhole_layer4_") + spelling).c_str());
  }

  // The mode that a vault request is sent with.
  auto vaultMode = [](uint8_t mode, bool schemeNamed, bool dropOldAuthority, uint32_t importFields) -> int {
    TlsVaultFactoryUpsertRequest request = {};
    request.mode = mode;
    String *fields[] = {&request.importRootCertPem, &request.importRootKeyPem, &request.importIntermediateCertPem, &request.importIntermediateKeyPem};
    for (uint32_t index = 0; index < importFields; ++index) fields[index]->assign("pem"_ctv);
    String failure = {};
    const bool resolved = mothershipResolveTlsVaultMode(request, schemeNamed, dropOldAuthority, failure);
    return resolved == failure.empty() ? (resolved ? request.mode : -1) : -2;
  };
  suite.expect(vaultMode(prodigyTlsVaultGenerate, false, false, 0) == prodigyTlsVaultGenerate && vaultMode(prodigyTlsVaultImport, false, false, 0) == prodigyTlsVaultImport &&
                   vaultMode(prodigyTlsVaultRotate, true, false, 0) == prodigyTlsVaultRotate && vaultMode(prodigyTlsVaultRotate, false, false, 0) == -1,
               "tls_vault_mode_without_drop_is_unchanged");
  suite.expect(vaultMode(prodigyTlsVaultRotate, true, true, 0) == prodigyTlsVaultRotateAtOnce && vaultMode(prodigyTlsVaultImport, false, true, 4) == prodigyTlsVaultImportAtOnce,
               "tls_vault_mode_drops_the_old_authority");
  suite.expect(vaultMode(prodigyTlsVaultRotate, false, true, 0) == -1 && vaultMode(prodigyTlsVaultGenerate, true, true, 0) == -1 &&
                   vaultMode(prodigyTlsVaultImport, false, true, 0) == -1 && vaultMode(prodigyTlsVaultImport, false, true, 3) == -1,
               "tls_vault_mode_drop_needs_a_new_authority");

  DeploymentPlan plan = {};
  String failure = {};
  plan.config.memoryMB = 256;
  plan.config.type = ApplicationType::task;
  plan.stateless.nBase = 1;
  suite.expect(prodigyValidateDeploymentPlanRequiredFields(plan, failure), "plan_fields_task_needs_no_health_deadline");
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  plan.config.msTilHealthy = 1000;
  suite.expect(!prodigyValidateDeploymentPlanRequiredFields(plan, failure) && failure.size() > 0,
               "plan_fields_stateful_needs_a_kill_deadline");
  plan.config.sTilKillable = 30;
  suite.expect(prodigyValidateDeploymentPlanRequiredFields(plan, failure), "plan_fields_stateful_needs_no_base_count");
}

// A maximum may not contradict the size the plan itself starts with.
static void testGrowthMaximumAdmission(TestSuite& suite)
{
  String failure = {};
  DeploymentPlan stateless = {};
  stateless.config.type = ApplicationType::stateless;
  stateless.stateless.nBase = 3;
  HorizontalScaler copies = {};
  copies.name.assign("runtime.container.cpu_util_pct"_ctv);
  copies.maxValue = 3;
  stateless.horizontalScalers.push_back(copies);
  suite.expect(prodigyValidateDeploymentPlanMaximums(stateless, failure) && stateless.hasGrowthMaximum(), "growth_maximum_may_equal_the_base");
  copies.maxValue = 8;
  stateless.horizontalScalers.push_back(copies);
  suite.expect(stateless.horizontalMaximum() == 3, "growth_maximum_lowest_rule_wins");
  stateless.stateless.nBase = 4;
  suite.expect(!prodigyValidateDeploymentPlanMaximums(stateless, failure) &&
                   failure.equals("invalid plan: horizontalScalers.maxValue 3 is below stateless.nBase 4"_ctv),
               "growth_maximum_below_the_base_is_refused");
  stateless.horizontalScalers[0].direction = Scaler::Direction::downscale;
  suite.expect(!prodigyValidateDeploymentPlanMaximums(stateless, failure) &&
                   failure.equals("invalid plan: maxValue belongs on an upscale rule"_ctv),
               "growth_maximum_on_a_downscale_rule_is_refused");

  DeploymentPlan store = {};
  store.isStateful = true;
  store.config.type = ApplicationType::stateful;
  store.config.memoryMB = 1024;
  VerticalScaler memory = {};
  memory.name.assign("runtime.container.memory_util_pct"_ctv);
  memory.resource = ScalingDimension::memory;
  memory.increment = 128;
  memory.maxValue = 512;
  store.verticalScalers.push_back(memory);
  suite.expect(!prodigyValidateDeploymentPlanMaximums(store, failure) &&
                   failure.equals("invalid plan: verticalScalers.maxValue 512 is below config.memoryMB 1024"_ctv),
               "growth_maximum_below_the_member_size_is_refused");
  // The store grew to 1024 from 256: a lower maximum only stops it there.
  store.verticalFloor.nLogicalCores = 1;
  store.verticalFloor.memoryMB = 256;
  store.verticalFloor.storageMB = 256;
  suite.expect(store.verticalFloor.recorded() && prodigyValidateDeploymentPlanMaximums(store, failure),
               "growth_maximum_below_a_grown_size_is_admitted");
  store.stateful.maxShardGroups = maxStatefulShardGroups;
  suite.expect(prodigyValidateDeploymentPlanMaximums(store, failure), "shard_group_maximum_up_to_the_service_limit_is_admitted");
  store.stateful.maxShardGroups += 1;
  suite.expect(!prodigyValidateDeploymentPlanMaximums(store, failure), "shard_group_maximum_past_the_service_limit_is_refused");
  store.stateful.maxShardGroups = 2;
  store.stateful.neverShard = true;
  suite.expect(!prodigyValidateDeploymentPlanMaximums(store, failure), "shard_group_maximum_on_a_never_sharded_store_is_refused");
}

// Deployment-targeted commands take NAME, NAME@VERSION or the number. The
// ID comes from the master's report; Mothership never composes it.
static void testDeploymentSelector(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity)
{
  MothershipDeploymentSelector selector = {};
  String failure = {};
  suite.expect(mothershipParseDeploymentSelector("Store", selector, failure) && selector.applicationName.equal("Store"_ctv) &&
                   selector.versionID == 0 && selector.deploymentID == 0 &&
                   mothershipParseDeploymentSelector("Store@7", selector, failure) && selector.applicationName.equal("Store"_ctv) &&
                   selector.versionID == 7 && selector.deploymentID == 0 &&
                   mothershipParseDeploymentSelector("1125899906842631", selector, failure) &&
                   selector.deploymentID == 1125899906842631ull && selector.applicationName.empty(),
               "deployment_selector_parses_name_name_at_version_and_number");
  bool malformedRejected = true;
  for (const char *text : {"", "0", "01", "Store@", "Store@0", "Store@07", "Store@x", "@7", "bad name", "Store@281474976710656",
                           "18446744073709551616", "Store@7@8"})
  {
    malformedRejected = malformedRejected && !mothershipParseDeploymentSelector(text, selector, failure) && failure.size() > 0;
  }
  suite.expect(malformedRejected, "deployment_selector_rejects_malformed_forms");

  // The master lists the newest deployment first.
  const uint64_t currentID = 0x0000'9c41'0000'0009ull, previousID = 0x0000'9c41'0000'0008ull;
  brainIdentity.reserved.insert_or_assign("SelectorStore"_ctv, uint16_t(40'001));
  brainIdentity.reserved.insert_or_assign("SelectorIdle"_ctv, uint16_t(40'003));
  brainIdentity.reserved.erase("SelectorMissing"_ctv);
  mothership.unitTestPullApplicationReport = [&](uint16_t applicationID, ApplicationStatusReport& report) {
    report = {};
    report.applicationID = applicationID;
    if (applicationID == 40'001)
    {
      DeploymentStatusReport& current = report.deploymentReports.emplace_back();
      current.versionID = 9;
      current.deploymentID = currentID;
      current.state = DeploymentState::running;
      DeploymentStatusReport& previous = report.deploymentReports.emplace_back();
      previous.versionID = 8;
      previous.deploymentID = previousID;
      previous.state = DeploymentState::decommissioning;
    }
    else if (applicationID == 40'003)
    {
      DeploymentStatusReport& failed = report.deploymentReports.emplace_back();
      failed.versionID = 4;
      failed.deploymentID = 0x0000'9c43'0000'0004ull;
      failed.state = DeploymentState::failed;
    }
    return true;
  };
  String number = {};
  number.assignItoa(currentID);
  uint64_t byName = 0, byVersion = 0, byNumber = 0, byOlderVersion = 0, unresolved = 0;
  suite.expect(mothership.unitTestResolveNamedDeployment("SelectorStore", byName, failure) &&
                   mothership.unitTestResolveNamedDeployment("SelectorStore@9", byVersion, failure) &&
                   mothership.unitTestResolveNamedDeployment(std::string_view(number.c_str(), number.size()), byNumber, failure) &&
                   byName == currentID && byVersion == currentID && byNumber == currentID,
               "deployment_selector_name_version_and_number_select_the_same_deployment");
  suite.expect(mothership.unitTestResolveNamedDeployment("SelectorStore@8", byOlderVersion, failure) && byOlderVersion == previousID,
               "deployment_selector_version_selects_an_older_deployment_by_its_reported_id");
  const uint32_t requestsBefore = brainIdentity.reserveRequests;
  suite.expect(!mothership.unitTestResolveNamedDeployment("SelectorMissing", unresolved, failure) && unresolved == 0 &&
                   failure.equal("application SelectorMissing is not reserved"_ctv) && !brainIdentity.lastCreateIfMissing &&
                   brainIdentity.reserved.find("SelectorMissing"_ctv) == brainIdentity.reserved.end() &&
                   brainIdentity.reserveRequests == requestsBefore + 1,
               "deployment_selector_rejects_an_unknown_name_without_reserving_it");
  suite.expect(!mothership.unitTestResolveNamedDeployment("SelectorStore@5", unresolved, failure) &&
                   failure.equal("application SelectorStore has no deployment of version 5"_ctv),
               "deployment_selector_rejects_an_unknown_version");
  suite.expect(!mothership.unitTestResolveNamedDeployment("SelectorIdle", unresolved, failure) &&
                   failure.equal("application SelectorIdle has no current deployment"_ctv),
               "deployment_selector_rejects_a_name_with_no_current_deployment");
  mothership.unitTestPullApplicationReport = nullptr;

  // NAME means the serving deployment: the running predecessor during a
  // rollout, then the successor once it runs; with none running, the newest
  // that has not failed.
  {
    MothershipDeploymentSelector byName = {};
    mothershipParseDeploymentSelector("Rollout", byName, failure);
    auto pick = [&](std::initializer_list<DeploymentState> newestFirst) -> uint64_t {
      ApplicationStatusReport report = {};
      uint64_t version = newestFirst.size();
      for (DeploymentState state : newestFirst)
      {
        DeploymentStatusReport& deployment = report.deploymentReports.emplace_back();
        deployment.versionID = version;
        deployment.deploymentID = (uint64_t(40'009) << 48) | version;
        deployment.state = state;
        version -= 1;
      }
      uint64_t selected = 0;
      String reason = {};
      return mothershipSelectReportedDeployment(report, byName, selected, reason) ? (selected & 0xFFFF) : 0;
    };
    suite.expect(pick({DeploymentState::deploying, DeploymentState::running}) == 1 &&
                     pick({DeploymentState::canaries, DeploymentState::running}) == 1,
                 "deployment_selector_name_stays_on_the_serving_deployment_during_a_rollout");
    suite.expect(pick({DeploymentState::running, DeploymentState::decommissioning}) == 2,
                 "deployment_selector_name_moves_to_the_successor_once_it_serves");
    suite.expect(pick({DeploymentState::failed, DeploymentState::running}) == 1,
                 "deployment_selector_name_skips_a_failed_newest_for_the_live_older");
    suite.expect(pick({DeploymentState::failed, DeploymentState::deploying}) == 1 &&
                     pick({DeploymentState::failed}) == 0,
                 "deployment_selector_name_without_a_serving_deployment_takes_the_newest_not_failed");
  }

  // faultTestCluster kill takes the same selector before /shardGroup.
  MothershipTestContainerKillRequest kill = {};
  suite.expect(mothershipParseTestContainerKillRequest("1", "SelectorStore@9/2", "", 3, kill, failure) && kill.bySelector &&
                   kill.deployment.applicationName.equal("SelectorStore"_ctv) && kill.deployment.versionID == 9 &&
                   kill.deploymentID == 0 && kill.shardGroup == 2 &&
                   mothershipParseTestContainerKillRequest("1", "SelectorStore/0", "", 3, kill, failure) && kill.bySelector &&
                   kill.deployment.versionID == 0 && kill.shardGroup == 0 &&
                   !mothershipParseTestContainerKillRequest("1", "Selector Store/0", "", 3, kill, failure),
               "container_kill_selector_accepts_name_and_name_at_version");

  // The Brain's report carries each deployment's ID across the wire.
  ApplicationStatusReport report = {};
  report.applicationID = 40'001;
  report.deploymentReports.emplace_back().deploymentID = currentID;
  String wire = {};
  ApplicationStatusReport decoded = {};
  suite.expect(BitseryEngine::serialize(wire, report) && BitseryEngine::deserializeSafe(wire, decoded) &&
                   decoded.deploymentReports.size() == 1 && decoded.deploymentReports[0].deploymentID == currentID,
               "application_report_carries_each_deployment_id");
}

// The named-service reservation topic is retired: its slot stays reserved and
// Brain ingress refuses every payload on it.
// A release is its artifact plus its plan. Mothership names it by two
// digests, and the Brain decides from them: an exact resubmission of the
// latest release keeps its version, any other release (a rollback included)
// takes the next one (prodigy_brain_deployment_version_tests.h). This checks
// Mothership's half: the same release always yields the same digests, and
// the version and artifact identity the plan carries never change them.
static void testDeploymentReleaseDigests(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity,
                                         const std::string& directory)
{
  auto writeArtifact = [&](const char *name, const char *bytes) -> String {
    String path = {};
    path.assign((directory + "/" + name).c_str());
    FILE *file = std::fopen(path.c_str(), "wb");
    if (file != nullptr)
    {
      std::fputs(bytes, file);
      std::fclose(file);
    }
    return path;
  };
  String artifactA = writeArtifact("release-a.blob", "artifact a");
  String artifactB = writeArtifact("release-b.blob", "artifact b");

  DeploymentPlan plan = {};
  plan.config.applicationID = 40'101;
  plan.config.memoryMB = 512;
  plan.config.nLogicalCores = 1;
  brainIdentity.versionFailure.clear();
  brainIdentity.nextVersionID = 3;
  brainIdentity.versionCreated = true;

  auto reserve = [&](DeploymentPlan candidate, const String& artifact, DeploymentVersionReserveRequest& sent) -> bool {
    bool created = false;
    String failure = {};
    const uint32_t before = brainIdentity.versionRequests;
    const bool reserved = mothership.unitTestReserveDeploymentPlanVersionID(candidate, artifact, created, failure);
    sent = brainIdentity.lastVersionRequest;
    return reserved && brainIdentity.versionRequests == before + 1 && candidate.config.versionID == 3 &&
        sent.applicationID == 40'101 && prodigyIsSHA256HexDigest(sent.artifactSHA256) &&
        prodigyIsSHA256HexDigest(sent.planSHA256);
  };

  DeploymentVersionReserveRequest first = {}, again = {}, carriedIdentity = {}, changedPlan = {}, changedArtifact = {};
  const bool firstSent = reserve(plan, artifactA, first);
  const bool againSent = reserve(plan, artifactA, again);
  suite.expect(firstSent && againSent && first.artifactSHA256.equals(again.artifactSHA256) &&
                   first.planSHA256.equals(again.planSHA256),
               "release_digests_are_stable_for_an_exact_resubmission");

  DeploymentPlan carried = plan;
  carried.config.versionID = 9;
  carried.config.containerBlobSHA256.assign("ffff"_ctv);
  carried.config.containerBlobBytes = 77;
  suite.expect(reserve(carried, artifactA, carriedIdentity) && carriedIdentity.planSHA256.equals(first.planSHA256) &&
                   carriedIdentity.artifactSHA256.equals(first.artifactSHA256),
               "release_digest_ignores_the_version_and_artifact_identity_a_plan_carries");

  DeploymentPlan edited = plan;
  edited.config.memoryMB = 1024;
  suite.expect(reserve(edited, artifactA, changedPlan) && !changedPlan.planSHA256.equals(first.planSHA256) &&
                   changedPlan.artifactSHA256.equals(first.artifactSHA256),
               "release_digest_changes_with_a_plan_only_change");
  suite.expect(reserve(plan, artifactB, changedArtifact) && changedArtifact.planSHA256.equals(first.planSHA256) &&
                   !changedArtifact.artifactSHA256.equals(first.artifactSHA256),
               "release_digest_changes_with_the_artifact");

  // The artifact is admitted from the very bytes sent: a blob rewritten after
  // its version was reserved is refused, and nothing of it is left queued.
  {
    const std::string header(reinterpret_cast<const char *>(prodigyDiscombobulatorBlobHeaderText().data()),
                             prodigyDiscombobulatorBlobHeaderText().size());
    String swapped = writeArtifact("release-swapped.blob", (header + "reserved payload").c_str());
    DeploymentVersionReserveRequest reservedFor = {};
    const bool reserved = reserve(plan, swapped, reservedFor);
    String rewritten = writeArtifact("release-swapped.blob", (header + "different payload").c_str());
    String wBuffer = {};
    wBuffer.assign("queued"_ctv);
    String failure = {};
    const bool admitted = mothershipAppendDeploymentArtifact(wBuffer, rewritten, 64, reservedFor.artifactSHA256, failure);
    suite.expect(reserved && !admitted && wBuffer.equals("queued"_ctv) && failureContains(failure, "changed after its version was reserved"),
                 "deploy_refuses_an_artifact_rewritten_after_its_version_was_reserved");
    String headerless = writeArtifact("release-headerless.blob", "no contract header");
    failure.clear();
    suite.expect(!mothershipAppendDeploymentArtifact(wBuffer, headerless, 64, String(), failure) && wBuffer.equals("queued"_ctv),
                 "deploy_refuses_the_sent_bytes_of_an_artifact_without_the_contract_header");
    ::unlink(rewritten.c_str());
    ::unlink(headerless.c_str());
  }

  ::unlink(artifactA.c_str());
  ::unlink(artifactB.c_str());
}

// An application owner's plans, rendered into one directory, through the
// deploy parser of a Mothership that compiles no application ID. Each plan's
// referenced names are reserved (by the fake Brain, on demand, as a real
// cluster does), and every subscription and advertisement must resolve to a
// role service of a reserved application, never to a placeholder. The plans
// stay with their owner: the directory is the unit's only argument.
static void testPlanDirectoryResolves(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity,
                                      const char *planDirectory)
{
  mothership.unitTestPullApplicationReport = [](uint16_t applicationID, ApplicationStatusReport& report) {
    report = {};
    report.applicationID = applicationID;
    DeploymentStatusReport& deployment = report.deploymentReports.emplace_back();
    deployment.versionID = 1;
    deployment.deploymentID = (uint64_t(applicationID) << 48) | 1;
    deployment.state = DeploymentState::running;
    return true;
  };
  auto reservedID = [&](uint16_t applicationID) {
    for (const auto& [name, id] : brainIdentity.reserved)
    {
      (void)name;
      if (id == applicationID) return true;
    }
    return false;
  };
  std::vector<std::string> paths;
  if (DIR *directory = ::opendir(planDirectory))
  {
    while (dirent *entry = ::readdir(directory))
    {
      const std::string name(entry->d_name);
      if (name.size() > 5 && name.compare(name.size() - 5, 5, ".json") == 0)
        paths.push_back(std::string(planDirectory) + "/" + name);
    }
    ::closedir(directory);
  }
  std::sort(paths.begin(), paths.end());
  suite.expect(paths.empty() == false, "plan_directory_holds_rendered_plans");
  for (const std::string& path : paths)
  {
    DeploymentPlan plan = {};
    String failure = {};
    const std::string argument = "@" + path;
    // A plan for a fleet is prepared once and sent to its clusters.
    MothershipFleetScopeRequest scope = {};
    const bool parsed = mothership.unitTestPrepareDeploymentPlan("local", argument.c_str(), plan, failure, true, &scope);
    bool resolved = parsed && plan.config.applicationID != 0 && reservedID(plan.config.applicationID);
    uint32_t services = 0;
    auto check = [&](uint64_t service, const char *kind) {
      const uint16_t owner = uint16_t(service >> 48);
      const bool dns = service == MeshRegistry::DNS::resolver;
      const bool ok = dns || (owner != 0 && reservedID(owner) && ((service >> 40) & 0xffu) != 0);
      if (!ok) basics_log("plan %s: %s service %llx is not a reserved application's role\n", path.c_str(), kind,
                          (unsigned long long)service);
      resolved = resolved && ok;
      services += 1;
    };
    if (parsed)
    {
      for (const Subscription& subscription : plan.subscriptions) check(subscription.service, "subscription");
      for (const Advertisement& advertisement : plan.advertisements) check(advertisement.service, "advertisement");
    }
    else basics_log("plan %s: %s\n", path.c_str(), failure.c_str());
    basics_log("plan %s: applicationID=%u services=%u resolved=%d\n", path.c_str(), unsigned(plan.config.applicationID),
               services, int(resolved));
    const std::string check_name = "plan_directory_plan_resolves_by_name_and_role: " + path;
    suite.expect(resolved, check_name.c_str());
  }
  mothership.unitTestPullApplicationReport = nullptr;
}

static void testRetiredServiceReservationTopic(TestSuite& suite)
{
  static_assert(uint16_t(MothershipTopic::reserved12) == 12);
  ApplicationServiceReserveRequest request = {};
  request.applicationName.assign("RoleStore"_ctv);
  request.serviceName.assign("clients"_ctv);
  String serialized = {};
  BitseryEngine::serialize(serialized, request);
  bool refused = true;
  for (int form = 0; form < 2; ++form)
  {
    String frame = {};
    if (form == 0) Message::construct(frame, MothershipTopic::reserved12);
    else Message::construct(frame, MothershipTopic::reserved12, serialized);
    Message *message = reinterpret_cast<Message *>(frame.data());
    refused = refused && !ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal());
  }
  suite.expect(refused && String(prodigyMothershipTopicName(MothershipTopic::reserved12)).equal("reserved12"_ctv),
               "ingress_refuses_the_retired_service_reservation_topic");
}

#ifdef PRODIGY_PLAN_ADMISSION_TEST_SOURCE
#include <fstream>
#include <prodigy/retained.container.recovery.h>
#include PRODIGY_PLAN_ADMISSION_TEST_SOURCE
#endif

// With one argument, a directory of rendered plans, the unit checks only that
// those plans resolve (testPlanDirectoryResolves).
static void testFleetSection(TestSuite& suite, Mothership& mothership, FakeBrainIdentity& brainIdentity)
{
  uint32_t versions = 0;
  auto reserve = mothership.unitTestReserveDeploymentVersionID;
  mothership.unitTestReserveDeploymentVersionID = [&](DeploymentVersionReserveRequest& request, DeploymentVersionReserveResponse& response) {
    ++versions;
    return reserve(request, response);
  };
  auto prepare = [&](const char *section, MothershipFleetScopeRequest *scope, DeploymentPlan& plan, String& failure) {
    std::string json = roleReferencePlan("FleetClient", {});
    if (section != nullptr) replaceOnce(json, "\"advertisements\": [],", std::string("\"advertisements\": [], ") + section + ",");
    return mothership.unitTestPrepareDeploymentPlan("local", json.c_str(), plan, failure, true, scope);
  };
  MothershipFleetScopeRequest scope = {};
  DeploymentPlan plan = {};
  String failure = {};
  suite.expect(prepare("\"fleet\": {\"clusters\": [\"home\", \"east\"]}", &scope, plan, failure) && scope.present && scope.names.size() == 2 &&
                   plan.config.applicationID != 0 && versions == 0 && plan.fleet.absent(),
               "a_fleet_plan_resolves_names_and_leaves_the_version_to_each_cluster");
  failure.clear();
  suite.expect(!prepare("\"fleet\": {\"clusters\": \"every\"}", nullptr, plan, failure) && failure.size() > 0 && versions == 0,
               "one_cluster_refuses_a_plan_for_the_fleet");
  failure.clear();
  suite.expect(!prepare(nullptr, &scope, plan, failure) && failure.size() > 0, "the_fleet_refuses_a_plan_without_a_fleet_section");
  failure.clear();
  suite.expect(!prepare("\"fleet\": {\"clusters\": \"every\", \"replicate\": true}", &scope, plan, failure) && failure.size() > 0,
               "a_stateless_plan_does_not_replicate");
  suite.expect(!prepare("\"fleet\": {\"clusters\": \"every\"}, \"fleet\": {\"clusters\": \"every\"}", &scope, plan, failure),
               "a_second_fleet_section_is_refused");
  suite.expect(prepare(nullptr, nullptr, plan, failure) && versions == 1 && plan.fleet.absent(), "a_plan_without_the_section_is_unchanged");
  mothership.unitTestReserveDeploymentVersionID = reserve;

  // Two names on one port: a shared address for each, in the same plan.
  auto wormholes = [&](const char *first, const char *second) {
    return prepare((std::string("\"fleet\": {\"clusters\": \"every\"}, \"wormholes\": [") +
                    "{\"name\": \"app\", \"externalPort\": 443, \"containerPort\": 8443, \"layer4\": \"TCP\", " + first + "}, " +
                    "{\"name\": \"web\", \"externalPort\": 443, \"containerPort\": 8444, \"layer4\": \"TCP\", " + second + "}]").c_str(),
                   &scope, plan, failure);
  };
  plan = {};
  const bool two = wormholes("\"fleetAddress\": \"ipv6\"", "\"fleetAddressIndex\": 1, \"fleetAddress\": \"ipv6\"");
  Vector<DistributableExternalSubnet> registered;
  IPPrefix slice = {};
  slice.network = IPAddress("2600:db8::", true);
  slice.cidr = 48;
  registered.push_back(prodigyFleetSharedSubnet(slice));
  RoutableResourceLeaseOwner owner = deploymentRoutableResourceLeaseOwner(plan);
  bool resolved = two && plan.wormholes.size() == 2;
  for (Wormhole& wormhole : plan.wormholes)
    resolved = resolved && resolveWormholeRegisteredRoutablePrefix(registered, wormhole, &failure, nullptr, &owner);
  suite.expect(resolved && plan.wormholes[0].externalPort == plan.wormholes[1].externalPort &&
                   !plan.wormholes[0].externalAddress.equals(plan.wormholes[1].externalAddress),
               "a_plan_serves_two_names_on_one_port_at_two_shared_addresses");

  const bool cluster = wormholes("\"fleetAddress\": \"cluster\"", "\"fleetAddress\": \"ipv6\"");
  suite.expect(cluster && plan.wormholes.size() == 2 && plan.wormholes[0].source == ExternalAddressSource::registeredRoutablePrefix &&
                   plan.wormholes[0].routablePrefixUUID == prodigyFleetOwnIPv6UUID && plan.wormholes[0].externalAddress.isNull(),
               "cluster_address_parses");
  const bool indexed = wormholes("\"fleetAddressIndex\": 15, \"fleetAddress\": \"cluster\"", "\"fleetAddress\": \"ipv6\"");
  suite.expect(indexed && plan.wormholes.size() == 2 && prodigyFleetOwnPrefixUUID(plan.wormholes[0].routablePrefixUUID) &&
                   !prodigyFleetSharedPrefixUUID(plan.wormholes[0].routablePrefixUUID) &&
                   prodigyFleetSharedAddressIndex(plan.wormholes[0].routablePrefixUUID) == 15,
               "cluster_address_takes_an_index");
  suite.expect(cluster && !wormholes("\"fleetAddress\": \"cluster\", \"externalAddress\": \"2001:db8::1\"", "\"fleetAddress\": \"ipv6\"") &&
                   !wormholes("\"fleetAddress\": \"cluster\", \"externalAddress\": \"192.0.2.1\"", "\"fleetAddress\": \"ipv6\""),
               "cluster_address_refuses_external_address");

  // An address of each family for one port, under one DNS name.
  auto families = [&](const char *second, const char *first = "\"ipv6\"") {
    const std::string common = "\"externalPort\": 443, \"containerPort\": 8443, \"layer4\": \"UDP\", \"isQuic\": true, "
                               "\"dns\": {\"zone\": \"example.com\", \"name\": \"app.example.com\", \"ttl\": 60}, \"fleetAddress\": ";
    return prepare(("\"fleet\": {\"clusters\": \"every\"}, \"wormholes\": [{\"name\": \"app\", " + common + first + "}, " +
                    "{\"name\": \"app-second\", " + common + second + "}]").c_str(),
                   &scope, plan, failure);
  };
  suite.expect(families("\"ipv4\"") && plan.wormholes.size() == 2 && plan.wormholes[0].hasDNSConfig && plan.wormholes[1].hasDNSConfig &&
                   wormholeTargetsShared(plan.wormholes),
               "one_port_takes_a_shared_address_of_each_family");
  suite.expect(!families("\"ipv6\", \"fleetAddressIndex\": 1"), "one_port_refuses_two_shared_addresses_of_one_family");
  suite.expect(cluster && !families("\"cluster\""), "one_port_refuses_shared_and_cluster_ipv6");
  suite.expect(families("\"ipv4\"", "\"cluster\", \"fleetAddressIndex\": 1") && plan.wormholes.size() == 2 &&
                   wormholeTargetsShared(plan.wormholes),
               "one_port_takes_cluster_ipv6_and_shared_ipv4");
  suite.expect(!wormholes("\"fleetAddress\": \"ipv6\"", "\"fleetAddress\": \"ipv6\", \"fleetAddressIndex\": 16"), "an_index_past_15_is_refused");
  suite.expect(!wormholes("\"fleetAddress\": \"ipv6\"", "\"source\": \"registeredRoutablePrefix\", \"routablePrefixUUID\": \"dd4401\", \"fleetAddressIndex\": 1"),
               "an_index_without_a_fleet_address_is_refused");

  DeploymentPlan admitted = {};
  admitted.config.applicationID = 40'003;
  admitted.config.type = ApplicationType::stateless;
  suite.expect(prodigyValidateDeploymentPlanFleet(admitted, failure), "brain_admits_a_plan_without_a_fleet_section");
  admitted.fleet.scope = DeploymentFleetScope::every;
  suite.expect(prodigyValidateDeploymentPlanFleet(admitted, failure), "brain_admits_a_fleet_section");
  admitted.fleet.replicate = true;
  const bool stateless = prodigyValidateDeploymentPlanFleet(admitted, failure);
  admitted.fleet.replicate = false;
  admitted.config.type = ApplicationType::task;
  const bool task = prodigyValidateDeploymentPlanFleet(admitted, failure);
  admitted.config.type = ApplicationType::stateless;
  admitted.fleet.tags.push_back(3);
  suite.expect(!stateless && !task && !prodigyValidateDeploymentPlanFleet(admitted, failure), "brain_refuses_a_fleet_section_that_cannot_hold");
}

static void testUpgradeKernelVerdict(TestSuite& suite)
{
  String failure = {};
  suite.expect(mothershipUpgradeKernelSupported("m1"_ctv, "7.3.8-arch1-1\n", failure) && failure.empty(), "upgrade_accepts_a_supported_kernel_read_over_ssh");
  suite.expect(mothershipUpgradeKernelSupported("m1"_ctv, "7.0.12\n", failure) == false &&
                   std::strstr(failure.c_str(), "machine m1 runs kernel 7.0.12, but this Prodigy requires") != nullptr,
               "upgrade_names_the_machine_and_its_unsupported_kernel");
  suite.expect(mothershipUpgradeKernelSupported("m1"_ctv, "", failure) == false, "upgrade_refuses_a_missing_kernel_version");
}

int main(int argc, char **argv)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite;
  testUpgradeKernelVerdict(suite);

  // The generic role plans resolve "local" by checking the socket path.
  // Their Brain requests use the in-memory callbacks below.
  std::string directoryTemplate = prodigyTestScratchTemplate("prodigy-plan-XXXXXX");
  char *directory = directoryTemplate.data();
  if (::mkdtemp(directory) == nullptr) return EXIT_FAILURE;
  std::string socketPath = std::string(directory) + "/control.sock";
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const bool bound = listener >= 0 &&
      ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0;
#ifdef PRODIGY_PLAN_ADMISSION_TEST_SOURCE
  const bool listening = bound && ::listen(listener, 1) == 0;
  suite.expect(listening, productPlanAdmissionListenerCheck);
#else
  suite.expect(bound, "plan_admission_local_control_socket_bound");
#endif
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath.c_str(), 1);

  Mothership mothership = {};
  FakeBrainIdentity brainIdentity;
  brainIdentity.install(mothership);
  if (argc == 2)
  {
    testPlanDirectoryResolves(suite, mothership, brainIdentity, argv[1]);
  }
  else
  {
#ifdef PRODIGY_PLAN_ADMISSION_TEST_SOURCE
    testProductPlanAdmission(suite, mothership, brainIdentity, listening);
#endif
    testServiceReferenceRoles(suite, mothership, brainIdentity);
    testPlanFieldsAreCompleteAndInRange(suite, mothership);
    testMachineTypes(suite, mothership);
    testStoredPlanSections(suite);
    testGrowthMaximumAdmission(suite);
    testDeploymentSelector(suite, mothership, brainIdentity);
    testDeploymentReleaseDigests(suite, mothership, brainIdentity, directory);
    testRetiredServiceReservationTopic(suite);
    testFleetSection(suite, mothership, brainIdentity);
  }

  ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(directory);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
