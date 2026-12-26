#include <prodigy/mothership/mothership.physical.fault.h>
#include <services/debug.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>

class TestSuite {
public:
  int failed = 0;
  void expect(bool condition, const char *name)
  {
    std::printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    if (!condition) ++failed;
  }
};

static String digest(char byte)
{
  String result = {};
  for (uint32_t index = 0; index != 64; ++index) result.append(byte);
  return result;
}

// Frozen layouts of the retired cross-cluster gateway slots. A recorded slot
// is admitted only when it is empty.
struct RetiredGatewayFixture { uint8_t marker = 7; };
template<typename S> static void serialize(S&& s,RetiredGatewayFixture& value) { s.value1b(value.marker); }
struct LocalRecoveryMemberGatewayFixture { MothershipLocalRecoveryRuntimeMember value; String gatewayInventory; };
template<typename S> static void serialize(S&& s,LocalRecoveryMemberGatewayFixture& old) {
  auto& m=old.value;s.value16b(m.machineUUID);s.text1b(m.linuxMachineID,64);s.text1b(m.beforeBootID,64);
  s.text1b(m.runtimeRoot,4096);s.text1b(old.gatewayInventory,65536);s.value1b(m.installRequired);
}
struct LocalRecoveryIntentGatewayFixture { MothershipLocalRecoveryRuntimeIntent value; Vector<RetiredGatewayFixture> gateways; };
template<typename S> static void serialize(S&& s,LocalRecoveryIntentGatewayFixture& old) {
  auto& r=old.value;s.value16b(r.upgradeOperationUUID);s.value16b(r.predecessorRecoveryUUID);
  s.text1b(r.admissionSHA256,64);s.text1b(r.predecessorRecoverySHA256,64);
  s.text1b(r.bundlePath,4096);s.text1b(r.targetContractSHA256,64);s.object(r.members);s.object(old.gateways);
}

// Frozen v1 layout, independent of the new conditional serializer branches.
struct LocalRecoveryRequestV1Fixture { MothershipLocalAuthorityRecoveryCohortRequest value; };
template<typename S> static void serialize(S&& s,LocalRecoveryRequestV1Fixture& old) {
  auto& r=old.value;s.value4b(r.protocolVersion);s.value16b(r.operationUUID);s.value16b(r.clusterUUID);
  s.value8b(r.topologyVersion);s.value4b(r.timeoutMilliseconds);s.object(r.executors);
}
struct LocalRecoveryRecordV1Fixture {
  uint32_t version=1;LocalRecoveryRequestV1Fixture request;
  MothershipLocalAuthorityRecoveryPhase phase=MothershipLocalAuthorityRecoveryPhase::admitted;
  Vector<MothershipLocalAuthorityRecoveryBoundaryProgress> boundaries;
};
template<typename S> static void serialize(S&& s,LocalRecoveryRecordV1Fixture& old) {
  s.value4b(old.version);s.object(old.request);s.value1b(old.phase);s.object(old.boundaries);
}

static MothershipPhysicalFaultMachineObservation observation(uint128_t cluster, uint128_t machine,
                                                             uint64_t topology, char state)
{
  MothershipPhysicalFaultMachineObservation value = {};
  value.clusterUUID = cluster; value.machineUUID = machine; value.topologyVersion = topology;
  value.stateSHA256 = digest(state);
  return value;
}

int main(void)
{
  TestSuite suite;
  String failure = {};

  auto sourceRoot = std::filesystem::path(__FILE__).parent_path().parent_path();
  if (!std::filesystem::exists(sourceRoot / "mothership")) sourceRoot = sourceRoot.parent_path();
  const auto mothershipSource = sourceRoot / "mothership" / "mothership.cpp";
  std::ifstream sourceFile(mothershipSource);
  const std::string source((std::istreambuf_iterator<char>(sourceFile)), std::istreambuf_iterator<char>());
  suite.expect(source.find("exactUDPLinkNetdev") != std::string::npos &&
                   source.find("exactUDPHubport") != std::string::npos &&
                   source.find("hubport,id=clusterlan,hubid=0") != std::string::npos &&
                   source.find("UDP cluster links are not contiguous") != std::string::npos,
               "local_vm_boundary_contract_accepts_only_bounded_udp_hub_lan");
  suite.expect(source.find("exactMulticastNetdev") != std::string::npos &&
                   source.find("unapproved host-network QEMU backend") != std::string::npos,
               "local_vm_boundary_contract_retains_legacy_lan_and_host_backend_rejection");

  String providerIdentity = {};
  mothershipAssignProviderHex128(uint128_t(1), providerIdentity);
  suite.expect(providerIdentity == "00000000000000000000000000000001"_ctv,
               "provider_identity_is_fixed_width_lowercase_without_prefix");
  mothershipAssignProviderHex128(
      String::numberFromHexString<uint128_t>("c776150f4271478e84caada31f261c77"_ctv),
      providerIdentity);
  suite.expect(providerIdentity == "c776150f4271478e84caada31f261c77"_ctv,
               "provider_identity_preserves_all_128_bits");

  const auto providerSection = [&](const char *begin, const char *end) {
    const size_t first = source.find(begin);
    const size_t last = first == std::string::npos ? std::string::npos : source.find(end, first);
    return first == std::string::npos || last == std::string::npos ? std::string() :
        source.substr(first, last - first);
  };
  const std::string localAction = providerSection(
      "bool runLocalVMBoundaryExecutorAction", "enum class LocalAuthorityRecoveryExecutorPhase");
  const std::string localRecoveryIntent = providerSection(
      "bool prepareLocalRecoveryRuntimeIntent", "bool installLocalRecoveryRuntime");
  const std::string localRecoveryCommand = providerSection(
      "void runRecoverLocalClusterAuthority", "void runRegisterLocalVMBoundary");
  const std::string upgradePlanner = providerSection(
      "void runPlanUpgrade", "void runClusterReport");
  suite.expect(!localRecoveryIntent.empty() &&
                   localRecoveryIntent.find("--supersede-released-runtime=") != std::string::npos &&
                   localRecoveryIntent.find("admittedRuntimeSupersedingUpgradeVersion") != std::string::npos &&
                   localRecoveryIntent.find("mothershipLocalRecoveryWorkloadCanRecoverTo") != std::string::npos &&
                   localRecoveryIntent.find("prior.request.admittedRuntime.workloads[index],planBoundRuntime)") != std::string::npos,
               "local_runtime_recovery_cli_binds_released_predecessor_and_frozen_workloads");
  // Main is single-cluster: local authority recovery owns no cross-cluster
  // gateway authority, secret redelivery or gateway runtime restoration.
  suite.expect(!localRecoveryCommand.empty() &&
                   source.find("redeliverLocalRecoveryGatewaySecrets") == std::string::npos &&
                   source.find("restoreLocalRecoveryGatewayRuntime") == std::string::npos &&
                   source.find("localRecoveryGatewayInventory") == std::string::npos &&
                   source.find("CrossClusterMasqueGateway") == std::string::npos &&
                   source.find("gatewayProvenance") == std::string::npos,
               "local_runtime_recovery_owns_no_cross_cluster_gateway_authority");
  suite.expect(!upgradePlanner.empty() &&
                   upgradePlanner.find("degradedLocalRecoveryAdmission") != std::string::npos &&
                   upgradePlanner.find("upgrade admission capacity report is missing commissioned-peer measurements") != std::string::npos &&
                   upgradePlanner.find("reportReceived = true") != std::string::npos,
               "local_runtime_recovery_preserves_explicit_rejected_degraded_admission");
  suite.expect(!localAction.empty() && localAction.find("assignItoh") == std::string::npos &&
                   localAction.find("mothershipAssignProviderHex128(operationUUID, operation);") != std::string::npos,
               "local_vm_fault_operation_uses_exact_provider_hex");
  uint128_t verifiedVMUUID = 0;
  suite.expect(mothershipParseVerifiedLocalVMIdentity(
                   "prodigy-disposable-linux-v1\n"_ctv,
                   "12345678-1234-4234-9234-123456789abc\n"_ctv, verifiedVMUUID) &&
                   verifiedVMUUID == String::numberFromHexString<uint128_t>("12345678123442349234123456789abc"_ctv),
               "local_vm_marker_binds_exact_qemu_dmi_uuid");
  suite.expect(!mothershipParseVerifiedLocalVMIdentity(
                   "prodigy-disposable-linux-v1\n"_ctv,
                   "00000000-0000-0000-0000-000000000000\n"_ctv, verifiedVMUUID) && verifiedVMUUID == 0,
               "local_vm_marker_rejects_zero_dmi_uuid");
  suite.expect(!mothershipParseVerifiedLocalVMIdentity(
                   "unverified\n"_ctv,
                   "12345678-1234-4234-9234-123456789abc\n"_ctv, verifiedVMUUID),
               "local_vm_marker_rejects_unverified_boundary");
  const uint128_t boundaryMachineUUID =
      String::numberFromHexString<uint128_t>("c776150f4271478e84caada31f261c77"_ctv);
  suite.expect(mothershipLocalVMGuestUUIDMatches(
                   boundaryMachineUUID, "c776150f-4271-478e-84ca-ada31f261c77"),
               "local_vm_boundary_matches_hyphenated_dmi_uuid_without_formatter_prefix");
  suite.expect(mothershipLocalVMGuestUUIDMatches(
                   boundaryMachineUUID, "C776150F-4271-478E-84CA-ADA31F261C77"),
               "local_vm_boundary_matches_uppercase_dmi_uuid");
  suite.expect(!mothershipLocalVMGuestUUIDMatches(
                   boundaryMachineUUID, "0xc776150f4271478e84caada31f261c77") &&
                   !mothershipLocalVMGuestUUIDMatches(
                       boundaryMachineUUID, "c776150f-4271-478e-84ca-ada31f261c78"),
               "local_vm_boundary_rejects_non_dmi_or_different_uuid");

  MothershipLocalVMMachineFaultRequest local = {};
  local.operationUUID = 0x5001; local.vmBoundaryUUID = 0x6001;
  local.clusterUUID = 0x7001; local.machineUUID = 0x8001;
  local.action = MothershipLocalVMMachineFaultAction::coldReboot;
  local.durationMilliseconds = 1000; local.expectedBootSHA256 = digest('d');
  suite.expect(mothershipLocalVMMachineFaultRequestValid(local, &failure) && failure.empty(),
               "local_vm_request_requires_typed_vm_boundary");

  MothershipLocalVMMachineFaultReceipt localReceipt = {};
  localReceipt.operationUUID = local.operationUUID; localReceipt.vmBoundaryUUID = local.vmBoundaryUUID;
  localReceipt.before = observation(local.clusterUUID, local.machineUUID, 11, 'd');
  localReceipt.after = observation(local.clusterUUID, local.machineUUID, 12, 'e');
  localReceipt.restoredBootSHA256 = digest('e');
  localReceipt.faultedAtMonotonicMilliseconds = 1000; localReceipt.restoredAtMonotonicMilliseconds = 2000;
  localReceipt.restored = true;
  suite.expect(mothershipLocalVMMachineFaultReceiptValid(local, localReceipt, &failure) && failure.empty(),
               "local_vm_receipt_proves_new_boot_and_restoration");

  MothershipLocalVMMachineFaultRequest localReplay = local;
  localReplay.vmBoundaryUUID = 0x6002;
  suite.expect(!mothershipLocalVMMachineFaultReplayAdmissible(local, localReplay),
               "local_vm_replay_rejects_boundary_substitution");
  suite.expect(mothershipLocalVMMachineFaultReplayAdmissible(local, local),
               "local_vm_replay_allows_exact_retry_only");
  MothershipLocalVMMachineFaultReceipt tamperedLocal = localReceipt;
  tamperedLocal.restoredBootSHA256 = local.expectedBootSHA256;
  suite.expect(!mothershipLocalVMMachineFaultReceiptValid(local, tamperedLocal, &failure),
               "local_vm_receipt_rejects_unchanged_boot_identity");
  tamperedLocal = localReceipt; tamperedLocal.after.machineUUID = 0x8002;
  suite.expect(!mothershipLocalVMMachineFaultReceiptValid(local, tamperedLocal, &failure),
               "local_vm_receipt_rejects_machine_substitution");
  tamperedLocal = localReceipt; tamperedLocal.restoredAtMonotonicMilliseconds = 8000;
  suite.expect(!mothershipLocalVMMachineFaultReceiptValid(local, tamperedLocal, &failure),
               "local_vm_receipt_rejects_unbounded_recovery");
  localReplay = local; localReplay.expectedBootSHA256 = "not-a-digest"_ctv;
  suite.expect(!mothershipLocalVMMachineFaultRequestValid(localReplay, &failure),
               "local_vm_request_rejects_untyped_boot_identity");

  MothershipLocalVMMachineFaultRequest unready = local;
  unready.protocolVersion = MothershipLocalVMMachineFaultRequest::unreadyUpgradeRecoveryVersion;
  unready.operationUUID = 0x5002;
  unready.action = MothershipLocalVMMachineFaultAction::recoverUnreadyUpgrade;
  unready.upgradeOperationUUID = 0x9001;
  unready.targetBundleSHA256 = digest('1');
  unready.targetContractSHA256 = digest('2');
  unready.upgradeAdmissionSHA256 = digest('3');
  unready.expectedBoundarySHA256 = digest('4');
  for (uint32_t index = 0; index != 32; ++index) unready.expectedLinuxMachineID.append('5');
  unready.expectedLinuxBootID = "12345678-1234-4abc-8def-123456789abc"_ctv;
  unready.expectedQemuPID = 42; unready.expectedQemuStarttime = "700"_ctv;
  unready.incompleteObservationReceiptVersion = 7;
  suite.expect(mothershipLocalVMMachineFaultRequestValid(unready, &failure) && failure.empty(),
               "unready_vm_recovery_binds_upgrade_boundary_process_and_linux_boot");
  auto unboundUnready = unready; unboundUnready.expectedLinuxBootID.clear();
  suite.expect(!mothershipLocalVMMachineFaultRequestValid(unboundUnready, &failure),
               "unready_vm_recovery_rejects_missing_linux_boot_identity");
  unboundUnready = unready; unboundUnready.action = MothershipLocalVMMachineFaultAction::coldReboot;
  suite.expect(!mothershipLocalVMMachineFaultRequestValid(unboundUnready, &failure),
               "unready_vm_recovery_is_distinct_from_the_healthy_fault_mode");

  MothershipLocalVMMachineFaultReceipt unreadyReceipt = localReceipt;
  unreadyReceipt.protocolVersion = MothershipLocalVMMachineFaultReceipt::unreadyUpgradeRecoveryVersion;
  unreadyReceipt.operationUUID = unready.operationUUID;
  unreadyReceipt.beforeLinuxMachineID = unready.expectedLinuxMachineID;
  unreadyReceipt.beforeLinuxBootID = unready.expectedLinuxBootID;
  unreadyReceipt.beforeQemuPID = unready.expectedQemuPID;
  unreadyReceipt.beforeQemuStarttime = unready.expectedQemuStarttime;
  unreadyReceipt.afterLinuxMachineID = unready.expectedLinuxMachineID;
  unreadyReceipt.afterLinuxBootID = "abcdef12-3456-4abc-8def-123456789abc"_ctv;
  unreadyReceipt.afterQemuPID = 43; unreadyReceipt.afterQemuStarttime = "800"_ctv;
  unreadyReceipt.completedObservationReceiptVersion = 8;
  unreadyReceipt.completedUpgradeReportSHA256 = digest('6');
  suite.expect(mothershipLocalVMMachineFaultReceiptValid(unready, unreadyReceipt, &failure) && failure.empty(),
               "unready_vm_recovery_receipt_requires_new_linux_boot_and_fresh_complete_inventory");
  auto incompleteInventoryReceipt = unreadyReceipt;
  incompleteInventoryReceipt.completedObservationReceiptVersion = 7;
  suite.expect(!mothershipLocalVMMachineFaultReceiptValid(unready, incompleteInventoryReceipt, &failure),
               "unready_vm_recovery_receipt_rejects_nonadvancing_inventory");
  auto unchangedLinuxBootReceipt = unreadyReceipt;
  unchangedLinuxBootReceipt.afterLinuxBootID = unready.expectedLinuxBootID;
  suite.expect(!mothershipLocalVMMachineFaultReceiptValid(unready, unchangedLinuxBootReceipt, &failure),
               "unready_vm_recovery_receipt_rejects_unchanged_linux_boot");

  MothershipLocalAuthorityRecoveryCohortRequest cohort = {};
  cohort.operationUUID = 0x9001; cohort.clusterUUID = 0x9002; cohort.topologyVersion = 17;
  cohort.timeoutMilliseconds = mothershipLocalAuthorityRecoveryMinimumTimeoutMilliseconds;
  for (uint128_t machine : {uint128_t(0x11), uint128_t(0x22), uint128_t(0x33)})
  {
    MothershipLocalAuthorityRecoveryExecutor executor = {};
    executor.machineUUID = machine; executor.boundaryUUID = machine + 0x100;
    executor.executorOperationUUID = machine + 0x200; executor.immutableBoundarySHA256 = digest('f');
    cohort.executors.push_back(std::move(executor));
  }
  suite.expect(mothershipLocalAuthorityRecoveryCohortRequestValid(cohort, &failure) && failure.empty(),
               "authority_recovery_requires_canonical_three_boundary_cohort");
  auto shortCohort = cohort; shortCohort.timeoutMilliseconds--;
  suite.expect(!mothershipLocalAuthorityRecoveryCohortRequestValid(shortCohort, &failure),
               "authority_recovery_rejects_timeout_below_supported_recovery_bound");
  auto invalidCohort = cohort; invalidCohort.executors[1].machineUUID = invalidCohort.executors[0].machineUUID;
  suite.expect(!mothershipLocalAuthorityRecoveryCohortRequestValid(invalidCohort, &failure),
               "authority_recovery_rejects_noncanonical_or_duplicate_machine_cohort");
  invalidCohort = cohort; invalidCohort.executors[2].boundaryUUID = invalidCohort.executors[1].boundaryUUID;
  suite.expect(!mothershipLocalAuthorityRecoveryCohortRequestValid(invalidCohort, &failure),
               "authority_recovery_rejects_duplicate_boundary_identity");

  MothershipLocalRecoveryWorkloadIdentity expectedWorkload = {};
  expectedWorkload.applicationID = 42;
  expectedWorkload.deploymentID = (uint64_t(42) << 48) | 7;
  expectedWorkload.stateful = true;
  expectedWorkload.shardGroups = 3;
  expectedWorkload.target = 3;
  expectedWorkload.targetBase = 3;
  auto dormantWorkload = expectedWorkload;
  dormantWorkload.target = 0;
  dormantWorkload.targetBase = 0;
  suite.expect(
      mothershipLocalRecoveryWorkloadCanRecoverTo(
          dormantWorkload, expectedWorkload) &&
          mothershipLocalRecoveryActiveDeploymentCountCoversRequired(5, 3),
      "authority_recovery_accepts_retained_workload_deficit_and_conservative_count");
  auto coldRestoredWorkload = dormantWorkload;
  coldRestoredWorkload.shardGroups = 0;
  suite.expect(
      mothershipLocalRecoveryWorkloadCanRecoverTo(
          coldRestoredWorkload, expectedWorkload),
      "authority_recovery_accepts_only_zero_target_stateful_cold_shard_derivation");
  auto expandedWorkload = expectedWorkload;
  expandedWorkload.target = 4;
  expandedWorkload.targetBase = 4;
  auto substitutedWorkload = dormantWorkload;
  ++substitutedWorkload.deploymentID;
  auto changedColdShards = coldRestoredWorkload;
  changedColdShards.shardGroups = 2;
  auto nonzeroColdTarget = coldRestoredWorkload;
  nonzeroColdTarget.target = 1;
  auto statelessColdRestore = coldRestoredWorkload;
  statelessColdRestore.stateful = false;
  suite.expect(
      !mothershipLocalRecoveryWorkloadCanRecoverTo(
          expandedWorkload, expectedWorkload) &&
          !mothershipLocalRecoveryWorkloadCanRecoverTo(
              substitutedWorkload, expectedWorkload) &&
          !mothershipLocalRecoveryWorkloadCanRecoverTo(
              changedColdShards, expectedWorkload) &&
          !mothershipLocalRecoveryWorkloadCanRecoverTo(
              nonzeroColdTarget, expectedWorkload) &&
          !mothershipLocalRecoveryWorkloadCanRecoverTo(
              statelessColdRestore, expectedWorkload) &&
          !mothershipLocalRecoveryActiveDeploymentCountCoversRequired(2, 3) &&
          !mothershipLocalRecoveryActiveDeploymentCountCoversRequired(3, 0),
      "authority_recovery_rejects_workload_expansion_substitution_or_missing_count");

  MothershipLocalAuthorityRecoveryCohortRequest terminalCohort = {};
  terminalCohort.admittedRuntime.workloads.push_back(expectedWorkload);
  ClusterStatusReport terminalReport = {};
  terminalReport.nApplications = 1;
  ApplicationStatusReport terminalApplication = {};
  terminalApplication.applicationID = expectedWorkload.applicationID;
  DeploymentStatusReport terminalDeployment = {};
  terminalDeployment.versionID = expectedWorkload.deploymentID & ((uint64_t(1) << 48) - 1);
  terminalDeployment.isStateful = expectedWorkload.stateful;
  terminalDeployment.nShardGroups = 0;
  terminalDeployment.nTarget = 0;
  terminalDeployment.nTargetBase = 0;
  terminalDeployment.nTargetSurge = 0;
  MothershipLocalRecoveryWorkloadIdentity parsedColdWorkload = {};
  suite.expect(
      !mothershipLocalRecoveryWorkloadIdentityFromReport(
          expectedWorkload.applicationID, terminalDeployment, parsedColdWorkload) &&
          mothershipLocalRecoveryWorkloadIdentityFromReport(
              expectedWorkload.applicationID, terminalDeployment, parsedColdWorkload, true) &&
          parsedColdWorkload.deploymentID == expectedWorkload.deploymentID &&
          !mothershipLocalRecoveryWorkloadIdentityValid(parsedColdWorkload),
      "authority_recovery_source_parser_allows_only_explicit_cold_stateful_identity");
  auto materializedColdDeployment = terminalDeployment;
  materializedColdDeployment.nDeployed = 1;
  auto nonNoneColdDeployment = terminalDeployment;
  nonNoneColdDeployment.state = DeploymentState::waitingToDeploy;
  auto runtimeBearingColdDeployment = terminalDeployment;
  runtimeBearingColdDeployment.containerRuntimes.push_back({0x1234, 1, 1, 1});
  suite.expect(
      !mothershipLocalRecoveryWorkloadIdentityFromReport(
          expectedWorkload.applicationID, materializedColdDeployment, parsedColdWorkload, true) &&
          !mothershipLocalRecoveryWorkloadIdentityFromReport(
              expectedWorkload.applicationID, nonNoneColdDeployment, parsedColdWorkload, true) &&
          !mothershipLocalRecoveryWorkloadIdentityFromReport(
              expectedWorkload.applicationID, runtimeBearingColdDeployment, parsedColdWorkload, true),
      "authority_recovery_source_parser_rejects_nonempty_non_none_or_runtime_cold_state");
  terminalApplication.deploymentReports.push_back(terminalDeployment);
  terminalReport.applicationReports.push_back(std::move(terminalApplication));
  suite.expect(!mothershipLocalRecoveryWorkloadsMatch(terminalCohort, terminalReport),
               "authority_recovery_terminal_report_rejects_cold_zero_shard_derivation");
  terminalCohort.protocolVersion =
      MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeSupersedingUpgradeVersion;
  suite.expect(mothershipLocalRecoveryWorkloadsCanRecoverTo(terminalCohort, terminalReport),
               "authority_recovery_v4_source_accepts_cold_zero_shard_derivation");
  terminalCohort.protocolVersion =
      MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeUpgradeVersion;
  suite.expect(!mothershipLocalRecoveryWorkloadsCanRecoverTo(terminalCohort, terminalReport),
               "authority_recovery_v3_source_rejects_cold_zero_shard_derivation");

  // The predecessor was admitted before any counts were known; they are known now.
  auto unknownWorkload = expectedWorkload;
  unknownWorkload.shardGroups = unknownWorkload.target = unknownWorkload.targetBase = 0;
  auto unknownCohort = terminalCohort;
  unknownCohort.protocolVersion =
      MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimePlanBoundSupersedingUpgradeVersion;
  unknownCohort.admittedRuntime.workloads[0] = unknownWorkload;
  auto countedReport = terminalReport;
  auto& countedDeployment = countedReport.applicationReports[0].deploymentReports[0];
  countedDeployment.nShardGroups = expectedWorkload.shardGroups;
  countedDeployment.nTarget = expectedWorkload.target;
  countedDeployment.nTargetBase = expectedWorkload.targetBase;
  suite.expect(mothershipLocalRecoveryWorkloadCanRecoverTo(expectedWorkload, unknownWorkload, true) &&
                   mothershipLocalRecoveryWorkloadsCanRecoverTo(unknownCohort, terminalReport) &&
                   mothershipLocalRecoveryWorkloadsCanRecoverTo(unknownCohort, countedReport),
               "authority_recovery_plan_bound_unknown_counts_can_be_superseded_once_known");
  unknownCohort.protocolVersion =
      MothershipLocalAuthorityRecoveryCohortRequest::admittedRuntimeSupersedingUpgradeVersion;
  suite.expect(!mothershipLocalRecoveryWorkloadsCanRecoverTo(unknownCohort, countedReport) &&
                   !mothershipLocalRecoveryWorkloadCanRecoverTo(expandedWorkload, expectedWorkload, true) &&
                   !mothershipLocalRecoveryWorkloadCanRecoverTo(substitutedWorkload, unknownWorkload, true),
               "authority_recovery_known_or_unbound_counts_still_reject_expansion");

  // The admitted set is compared deployment by deployment: another set with
  // the same number of workloads, or the same totals, is refused.
  auto admittedWorkloads = terminalCohort;
  auto siblingWorkload = expectedWorkload;
  siblingWorkload.applicationID += 1;
  siblingWorkload.deploymentID += uint64_t(1) << 48;
  siblingWorkload.target += 1;
  siblingWorkload.targetBase += 1;
  admittedWorkloads.admittedRuntime.workloads.push_back(siblingWorkload);
  auto reportOf = [&](const Vector<MothershipLocalRecoveryWorkloadIdentity>& workloads) {
    ClusterStatusReport report = {};
    report.nApplications = uint32_t(workloads.size());
    for (const auto& workload : workloads)
    {
      ApplicationStatusReport application = {};
      application.applicationID = workload.applicationID;
      DeploymentStatusReport deployment = terminalDeployment;
      deployment.versionID = workload.deploymentID & ((uint64_t(1) << 48) - 1);
      deployment.isStateful = workload.stateful;
      deployment.nShardGroups = workload.shardGroups;
      deployment.nTarget = workload.target;
      deployment.nTargetBase = workload.targetBase;
      deployment.nTargetSurge = workload.targetSurge;
      application.deploymentReports.push_back(deployment);
      report.applicationReports.push_back(application);
    }
    return report;
  };
  const auto& admitted = admittedWorkloads.admittedRuntime.workloads;
  suite.expect(mothershipLocalRecoveryWorkloadsMatch(admittedWorkloads, reportOf(admitted)) &&
                   mothershipLocalRecoveryWorkloadsMatch(admittedWorkloads, reportOf({admitted[1], admitted[0]})),
               "authority_recovery_accepts_the_admitted_workload_set_in_any_order");
  auto otherRelease = siblingWorkload, otherApplication = siblingWorkload;
  ++otherRelease.deploymentID;
  otherApplication.applicationID += 1;
  otherApplication.deploymentID += uint64_t(1) << 48;
  auto swappedFirst = expectedWorkload, swappedSecond = siblingWorkload;
  std::swap(swappedFirst.target, swappedSecond.target);
  std::swap(swappedFirst.targetBase, swappedSecond.targetBase);
  suite.expect(!mothershipLocalRecoveryWorkloadsMatch(admittedWorkloads, reportOf({expectedWorkload, otherRelease})) &&
                   !mothershipLocalRecoveryWorkloadsMatch(admittedWorkloads, reportOf({expectedWorkload, otherApplication})) &&
                   !mothershipLocalRecoveryWorkloadsMatch(admittedWorkloads, reportOf({expectedWorkload, expectedWorkload})) &&
                   !mothershipLocalRecoveryWorkloadsMatch(admittedWorkloads, reportOf({swappedFirst, swappedSecond})),
               "authority_recovery_rejects_another_workload_set_with_the_same_count");

  ClusterTopology recoveryTopology = {};
  recoveryTopology.version = cohort.topologyVersion;
  for (const auto& executor : cohort.executors)
  {
    ClusterMachine machine = {};
    machine.uuid = executor.machineUUID;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.backing = ClusterMachineBacking::owned;
    machine.lifetime = MachineLifetime::owned;
    machine.isBrain = true;
    recoveryTopology.machines.push_back(std::move(machine));
  }
  suite.expect(mothershipLocalAuthorityRecoveryTopologyMatches(cohort, recoveryTopology),
               "authority_recovery_accepts_admitted_exact_topology");
  recoveryTopology.version += 5;
  suite.expect(mothershipLocalAuthorityRecoveryTopologyMatches(cohort, recoveryTopology),
               "authority_recovery_accepts_newer_generation_with_exact_owned_vm_identities");
  recoveryTopology.version = cohort.topologyVersion - 1;
  suite.expect(!mothershipLocalAuthorityRecoveryTopologyMatches(cohort, recoveryTopology),
               "authority_recovery_rejects_topology_older_than_admission");
  recoveryTopology.version = cohort.topologyVersion + 5;
  recoveryTopology.machines[1].lifetime = MachineLifetime::reserved;
  suite.expect(!mothershipLocalAuthorityRecoveryTopologyMatches(cohort, recoveryTopology),
               "authority_recovery_rejects_newer_topology_with_boundary_ownership_drift");

  LocalRecoveryRequestV1Fixture legacyRequest;legacyRequest.value=cohort;
  String legacyRequestBytes,currentRequestBytes;
  BitseryEngine::serialize(legacyRequestBytes,legacyRequest);BitseryEngine::serialize(currentRequestBytes,cohort);
  suite.expect(legacyRequestBytes==currentRequestBytes,"local_recovery_v1_request_bytes_preserved");
  LocalRecoveryRecordV1Fixture legacy;legacy.request=legacyRequest;
  for(const auto& executor:cohort.executors) {
    MothershipLocalAuthorityRecoveryBoundaryProgress p;p.boundaryUUID=executor.boundaryUUID;
    legacy.boundaries.push_back(p);
  }
  String legacyBytes,currentBytes;BitseryEngine::serialize(legacyBytes,legacy);
  MothershipLocalAuthorityRecoveryCohortRecord decoded;
  suite.expect(BitseryEngine::deserializeSafe(legacyBytes,decoded) &&
      mothershipLocalAuthorityRecoveryCohortRecordValid(decoded,&failure),"local_recovery_reads_frozen_v1_record");
  BitseryEngine::serialize(currentBytes,decoded);
  suite.expect(currentBytes==legacyBytes && decoded.runtimeProgress.empty(),"local_recovery_v1_record_roundtrip_byte_exact");
  auto invalidRuntime=cohort;invalidRuntime.protocolVersion=2;
  suite.expect(!mothershipLocalAuthorityRecoveryCohortRequestValid(invalidRuntime,&failure),
               "local_runtime_repair_rejects_unbound_version_two_request");
  decoded.protocolVersion=2;
  suite.expect(!mothershipLocalAuthorityRecoveryCohortRecordValid(decoded,&failure),
               "local_runtime_repair_cannot_reinterpret_legacy_recovery_record");

  LocalRecoveryMemberGatewayFixture memberFixture = {};
  memberFixture.value.machineUUID = 0x51; memberFixture.value.runtimeRoot = "/root/prodigy"_ctv;
  memberFixture.value.installRequired = true;
  String fixtureBytes = {}, currentMemberBytes = {};
  MothershipLocalRecoveryRuntimeMember decodedMember = {};
  BitseryEngine::serialize(fixtureBytes,memberFixture);BitseryEngine::serialize(currentMemberBytes,memberFixture.value);
  suite.expect(fixtureBytes == currentMemberBytes && BitseryEngine::deserializeSafe(fixtureBytes,decodedMember) &&
                   decodedMember.machineUUID == 0x51 && decodedMember.installRequired,
               "local_recovery_member_keeps_empty_retired_gateway_inventory_slot");
  memberFixture.gatewayInventory = "{\"gateways\":2}"_ctv;
  fixtureBytes.clear();BitseryEngine::serialize(fixtureBytes,memberFixture);
  suite.expect(!BitseryEngine::deserializeSafe(fixtureBytes,decodedMember),
               "local_recovery_member_with_retired_gateway_inventory_fails_closed");
  LocalRecoveryIntentGatewayFixture intentFixture = {};
  intentFixture.value.upgradeOperationUUID = 0x61; intentFixture.value.members.push_back(memberFixture.value);
  String intentFixtureBytes = {}, currentIntentBytes = {};
  MothershipLocalRecoveryRuntimeIntent decodedIntent = {};
  BitseryEngine::serialize(intentFixtureBytes,intentFixture);BitseryEngine::serialize(currentIntentBytes,intentFixture.value);
  suite.expect(intentFixtureBytes == currentIntentBytes && BitseryEngine::deserializeSafe(intentFixtureBytes,decodedIntent) &&
                   decodedIntent.upgradeOperationUUID == 0x61 && decodedIntent.members.size() == 1,
               "local_recovery_intent_keeps_empty_retired_gateway_slot");
  intentFixture.gateways.resize(1);
  intentFixtureBytes.clear();BitseryEngine::serialize(intentFixtureBytes,intentFixture);
  suite.expect(!BitseryEngine::deserializeSafe(intentFixtureBytes,decodedIntent),
               "local_recovery_intent_with_retired_gateway_authority_fails_closed");

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
