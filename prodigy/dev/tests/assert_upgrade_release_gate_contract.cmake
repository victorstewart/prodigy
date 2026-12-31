if (NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Source contract for the permanent serial-upgrade release gate. A same-cluster
# rollout target must carry a passing qualification receipt for its exact
# source on every cluster that is not a disposable test cluster. This test
# fails if the gate is removed, weakened, or made overridable.

set(GATE "${PRODIGY_ROOT}/prodigy/upgrade.qualification.h")
set(MOTHERSHIP "${PRODIGY_ROOT}/prodigy/mothership/mothership.cpp")
file(READ "${GATE}" GATE_TEXT)
file(READ "${MOTHERSHIP}" MOTHERSHIP_TEXT)

function(require_text haystack needle label)
   string(FIND "${haystack}" "${needle}" OFFSET)
   if (OFFSET EQUAL -1)
      message(FATAL_ERROR "upgrade release gate contract: missing ${label}: ${needle}")
   endif()
endfunction()

function(count_text haystack needle out_var)
   set(_count 0)
   set(_rest "${haystack}")
   while (TRUE)
      string(FIND "${_rest}" "${needle}" _offset)
      if (_offset EQUAL -1)
         break()
      endif()
      math(EXPR _count "${_count} + 1")
      string(LENGTH "${needle}" _length)
      math(EXPR _offset "${_offset} + ${_length}")
      string(SUBSTRING "${_rest}" ${_offset} -1 _rest)
   endwhile()
   set(${out_var} ${_count} PARENT_SCOPE)
endfunction()

# Every required case stays required.
require_text("${GATE_TEXT}"
   "ProdigyUpgradeQualificationRequiredCases[] = {\n  \"serial-normal\",\n  \"follower-link-flap\",\n  \"controller-crash\",\n};"
   "exact required qualification case list")

# The receipt binds the exact pair and a zero-failure result.
foreach (NEEDLE IN ITEMS
      "receipt.probeFailures != 0"
      "receipt.probeSamples == 0"
      "receipt.followerTransitions < 2"
      "receipt.targetBundleSHA256 != pair.targetBundleSHA256"
      "receipt.targetContractSHA256 != pair.targetContractSHA256"
      "receipt.targetReleaseID != pair.targetReleaseID"
      "receipt.sourceBundleSHA256 != pair.sourceBundleSHA256"
      "receipt.sourceContractSHA256 != pair.sourceContractSHA256"
      "receipt.sourceReleaseID != pair.sourceReleaseID"
      "receipt.scenarioVersion != ProdigyUpgradeQualificationScenarioVersion"
      "for (const char *caseName : ProdigyUpgradeQualificationRequiredCases)"
      "if (verdict.probeFailures != 0) return fail(")
   require_text("${GATE_TEXT}" "${NEEDLE}" "gate check")
endforeach()

# The evaluator keeps the in-place evidence: both workers, unchanged
# processes and containers, and the balancer handoff phase on every machine.
foreach (NEEDLE IN ITEMS
      "ProdigyUpgradeQualificationMinimumWorkers = 2;"
      "if (input.expectedWorkers < ProdigyUpgradeQualificationMinimumWorkers)"
      "if (issuedWorkers.size() != input.expectedWorkers) return fail("
      "if (!crashed && (before->pid != after->pid || before->startTime != after->startTime))"
      "if (!controllerCrash && input.containersFinal != input.containersBaseline)"
      "if (input.handoffs.size() != input.machineAddresses.size()) return fail("
      "(phase != Phase::verified && phase != Phase::committed))")
   require_text("${GATE_TEXT}" "${NEEDLE}" "in-place evidence check")
endforeach()

# A lost record fails the qualification. Mothership journals the start of each
# probe, fault and master sample before it happens, and no caller may ignore a
# record that could not be written.
foreach (NEEDLE IN ITEMS
      "if (!prodigyUpgradeQualificationJournalWhole(*journal)) return fail("
      "if (probeStarts.unfinished(input.updateDispatchedAtMs, input.completionObservedAtMs))"
      "if (masterStarts.unfinished(input.updateDispatchedAtMs, INT64_MAX))"
      "if (faultStarts.unfinished(0, input.completionObservedAtMs)) return fail(")
   require_text("${GATE_TEXT}" "${NEEDLE}" "lost evidence check")
endforeach()
require_text("${MOTHERSHIP_TEXT}" "[[nodiscard]] static bool appendUpgradeQualificationJournal(" "checked journal writer")
string(REGEX MATCH "\\(void\\)[ ]*(append|start|finish|journal)UpgradeQualification" IGNORED_RECORD "${MOTHERSHIP_TEXT}")
if (IGNORED_RECORD)
   message(FATAL_ERROR "upgrade release gate contract: a caller ignores a lost journal record: ${IGNORED_RECORD}")
endif()
function(require_order first second label)
   string(FIND "${MOTHERSHIP_TEXT}" "${first}" _first)
   string(FIND "${MOTHERSHIP_TEXT}" "${second}" _second)
   if (_first EQUAL -1 OR _second EQUAL -1 OR NOT _first LESS _second)
      message(FATAL_ERROR "upgrade release gate contract: ${label} is not journaled before it starts")
   endif()
endfunction()
require_order("cluster, \"probes\", probeID, probeStartedMs" "const bool probed = " "a probe")

# Every command that injects a fault writes its start before the provider acts
# and its result afterwards.
function(require_journaled_fault handler provider_call)
   string(FIND "${MOTHERSHIP_TEXT}" "  void ${handler}(int argc, char *argv[])\n  {" _begin)
   if (_begin EQUAL -1)
      message(FATAL_ERROR "upgrade release gate contract: missing fault command ${handler}")
   endif()
   string(SUBSTRING "${MOTHERSHIP_TEXT}" ${_begin} -1 _body)
   string(FIND "${_body}" "\n  }\n" _end)
   string(SUBSTRING "${_body}" 0 ${_end} _body)
   string(FIND "${_body}" "startUpgradeQualificationObservation(cluster, \"faults\", faultID, faultStartedMs, failure)" _start)
   string(FIND "${_body}" "${provider_call}" _provider)
   string(FIND "${_body}" "finishUpgradeQualificationFault(cluster, faultID" _finish)
   if (_start EQUAL -1 OR NOT _start LESS _provider OR NOT _provider LESS _finish)
      message(FATAL_ERROR "upgrade release gate contract: ${handler} does not journal its fault before and after the provider call")
   endif()
endfunction()
require_journaled_fault(runFaultTestClusterContainerKill "mothershipRunVirtualDatacenterProvider(")
require_journaled_fault(runFaultTestClusterManagementEndpoint "mothershipRunVirtualDatacenterProvider(")
require_journaled_fault(runFaultTestCluster "mothershipFaultVirtualDatacenterProvider(")
require_journaled_fault(runArmTestWorkerExecFault "mothershipRunVirtualDatacenterProvider(")
require_journaled_fault(runFaultTestClusterMemberStorage "mothershipRunVirtualDatacenterProvider(")
require_text("${GATE_TEXT}"
   "const bool baseline = observedFor == dispatch && observedAtMs <= uint64_t(input.updateDispatchedAtMs);"
   "baseline bound to its dispatch")
require_text("${MOTHERSHIP_TEXT}" "const bool qualifying = hasUpgradeCluster && upgradeQualificationKept(upgradeCluster);"
   "qualification case recognized before the dispatch")
foreach (NEEDLE IN ITEMS "the qualification baseline is not recorded" "the qualification dispatch is not recorded")
   require_text("${MOTHERSHIP_TEXT}" "${NEEDLE}\\n\");\n          exit(EXIT_FAILURE);" "stop before an unrecorded dispatch")
endforeach()
require_order("journal(\"master\", start);" "const bool pulled = pullUpgradeRolloutReport(" "a master sample")

# Mothership calls the gate from both planUpgrade and updateProdigy, and the
# only exemption is a registered disposable test cluster.
require_text("${MOTHERSHIP_TEXT}" "return prodigyRequireUpgradeQualification(targetBundlePath, pair, &failure);" "gate call")
require_text("${MOTHERSHIP_TEXT}"
   "cluster.deploymentMode == MothershipClusterDeploymentMode::test && cluster.test.specified)\n      return true;"
   "test-cluster-only exemption")
count_text("${MOTHERSHIP_TEXT}" "!requireSerialUpgradeQualification(" GATE_CALLS)
if (NOT GATE_CALLS EQUAL 2)
   message(FATAL_ERROR "upgrade release gate contract: planUpgrade and updateProdigy must both call the gate (found ${GATE_CALLS})")
endif()
require_text("${MOTHERSHIP_TEXT}" "if (!queryOnly && !requireSerialUpgradeQualification(" "planUpgrade gate")
require_text("${MOTHERSHIP_TEXT}" "basics_log(\"updateProdigy rejected by release gate: %s\\n\"" "updateProdigy gate")
count_text("${MOTHERSHIP_TEXT}" "return true;\n    ProdigyUpgradeQualificationPair pair = {};" EXEMPTIONS)
if (NOT EXEMPTIONS EQUAL 1)
   message(FATAL_ERROR "upgrade release gate contract: the gate helper must have exactly one exemption branch")
endif()

# No override: the gate helper and header read no environment and no flag.
string(FIND "${MOTHERSHIP_TEXT}" "bool requireSerialUpgradeQualification(" HELPER_START)
string(FIND "${MOTHERSHIP_TEXT}" "void runPlanUpgrade(int argc, char *argv[])" HELPER_END)
if (HELPER_START EQUAL -1 OR HELPER_END EQUAL -1 OR NOT HELPER_END GREATER HELPER_START)
   message(FATAL_ERROR "upgrade release gate contract: gate helper must precede planUpgrade")
endif()
math(EXPR HELPER_LENGTH "${HELPER_END} - ${HELPER_START}")
string(SUBSTRING "${MOTHERSHIP_TEXT}" ${HELPER_START} ${HELPER_LENGTH} HELPER_TEXT)
foreach (FORBIDDEN IN ITEMS "getenv" "secure_getenv" "environ" "argv" "--skip" "--allow" "--force" "--unqualified" "override")
   string(FIND "${HELPER_TEXT}" "${FORBIDDEN}" OFFSET)
   if (NOT OFFSET EQUAL -1)
      message(FATAL_ERROR "upgrade release gate contract: gate helper contains override surface '${FORBIDDEN}'")
   endif()
   string(FIND "${GATE_TEXT}" "${FORBIDDEN}" OFFSET)
   if (NOT OFFSET EQUAL -1 AND NOT FORBIDDEN STREQUAL "override" AND NOT FORBIDDEN STREQUAL "environ")
      message(FATAL_ERROR "upgrade release gate contract: gate header contains override surface '${FORBIDDEN}'")
   endif()
endforeach()
foreach (FORBIDDEN IN ITEMS "QUALIFICATION_SKIP" "SKIP_QUALIFICATION" "UNQUALIFIED_UPGRADE" "skip-qualification" "skipQualification")
   string(FIND "${MOTHERSHIP_TEXT}${GATE_TEXT}" "${FORBIDDEN}" OFFSET)
   if (NOT OFFSET EQUAL -1)
      message(FATAL_ERROR "upgrade release gate contract: override surface '${FORBIDDEN}' exists")
   endif()
endforeach()

# Zero exceptions. The gate admits a same-cluster target only through a
# receipt set for its exact source; no source digest, release, operator
# acknowledgement or journaled hop can stand in for one. The helper keeps its
# exact signature and exactly three returns: not a same-cluster rollout, the
# registered test cluster, and the receipt check itself.
require_text("${HELPER_TEXT}"
   "bool requireSerialUpgradeQualification(const char *clusterTarget,\n                                                const String& targetBundlePath,\n                                                const ProdigyApprovedUpgradeBundle& targetBundle,\n                                                const String& sourceBundleSHA256,\n                                                const String& sourceContractSHA256,\n                                                const String& sourceReleaseID,\n                                                String& failure)\n  {"
   "exact gate helper signature")
count_text("${HELPER_TEXT}" "return " HELPER_RETURNS)
if (NOT HELPER_RETURNS EQUAL 3)
   message(FATAL_ERROR "upgrade release gate contract: the gate helper must have exactly three returns (found ${HELPER_RETURNS})")
endif()
string(TOLOWER "${HELPER_TEXT}" HELPER_LOWER)
string(TOLOWER "${GATE_TEXT}" GATE_LOWER)
foreach (FORBIDDEN IN ITEMS "bootstrap" "acknowledg" "exception" "waive" "grandfather" "legacy" "pinned")
   foreach (REGION IN ITEMS HELPER_LOWER GATE_LOWER)
      string(FIND "${${REGION}}" "${FORBIDDEN}" OFFSET)
      if (NOT OFFSET EQUAL -1)
         message(FATAL_ERROR "upgrade release gate contract: exception path '${FORBIDDEN}' in ${REGION}")
      endif()
   endforeach()
endforeach()
string(REPEAT "[0-9a-fA-F]" 64 HEX64)
foreach (REGION IN ITEMS HELPER_TEXT GATE_TEXT)
   string(REGEX MATCH "${HEX64}" DIGEST_LITERAL "${${REGION}}")
   if (DIGEST_LITERAL)
      message(FATAL_ERROR "upgrade release gate contract: digest literal ${DIGEST_LITERAL} in ${REGION}")
   endif()
endforeach()
string(TOLOWER "${MOTHERSHIP_TEXT}" MOTHERSHIP_LOWER)
foreach (FORBIDDEN IN ITEMS "acknowledge-bootstrap" "acknowledge-source" "acknowledge-unqualified" "bootstrap-hop"
      "bootstraphop" "bootstrapacknowledg" "upgradebootstrap" "upgrade_bootstrap" "qualificationexception"
      "qualification-exception" "upgradeexception" "gateexception")
   string(FIND "${MOTHERSHIP_LOWER}" "${FORBIDDEN}" OFFSET)
   if (NOT OFFSET EQUAL -1)
      message(FATAL_ERROR "upgrade release gate contract: exception path '${FORBIDDEN}' exists in Mothership")
   endif()
endforeach()
# Both call sites pass only the cluster, the bundles and the failure sink.
require_text("${MOTHERSHIP_TEXT}"
   "!requireSerialUpgradeQualification(argv[0], targetBundlePath, targetBundle, sourceBundle.bundleSHA256,\n                                                         sourceBundle.contract.contractSHA256,\n                                                         sourceBundle.contract.releaseID, failure))"
   "exact planUpgrade gate call")
require_text("${MOTHERSHIP_TEXT}"
   "!requireSerialUpgradeQualification(argv[0], bundlePath, approvedBundle, admission.sourceBundleSHA256,\n                                           admission.sourceContractSHA256, admission.sourceReleaseID, failure))"
   "exact updateProdigy gate call")

# SSH logs cannot observe the separate admitted-update socket. Keep both
# callers fail-closed and check the exit precedes construction of the frame.
require_text("${MOTHERSHIP_TEXT}" [[if (failure.empty()) (void)requireSupportedUpgradeKernels(hasUpgradeCluster ? &upgradeCluster : nullptr, failure);
    MothershipUpgradePlan plan = mothershipPlanUpgrade(targetBundle.contract, input);
    if (!failure.empty())
    {
      plan.eligible = false;
      plan.path = MothershipUpgradePath::reject;]] "planUpgrade kernel rejection")
string(FIND "${MOTHERSHIP_TEXT}" "void runUpdateProdigy(" UPDATE_START)
string(FIND "${MOTHERSHIP_TEXT}" [[if (!requireSupportedUpgradeKernels(hasUpgradeCluster ? &upgradeCluster : nullptr, failure))
    {
      basics_log("updateProdigy rejected by upgrade admission: %s\n", failure.c_str());
      exit(EXIT_FAILURE);
    }]] KERNEL_REJECTION)
string(FIND "${MOTHERSHIP_TEXT}" "Message::construct(socket.wBuffer, MothershipTopic::updateProdigyAdmitted," UPDATE_FRAME)
if (UPDATE_START EQUAL -1 OR NOT KERNEL_REJECTION GREATER UPDATE_START OR NOT UPDATE_FRAME GREATER KERNEL_REJECTION)
   message(FATAL_ERROR "upgrade release gate contract: updateProdigy must reject unsupported kernels before dispatch")
endif()
