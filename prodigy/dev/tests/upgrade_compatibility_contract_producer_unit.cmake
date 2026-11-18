if (NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

set(GENERATOR "${PRODIGY_ROOT}/prodigy/dev/write_upgrade_compatibility_contract.cmake")
if (NOT EXISTS "${GENERATOR}")
   message(FATAL_ERROR "upgrade contract generator is missing")
endif()

set(WORK "${CMAKE_CURRENT_BINARY_DIR}/upgrade-compatibility-contract-producer-unit")
file(REMOVE_RECURSE "${WORK}")
file(MAKE_DIRECTORY "${WORK}")
set(PRODIGY_BINARY "${WORK}/prodigy")
set(MOTHERSHIP_BINARY "${WORK}/mothership")
file(WRITE "${PRODIGY_BINARY}" "fake prodigy bytes\n")
file(WRITE "${MOTHERSHIP_BINARY}" "fake mothership bytes\n")
file(SHA256 "${PRODIGY_BINARY}" PRODIGY_SHA256)
file(SHA256 "${MOTHERSHIP_BINARY}" MOTHERSHIP_SHA256)

# These fixtures isolate contract admission. The registered two-release state
# test executes the production persistence owners independently.
file(READ "${PRODIGY_ROOT}/prodigy/version.h" version_header)
string(REGEX MATCH "ProdigyBinaryVersion = ([0-9]+);" _line "${version_header}")
set(current_number "${CMAKE_MATCH_1}")
math(EXPR previous_number "${current_number} - 1")
set(TEST_SOURCE_CONTRACT "${WORK}/source-contract.json")
file(WRITE "${TEST_SOURCE_CONTRACT}" [=[{"releaseID":"v0.4.12","binaryVersion":"0.4.12","prodigySHA256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mothershipSHA256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]=])
file(SHA256 "${TEST_SOURCE_CONTRACT}" TEST_CONTRACT_SHA)
file(WRITE "${WORK}/writer" "#!/bin/sh\ncase \"\$1\" in version) echo ${previous_number};; write|write-registration) echo record > \"\$2\";; read-registration) test -s \"\$2\";; *) exit 2;; esac\n")
file(WRITE "${WORK}/reader" "#!/bin/sh\ncase \"\$1\" in version) echo ${current_number};; read-mutate-reopen|read-registration) test -s \"\$2\";; write-registration) echo registration > \"\$2\";; *) exit 2;; esac\n")
file(CHMOD "${WORK}/writer" "${WORK}/reader" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
set(TEST_READER "${WORK}/reader")
function(run_generator name policy expect_success)
   set(output "${WORK}/${name}.json")
   set(command
      "-DPRODIGY_BINARY=${PRODIGY_BINARY}"
      "-DMOTHERSHIP_BINARY=${MOTHERSHIP_BINARY}"
      "-DARCHITECTURE=aarch64"
      "-DOUTPUT=${output}")
   if (NOT policy STREQUAL "")
      list(APPEND command "-DRELEASE_POLICY=${policy}" "-DTRANSITION_SOURCE_CONTRACT=${TEST_SOURCE_CONTRACT}"
           "-DTRANSITION_SOURCE_UNIT=${WORK}/writer" "-DTRANSITION_TARGET_UNIT=${TEST_READER}")
   endif()
   execute_process(COMMAND "${CMAKE_COMMAND}" ${command} -P "${GENERATOR}"
                   RESULT_VARIABLE result OUTPUT_VARIABLE stdout ERROR_VARIABLE stderr)
   if (expect_success AND NOT result EQUAL 0)
      message(FATAL_ERROR "${name} unexpectedly failed: ${stdout}${stderr}")
   endif()
   if (NOT expect_success AND (result EQUAL 0 OR EXISTS "${output}"))
      message(FATAL_ERROR "${name} unexpectedly succeeded or left a qualified contract")
   endif()
   set(${name}_OUTPUT "${output}" PARENT_SCOPE)
endfunction()

run_generator(default "" TRUE)
file(READ "${default_OUTPUT}" DEFAULT_CONTRACT)
string(JSON DEFAULT_RELEASE GET "${DEFAULT_CONTRACT}" releaseID)
string(JSON DEFAULT_DISPOSITION GET "${DEFAULT_CONTRACT}" disposition)
string(JSON DEFAULT_PRODIGY_SHA GET "${DEFAULT_CONTRACT}" prodigySHA256)
string(JSON DEFAULT_MOTHERSHIP_SHA GET "${DEFAULT_CONTRACT}" mothershipSHA256)
string(JSON DEFAULT_IDENTITY_MODE GET "${DEFAULT_CONTRACT}" transportIdentityMode)
string(JSON DEFAULT_AXIS GET "${DEFAULT_CONTRACT}" compatibility wire)
string(JSON DEFAULT_RETIREMENT_READER GET "${DEFAULT_CONTRACT}" containerRetirementJournalVersion)
if (NOT DEFAULT_RELEASE STREQUAL "local-build-unqualified" OR NOT DEFAULT_DISPOSITION STREQUAL "unsupported" OR
    NOT DEFAULT_IDENTITY_MODE STREQUAL "unsupported" OR NOT DEFAULT_AXIS STREQUAL "unknown" OR NOT DEFAULT_PRODIGY_SHA STREQUAL PRODIGY_SHA256 OR
    NOT DEFAULT_MOTHERSHIP_SHA STREQUAL MOTHERSHIP_SHA256 OR NOT DEFAULT_RETIREMENT_READER EQUAL 4)
   message(FATAL_ERROR "default producer contract is not fail-closed or does not bind computed component hashes")
endif()

set(POLICY "${WORK}/qualified-policy.json")
file(WRITE "${POLICY}" [=[{
  "manifestVersion": 1,
  "releaseID": "v0.4.13",
  "binaryVersion": "0.4.13",
  "architecture": "aarch64",
  "disposition": "same-cluster-rollout",
  "compatibility": {
    "wire": "compatible",
    "persistentState": "compatible",
    "authorityState": "compatible",
    "transportTrust": "compatible",
    "containerProtocol": "compatible",
    "dataPlane": "compatible",
    "appState": "compatible"
  },
  "supportedSourceReleaseIDs": ["v0.4.12"],
  "sourceContracts": [{
    "releaseID": "v0.4.12",
    "contractSHA256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "prodigySHA256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "mothershipSHA256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  }],
  "minimumHealthyBrains": 3,
  "requiredFreeBytes": 4096,
  "rollbackMode": "forward-only",
  "transportIdentityMode": "preserveClusterIdentity",
  "migrationProtocolVersion": "1"
}]=])
file(READ "${POLICY}" policy_with_placeholder)
string(REPLACE "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "${TEST_CONTRACT_SHA}" policy_with_predecessor "${policy_with_placeholder}")
file(WRITE "${POLICY}" "${policy_with_predecessor}")
set(TEST_READER "${WORK}/missing-reader")
run_generator(unqualified_missing_reader "${POLICY}" FALSE)
set(TEST_READER "${WORK}/writer")
run_generator(unqualified_self_transition "${POLICY}" FALSE)
file(WRITE "${WORK}/broken-reader" "#!/bin/sh\ncase \"\$1\" in version) echo ${current_number};; *) exit 1;; esac\n")
file(CHMOD "${WORK}/broken-reader" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
set(TEST_READER "${WORK}/broken-reader")
file(WRITE "${WORK}/unqualified_reader_failure.json" "stale qualified output")
run_generator(unqualified_reader_failure "${POLICY}" FALSE)
set(TEST_READER "${WORK}/reader")
file(WRITE "${WORK}/stale-source.json" "${policy_with_placeholder}")
run_generator(unqualified_stale_source "${WORK}/stale-source.json" FALSE)
run_generator(qualified "${POLICY}" TRUE)
file(READ "${qualified_OUTPUT}" QUALIFIED_CONTRACT)
string(JSON QUALIFIED_RELEASE GET "${QUALIFIED_CONTRACT}" releaseID)
string(JSON QUALIFIED_DISPOSITION GET "${QUALIFIED_CONTRACT}" disposition)
string(JSON QUALIFIED_PRODIGY_SHA GET "${QUALIFIED_CONTRACT}" prodigySHA256)
string(JSON QUALIFIED_MOTHERSHIP_SHA GET "${QUALIFIED_CONTRACT}" mothershipSHA256)
string(JSON QUALIFIED_SOURCE GET "${QUALIFIED_CONTRACT}" sourceContracts 0 releaseID)
string(JSON QUALIFIED_IDENTITY_MODE GET "${QUALIFIED_CONTRACT}" transportIdentityMode)
string(JSON QUALIFIED_MINIMUM GET "${QUALIFIED_CONTRACT}" minimumHealthyBrains)
string(JSON QUALIFIED_RETIREMENT_READER GET "${QUALIFIED_CONTRACT}" containerRetirementJournalVersion)
if (NOT QUALIFIED_RELEASE STREQUAL "v0.4.13" OR NOT QUALIFIED_DISPOSITION STREQUAL "same-cluster-rollout" OR
    NOT QUALIFIED_PRODIGY_SHA STREQUAL PRODIGY_SHA256 OR NOT QUALIFIED_MOTHERSHIP_SHA STREQUAL MOTHERSHIP_SHA256 OR
    NOT QUALIFIED_IDENTITY_MODE STREQUAL "preserveClusterIdentity" OR NOT QUALIFIED_SOURCE STREQUAL "v0.4.12" OR NOT QUALIFIED_MINIMUM EQUAL 3 OR
    NOT QUALIFIED_RETIREMENT_READER EQUAL DEFAULT_RETIREMENT_READER)
   message(FATAL_ERROR "qualified producer contract does not preserve policy semantics and computed hashes")
endif()

file(READ "${POLICY}" POLICY_TEXT)
string(JSON MISSING_IDENTITY_MODE REMOVE "${POLICY_TEXT}" transportIdentityMode)
file(WRITE "${WORK}/missing-identity-mode.json" "${MISSING_IDENTITY_MODE}")
run_generator(missing_identity_mode "${WORK}/missing-identity-mode.json" FALSE)
foreach (mode IN ITEMS unknown rotateCA unsupported)
   string(REPLACE "preserveClusterIdentity" "${mode}" BAD_IDENTITY_MODE "${POLICY_TEXT}")
   file(WRITE "${WORK}/bad-identity-${mode}.json" "${BAD_IDENTITY_MODE}")
   run_generator(bad_identity_${mode} "${WORK}/bad-identity-${mode}.json" FALSE)
endforeach()

string(REPLACE "\"architecture\": \"aarch64\"" "\"architecture\": \"x86_64\"" BAD_ARCHITECTURE "${POLICY_TEXT}")
file(WRITE "${WORK}/bad-architecture.json" "${BAD_ARCHITECTURE}")
run_generator(bad_architecture "${WORK}/bad-architecture.json" FALSE)

string(REPLACE "\"wire\": \"compatible\"" "\"wire\": \"unknown\"" BAD_AXIS "${POLICY_TEXT}")
file(WRITE "${WORK}/bad-axis.json" "${BAD_AXIS}")
run_generator(bad_axis "${WORK}/bad-axis.json" FALSE)

string(REPLACE "\"releaseID\": \"v0.4.12\"" "\"releaseID\": \"v0.4.11\"" BAD_SOURCE "${POLICY_TEXT}")
file(WRITE "${WORK}/bad-source.json" "${BAD_SOURCE}")
run_generator(bad_source "${WORK}/bad-source.json" FALSE)

string(REPLACE "  \"migrationProtocolVersion\": \"1\"" "  \"migrationProtocolVersion\": \"1\",\n  \"prodigySHA256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"" BAD_TARGET_HASH "${POLICY_TEXT}")
file(WRITE "${WORK}/bad-target-hash.json" "${BAD_TARGET_HASH}")
run_generator(bad_target_hash "${WORK}/bad-target-hash.json" FALSE)

string(REPLACE "v0.4.13" "v0.4.13;unexpected" BAD_TEXT "${POLICY_TEXT}")
file(WRITE "${WORK}/bad-text.json" "${BAD_TEXT}")
run_generator(bad_text "${WORK}/bad-text.json" FALSE)

string(REPLACE "same-cluster-rollout" "new-cluster-required" NEW_CLUSTER "${POLICY_TEXT}")
string(REPLACE "\"wire\": \"compatible\"" "\"wire\": \"incompatible\"" NEW_CLUSTER "${NEW_CLUSTER}")
file(WRITE "${WORK}/new-cluster.json" "${NEW_CLUSTER}")
run_generator(new_cluster "${WORK}/new-cluster.json" TRUE)

string(REPLACE "same-cluster-rollout" "same-cluster-cohort-recovery" COHORT_RECOVERY "${POLICY_TEXT}")
string(REPLACE "\"wire\": \"compatible\"" "\"wire\": \"incompatible\"" COHORT_RECOVERY "${COHORT_RECOVERY}")
file(WRITE "${WORK}/cohort-recovery.json" "${COHORT_RECOVERY}")
run_generator(cohort_recovery "${WORK}/cohort-recovery.json" TRUE)
file(READ "${cohort_recovery_OUTPUT}" COHORT_RECOVERY_CONTRACT)
string(JSON COHORT_RECOVERY_DISPOSITION GET "${COHORT_RECOVERY_CONTRACT}" disposition)
string(JSON COHORT_RECOVERY_WIRE GET "${COHORT_RECOVERY_CONTRACT}" compatibility wire)
if (NOT COHORT_RECOVERY_DISPOSITION STREQUAL "same-cluster-cohort-recovery" OR
    NOT COHORT_RECOVERY_WIRE STREQUAL "incompatible")
   message(FATAL_ERROR "cohort recovery producer contract does not preserve the qualified wire-incompatible disposition")
endif()

string(REPLACE "\"minimumHealthyBrains\": 3" "\"minimumHealthyBrains\": 2" COHORT_TOO_FEW "${COHORT_RECOVERY}")
file(WRITE "${WORK}/cohort-too-few-brains.json" "${COHORT_TOO_FEW}")
run_generator(cohort_too_few_brains "${WORK}/cohort-too-few-brains.json" FALSE)

string(REPLACE "\"authorityState\": \"compatible\"" "\"authorityState\": \"incompatible\"" COHORT_BAD_AUTHORITY "${COHORT_RECOVERY}")
file(WRITE "${WORK}/cohort-bad-authority.json" "${COHORT_BAD_AUTHORITY}")
run_generator(cohort_bad_authority "${WORK}/cohort-bad-authority.json" FALSE)

file(REMOVE_RECURSE "${WORK}")
