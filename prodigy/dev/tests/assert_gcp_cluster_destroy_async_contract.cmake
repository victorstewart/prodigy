if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

include("${CMAKE_CURRENT_LIST_DIR}/require_cpp_method_steps.cmake")
file(READ "${PRODIGY_ROOT}/prodigy/iaas/iaas.h" iaas_source)
file(READ "${PRODIGY_ROOT}/prodigy/iaas/runtime/runtime.h" runtime_source)
file(READ "${PRODIGY_ROOT}/prodigy/iaas/gcp/gcp.h" gcp_source)
file(READ "${PRODIGY_ROOT}/prodigy/iaas/gcp/gcp.compute.transaction.h" compute_source)
file(READ "${PRODIGY_ROOT}/prodigy/iaas/gcp/gcp.cluster.destroy.h" destroy_source)
file(READ "${PRODIGY_ROOT}/prodigy/mothership/mothership.gcp.host.operations.h" mothership_operations_source)
file(READ "${PRODIGY_ROOT}/prodigy/mothership/mothership.cpp" mothership_source)

foreach(required
      "destroyClusterMachines(CoroutineStack *coro, const String& clusterUUID, uint32_t& destroyed, String& error,\n                                      const Vector<String>& skipCloudIDs = {}, bool *foundMachine = nullptr)")
   string(FIND "${iaas_source}" "${required}" found)
   if(found EQUAL -1)
      message(FATAL_ERROR "async copied-identity cluster-destroy provider contract missing: ${required}")
   endif()
endforeach()

foreach(required
      "provider cluster destroy coroutine required"
      "completedOwner->finishDelegatedOperation(delegate, true);"
      "applyPendingRuntimeEnvironment(completedDelegate);"
      "completedDelegate->hasActiveControlOperations() == false")
   string(FIND "${runtime_source}" "${required}" found)
   if(found EQUAL -1)
      message(FATAL_ERROR "runtime cluster-destroy suspension/reconfiguration guard missing: ${required}")
   endif()
endforeach()

# The destroy must hold a DelegatedOperation across its suspension and complete
# it afterwards, so a provider reconfiguration staged meanwhile applies only once
# the delegate has no active control operations.
require_cpp_method_steps(runtime_source
   "  void destroyClusterMachines(CoroutineStack *coro, const String& clusterUUID, uint32_t& destroyed, String& error,\n                              const Vector<String>& skipCloudIDs = {}, bool *foundMachine = nullptr) override"
   "DelegatedOperation operation(*this, delegate);"
   "delegate->destroyClusterMachines(coro, clusterUUID, destroyed, error, skipCloudIDs, foundMachine);"
   "co_await coro->suspendAtIndex(suspendIndex);"
   "operation.complete();")

# Own the exclusions before the first suspension, then pass them to the transaction.
require_cpp_method_steps(gcp_source "  void destroyClusterMachines("
   "prodigyOwnSweepExclusions(skipCloudIDs)"
   "co_await coro->suspendAtIndex(suspendIndex);"
   "GcpClusterDestroyTransaction transaction"
   "transaction.run(coro, targetClusterUUID, destroyed, failure, std::move(skipped), foundMachine);")

foreach(required
      "#include <prodigy/iaas/gcp/gcp.cluster.destroy.h>"
      "clusterDestroyOperations"
      "usesRefreshableBootstrapAccessToken()"
      "ProdigyHostDelayOperation::submission()")
   string(FIND "${gcp_source}" "${required}" found)
   if(found EQUAL -1)
      message(FATAL_ERROR "GCP provider cluster-destroy integration missing: ${required}")
   endif()
endforeach()

foreach(required
      "maximumRequestsPerWave = ProdigyHostHttpAdmission::defaultCapacity"
      "maximumPages = 256"
      "maximumInstances = 128'000"
      "maximumPageTokenBytes = 2048")
   string(FIND "${compute_source}${destroy_source}" "${required}" found)
   if(found EQUAL -1)
      message(FATAL_ERROR "bounded admission-aligned GCP cluster-destroy contract missing: ${required}")
   endif()
endforeach()

# Both discovery and the per-instance ownership recheck must validate labels.
foreach(parser IN ITEMS parseDiscoveryPage parseOwnership)
   require_cpp_method_steps(destroy_source "  static bool ${parser}(" "exactLabels(instance, clusterLabel)")
endforeach()

foreach(required
      "String clusterLabel;"
      "clusterLabel.assign(clusterUUID);"
      "compute.wait(coro, delayComplete)"
      "compute.submit(coro,"
      "compute.request(MultiCurlClient::Method::")
   string(FIND "${destroy_source}" "${required}" found)
   if(found EQUAL -1)
      message(FATAL_ERROR "GCP cluster-destroy Ring transaction contract missing: ${required}")
   endif()
endforeach()

foreach(source "${compute_source}" "${destroy_source}")
   foreach(forbidden
         "GcpHttp"
         "curl_"
         "usleep("
         "basics_log("
         "std::string "
         "std::vector"
         "std::unordered_")
      string(FIND "${source}" "${forbidden}" found)
      if(NOT found EQUAL -1)
         message(FATAL_ERROR "GCP cluster-destroy transaction contains forbidden blocking/logging/owning surface: ${forbidden}")
      endif()
   endforeach()
endforeach()

foreach(required
      "mothershipRunGcpClusterDestroyJob("
      "targetClusterUUID.assign(clusterUUID);"
      "prepareGcpRingRuntimeEnvironment"
      "runtime.run("
      "mothershipDestroyProviderClusterMachines(coro,")
   string(FIND "${mothership_operations_source}" "${required}" found)
   if(found EQUAL -1)
      message(FATAL_ERROR "Mothership GCP cluster-destroy host-Ring job missing: ${required}")
   endif()
endforeach()

foreach(forbidden
      "bool destroyClusterMachines(const String&"
      "bool destroyClusterMachines(String")
   string(FIND "${iaas_source}${gcp_source}" "${forbidden}" found)
   if(NOT found EQUAL -1)
      message(FATAL_ERROR "stale synchronous GCP cluster-destroy API remains: ${forbidden}")
   endif()
endforeach()

foreach(forbidden
      "provider->destroyClusterMachines("
      "gcp.destroyClusterMachines(")
   string(FIND "${mothership_source}" "${forbidden}" found)
   if(NOT found EQUAL -1)
      message(FATAL_ERROR "Mothership bypasses the GCP host-Ring cluster-destroy job: ${forbidden}")
   endif()
endforeach()

require_cpp_method_steps(mothership_operations_source "static inline bool mothershipRunCreatedSeedDestroyJob("
   "if (sweepClusterTag)"
   "(void)mothershipRunProviderClusterSweepJob("
   "cleanupDeadline - std::chrono::minutes(3)"
   "mothershipRunProviderMachineDestroyJob(")
string(FIND "${mothership_source}" "mothershipRunCreatedSeedDestroyJob(" found)
if(found EQUAL -1)
   message(FATAL_ERROR "GCP seed cleanup does not reserve time and prove exact seed-ID absence")
endif()
