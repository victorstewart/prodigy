if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Admission rejects useHostNetworkNamespace, and an application's own network
# namespace is not reachable at the test machines' 10.0.0.x addresses. Dev
# fixtures therefore never ask for the host namespace, and every application
# probe crosses a Mothership-registered wormhole: the netns harness's public
# endpoint, declared through the shared helper.
set(_tests "${PRODIGY_ROOT}/prodigy/dev/tests")
set(_violations "")

file(READ "${_tests}/prodigy_dev_discombobulator_artifact_helpers.sh" _helpers)
if(NOT _helpers MATCHES "\nPRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS=\\(--enable-fake-ipv4-boundary=1 --deploy-public-endpoint=1\\)\n"
   OR NOT _helpers MATCHES "\"routablePrefixUUID\": \"__HARNESS_PUBLIC_ROUTABLE_PREFIX_UUID__\"")
   string(APPEND _violations "\n  the shared public endpoint helper is missing")
endif()

file(READ "${_tests}/prodigy_dev_netns_harness.sh" _harness)
foreach(_required
      "harness_public_prefix_placeholder=__HARNESS_PUBLIC_ROUTABLE_PREFIX_UUID__"
      "fail \"application probes require --deploy-public-endpoint=1 or --deploy-skip-probe=1\""
      "local -a addresses=(\"\${upgrade_public_address}\")"
      "      deployed-one)")
   string(FIND "${_harness}" "${_required}" _at)
   if(_at EQUAL -1)
      string(APPEND _violations "\n  prodigy_dev_netns_harness.sh lacks: ${_required}")
   endif()
endforeach()
if(_harness MATCHES "addresses\\+=\\(\"10\\.0\\.0\\.")
   string(APPEND _violations "\n  prodigy_dev_netns_harness.sh probes machine addresses")
endif()

# Known stale, reported rather than fixed here: the manual ordinary
# qualification drives Mothership directly with a host-network plan and probes
# machine addresses. Remove it from this list when it moves to a wormhole.
set(_known_stale prodigy_dev_ordinary_qualification.sh)
file(GLOB _scripts "${_tests}/prodigy_dev_*.sh")
foreach(_script IN LISTS _scripts)
   get_filename_component(_name "${_script}" NAME)
   if(_name IN_LIST _known_stale OR _name STREQUAL "prodigy_dev_public_endpoint_unit.sh")
      continue()
   endif()
   file(READ "${_script}" _body)
   if(_body MATCHES "\"useHostNetworkNamespace\": *(true|\\$)"
      OR _body MATCHES "useHostNetworkNamespace: *(true|\\$)"
      OR _body MATCHES "probeTestCluster [^\n]*[ \"]10\\.0\\.0\\.[0-9]")
      string(APPEND _violations "\n  ${_name}: asks for the host network namespace or probes a machine address")
   endif()
   if(_body MATCHES "--deploy-ping-port=" AND NOT _name STREQUAL "prodigy_dev_netns_harness.sh"
      AND NOT _name STREQUAL "prodigy_dev_serial_upgrade_runtime_qualification.sh"
      AND NOT _body MATCHES "PRODIGY_DEV_PUBLIC_ENDPOINT_HARNESS_ARGS")
      string(APPEND _violations "\n  ${_name}: probes an application without the harness public endpoint")
   endif()
endforeach()

if(NOT _violations STREQUAL "")
   message(FATAL_ERROR "dev application fixtures must reach applications through a wormhole:${_violations}")
endif()
