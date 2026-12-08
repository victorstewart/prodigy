if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Dev harness fixtures deploy generic workloads. Application IDs 1-10 are
# production MeshRegistry applications whose plans must pass production
# admission contracts (Nametag, app 6, rejects generic test plans), so every
# fixture takes its ID from the shared helper. A line that deliberately runs a
# real production binary marks itself with "# production ".
set(_tests "${PRODIGY_ROOT}/prodigy/dev/tests")
file(READ "${_tests}/prodigy_dev_discombobulator_artifact_helpers.sh" _helpers)
string(REGEX MATCH "\nPRODIGY_DEV_HARNESS_APPLICATION_ID_BASE=([0-9]+)\n" _base_line "${_helpers}")
if(NOT _base_line OR CMAKE_MATCH_1 LESS 11)
   message(FATAL_ERROR "the harness application ID base must sit above the production MeshRegistry IDs 1-10")
endif()

file(GLOB _scripts "${_tests}/prodigy_dev_*.sh")
set(_violations "")
foreach(_script IN LISTS _scripts)
   file(STRINGS "${_script}" _lines)
   get_filename_component(_name "${_script}" NAME)
   foreach(_line IN LISTS _lines)
      if(_line MATCHES "# production ")
         continue()
      endif()
      if(_line MATCHES "^[ \t]*(local[ \t]+)?[A-Za-z_]*app(lication)?_id=[0-9]"
         OR _line MATCHES "applicationReport [^ ]+ \"?(DNS|Pulse|Hot|Cold|Radar|Nametag|Telnyx|AppleNotifs|Truth)\"?( |$)"
         OR _line MATCHES "--deploy-report-application=\"?(DNS|Pulse|Hot|Cold|Radar|Nametag|Telnyx|AppleNotifs|Truth)\"?( |$)"
         OR _line MATCHES "appID=6 ")
         string(APPEND _violations "\n  ${_name}: ${_line}")
      endif()
      # A plan names its application as ${application:<Name>}; Mothership
      # derives the numeric ID and rejects a numeric config.applicationID.
      # Quoted JSON/Python keys never carry a number or a shell variable, and a
      # jq config object never binds one. Reservation requests use unquoted jq
      # keys outside a config object or requestedApplicationID.
      if(_line MATCHES "[\"']applicationID[\"'][ \t]*:[ \t]*(\\$|[0-9])"
         OR _line MATCHES "config:{[^}]*applicationID:[ \t]*(\\$|[0-9])")
         string(APPEND _violations "\n  ${_name}: numeric applicationID in a plan: ${_line}")
      endif()
   endforeach()
endforeach()

# A script that deploys a harness ID directly through Mothership, rather than
# through the netns harness, must reserve it first.
foreach(_script IN LISTS _scripts)
   file(READ "${_script}" _body)
   get_filename_component(_name "${_script}" NAME)
   if(_body MATCHES "prodigy_dev_harness_application_id" AND _body MATCHES "\"[ \t]+deploy[ \t]+\""
      AND NOT _body MATCHES "\nif ! prodigy_dev_reserve_harness_application ")
      string(APPEND _violations "\n  ${_name}: deploys a harness application ID without prodigy_dev_reserve_harness_application")
   endif()
endforeach()

if(NOT _violations STREQUAL "")
   message(FATAL_ERROR "dev harness fixtures must use prodigy_dev_harness_application_id/name, not production MeshRegistry applications:${_violations}")
endif()
