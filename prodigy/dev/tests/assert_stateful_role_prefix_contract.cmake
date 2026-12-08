if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Mothership derives every stateful mesh role prefix from the application:
# clients in slot 1, siblings 2, cousins 3, seeding 4 and sharding 5 (none
# under neverShard). It rejects a deployment plan whose stateful section names
# any of them, so no dev harness, fixture or example plan may write one, and
# the retired dev helper that computed them must not return.
set(_tests "${PRODIGY_ROOT}/prodigy/dev/tests")
set(_role_key "[\"'](client|sibling|cousin|seeding|sharding)Prefix[\"']")

file(GLOB _scripts "${_tests}/prodigy_dev_*.sh")
file(GLOB_RECURSE _plans
   "${_tests}/fixtures/*.json"
   "${PRODIGY_ROOT}/examples/*.json"
   "${PRODIGY_ROOT}/prodigy/sdk/*/examples/*.json")
set(_violations "")
foreach(_file IN LISTS _scripts _plans)
   file(STRINGS "${_file}" _lines)
   file(RELATIVE_PATH _name "${PRODIGY_ROOT}" "${_file}")
   foreach(_line IN LISTS _lines)
      if(_line MATCHES "${_role_key}")
         string(APPEND _violations "\n  ${_name}: ${_line}")
      endif()
   endforeach()
endforeach()

foreach(_script IN LISTS _scripts)
   file(READ "${_script}" _body)
   if(_body MATCHES "prodigy_dev_stateful_role_prefix")
      file(RELATIVE_PATH _name "${PRODIGY_ROOT}" "${_script}")
      string(APPEND _violations "\n  ${_name}: uses the retired prodigy_dev_stateful_role_prefix helper")
   endif()
endforeach()

if(NOT _violations STREQUAL "")
   message(FATAL_ERROR "deployment plans must leave stateful role prefixes to Mothership:${_violations}")
endif()
