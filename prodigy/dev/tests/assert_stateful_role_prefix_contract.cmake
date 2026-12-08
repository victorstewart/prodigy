if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Stateful plans name each mesh role by a durable service prefix: application
# in bits 48..63, slot in bits 40..47, all-ones 10-bit group suffix.
# StatefulMeshRoles::forShardGroup replaces only that suffix, so raw small
# prefixes alias and Mothership rejects the plan ("stateful mesh roles must
# identify distinct services"). Dev fixtures take every role prefix from
# prodigy_dev_stateful_role_prefix rather than writing their own arithmetic.
set(_tests "${PRODIGY_ROOT}/prodigy/dev/tests")
file(READ "${_tests}/prodigy_dev_discombobulator_artifact_helpers.sh" _helpers)
if(NOT _helpers MATCHES "\nprodigy_dev_stateful_role_prefix\\(\\)\n{\n   echo \\$\\(\\( \\(\\$1 << 48\\) \\| \\(\\$2 << 40\\) \\| \\(\\(1 << 10\\) - 1\\) \\)\\)\n}\n")
   message(FATAL_ERROR "prodigy_dev_stateful_role_prefix must emit the app<<48 | slot<<40 | group-suffix layout")
endif()

file(GLOB _scripts "${_tests}/prodigy_dev_*.sh")
set(_violations "")
foreach(_script IN LISTS _scripts)
   file(STRINGS "${_script}" _lines)
   get_filename_component(_name "${_script}" NAME)
   foreach(_line IN LISTS _lines)
      if(_line MATCHES "\"(client|sibling|cousin|seeding|sharding)Prefix\"[ \t]*:[ \t]*[0-9]"
         OR _line MATCHES "(client|sibling|cousin|seeding|sharding)_prefix=\\$\\(\\(")
         string(APPEND _violations "\n  ${_name}: ${_line}")
      endif()
   endforeach()
endforeach()

if(NOT _violations STREQUAL "")
   message(FATAL_ERROR "dev stateful plans must take role prefixes from prodigy_dev_stateful_role_prefix:${_violations}")
endif()
