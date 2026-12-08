if (NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# Source contract for Prodigy version gates. A capability gated on a minimum
# binary version above ProdigyBinaryVersion can never activate. Gates numbered
# for another release line (78/80/84/128 against binary 69) once refused every
# live-worker update on main. Every versioned minimum in product code must be
# reachable by ProdigyBinaryVersion, and every *MinimumVersion constant must be
# asserted in prodigy/version.gates.h, which the Prodigy and Mothership entry
# translation units compile.

set(VERSION_HEADER "${PRODIGY_ROOT}/prodigy/version.h")
set(GATES_HEADER "${PRODIGY_ROOT}/prodigy/version.gates.h")
file(READ "${VERSION_HEADER}" VERSION_TEXT)
string(REGEX MATCH "constexpr inline uint64_t ProdigyBinaryVersion = ([0-9]+);" _binary "${VERSION_TEXT}")
if (NOT _binary)
   message(FATAL_ERROR "version gates contract: ProdigyBinaryVersion is not declared in prodigy/version.h")
endif()
set(BINARY_VERSION "${CMAKE_MATCH_1}")
if (NOT EXISTS "${GATES_HEADER}")
   message(FATAL_ERROR "version gates contract: prodigy/version.gates.h is missing")
endif()
file(READ "${GATES_HEADER}" GATES_TEXT)

foreach(entry prodigy/prodigy.cpp prodigy/mothership/mothership.cpp)
   file(READ "${PRODIGY_ROOT}/${entry}" _entry_text)
   string(FIND "${_entry_text}" "#include <prodigy/version.gates.h>" _offset)
   if (_offset EQUAL -1)
      message(FATAL_ERROR "version gates contract: ${entry} does not compile prodigy/version.gates.h")
   endif()
endforeach()

file(GLOB_RECURSE SOURCES LIST_DIRECTORIES false
   "${PRODIGY_ROOT}/prodigy/*.h" "${PRODIGY_ROOT}/prodigy/*.cpp")
set(GATES 0)
set(FAILURES "")
foreach(source IN LISTS SOURCES)
   if (source MATCHES "/prodigy/dev/")
      continue()
   endif()
   file(STRINGS "${source}" lines REGEX "Minimum[A-Za-z]*Version[ \t]*=[ \t]*[0-9]+")
   foreach(line IN LISTS lines)
      if (NOT line MATCHES "([A-Za-z_][A-Za-z0-9_]*Minimum[A-Za-z]*Version)[ \t]*=[ \t]*([0-9]+)")
         continue()
      endif()
      set(name "${CMAKE_MATCH_1}")
      set(value "${CMAKE_MATCH_2}")
      math(EXPR GATES "${GATES} + 1")
      if (value GREATER BINARY_VERSION)
         string(APPEND FAILURES "\n  ${name} = ${value} exceeds ProdigyBinaryVersion ${BINARY_VERSION} (${source})")
      endif()
      if (name MATCHES "MinimumVersion$")
         string(FIND "${GATES_TEXT}" "PRODIGY_VERSION_GATE_REACHABLE(${name})" _listed)
         if (_listed EQUAL -1)
            string(APPEND FAILURES "\n  ${name} is not asserted in prodigy/version.gates.h (${source})")
         endif()
      endif()
   endforeach()
endforeach()

if (GATES LESS 6)
   message(FATAL_ERROR "version gates contract: found only ${GATES} version gates; the scan is broken")
endif()
if (NOT FAILURES STREQUAL "")
   message(FATAL_ERROR "version gates contract failed:${FAILURES}")
endif()
message(STATUS "version gates contract: ${GATES} gates reachable by ProdigyBinaryVersion ${BINARY_VERSION}")
