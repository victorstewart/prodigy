# Copyright 2026 Victor Stewart
# SPDX-License-Identifier: Apache-2.0

# Basics pins its own copies of Prodigy's network/crypto dependencies. A
# security bump in depofiles/ must retarget those Basics DEPENDS lines, or depos
# resolves the stale Basics pin first and the bumped package never ships.

if (NOT DEFINED PRODIGY_ROOT OR NOT DEFINED PRODIGY_TEST_WORK_DIR)
   message(FATAL_ERROR "PRODIGY_ROOT and PRODIGY_TEST_WORK_DIR are required.")
endif()

include("${PRODIGY_ROOT}/depos.project.cmake")
set(PRODIGY_RELEASE_DEPOFILE_CACHE_DIR "${PRODIGY_TEST_WORK_DIR}/release-depofiles")
file(REMOVE_RECURSE "${PRODIGY_TEST_WORK_DIR}")
file(MAKE_DIRECTORY "${PRODIGY_RELEASE_DEPOFILE_CACHE_DIR}")

set(required_packages openssl zlib cares nghttp2 libcurl libssh2)
foreach(package IN LISTS required_packages)
   if (NOT package IN_LIST PRODIGY_BASICS_PRODIGY_PINNED_DEPENDENCIES)
      message(FATAL_ERROR "Basics dependency overrides must cover ${package}.")
   endif()
endforeach()

# A Basics DepoFile carrying the pre-audit pins.
set(stale_basics_depofile "${PRODIGY_TEST_WORK_DIR}/basics.DepoFile")
file(WRITE "${stale_basics_depofile}" [=[NAME basics
VERSION 0.0.0-test
DEPENDS bitsery VERSION 0.0.0
DEPENDS cares VERSION 1.34.8
DEPENDS libcurl VERSION 8.21.0
DEPENDS libssh2 VERSION 1.11.1
DEPENDS openssl VERSION 4.0.0
DEPENDS mimalloc VERSION 0.0.0
]=])

_prodigy_patch_basics_depofile_for_dependency_versions(patched_depofile "${stale_basics_depofile}")
file(READ "${patched_depofile}" patched_contents)

foreach(package IN ITEMS cares libcurl libssh2 openssl)
   file(STRINGS "${PRODIGY_ROOT}/depofiles/${package}.DepoFile" version_line REGEX "^VERSION ")
   string(REGEX REPLACE "^VERSION " "" prodigy_version "${version_line}")
   string(REGEX MATCHALL "DEPENDS ${package} VERSION [^\n]+" depends_lines "${patched_contents}")
   if (NOT depends_lines STREQUAL "DEPENDS ${package} VERSION ${prodigy_version}")
      message(FATAL_ERROR
         "Basics DEPENDS ${package} was not retargeted to Prodigy's ${prodigy_version}: '${depends_lines}'")
   endif()
endforeach()

# Packages Basics does not depend on directly must not be injected.
foreach(package IN ITEMS zlib nghttp2)
   string(FIND "${patched_contents}" "DEPENDS ${package} VERSION" injected_index)
   if (NOT injected_index EQUAL -1)
      message(FATAL_ERROR "Basics override injected an unexpected DEPENDS ${package} line.")
   endif()
endforeach()

message(STATUS "Basics security dependency override contract passed.")
