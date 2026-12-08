if(NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

# The Mothership daemon is the only process that opens Mothership's control
# stores.  Every other Mothership process reaches them through it, and nothing
# queues on the store lock any more: a second opener fails closed.

set(_dir "${PRODIGY_ROOT}/prodigy/mothership")
file(READ "${_dir}/mothership.cpp" _mothership)
file(READ "${_dir}/mothership.daemon.h" _daemon)
file(READ "${_dir}/mothership.tidesdb.inline.store.h" _store)
file(READ "${_dir}/mothership.cluster.registry.h" _registry)
file(GLOB _sources "${_dir}/*.h" "${_dir}/*.cpp" "${_dir}/*.sh")

function(_require text needle why)
   string(FIND "${text}" "${needle}" _position)
   if(_position EQUAL -1)
      message(FATAL_ERROR "${why}: missing `${needle}`")
   endif()
endfunction()

function(_forbid text needle why)
   string(FIND "${text}" "${needle}" _position)
   if(NOT _position EQUAL -1)
      message(FATAL_ERROR "${why}: found `${needle}`")
   endif()
endfunction()

# Only the daemon's store table constructs a handle that opens a store while a
# backend is installed, and only the inline store wrapper opens TidesDB.  The
# one other TidesDB handle in Mothership reads a removed Brain's own state
# database, which is not a Mothership control store.
foreach(_source IN LISTS _sources)
   get_filename_component(_name "${_source}" NAME)
   file(READ "${_source}" _text)
   if(NOT _name STREQUAL "mothership.daemon.h")
      _forbid("${_text}" "Role::owner" "${_name} must not construct an owning control-store handle")
      _forbid("${_text}" "MothershipInlineTidesDBStore::backend() =" "${_name} must not replace the control-store backend")
      _forbid("${_text}" "directOpenForbidden() = false" "${_name} must not re-enable direct control-store opens")
   endif()
   if(NOT _name STREQUAL "mothership.tidesdb.inline.store.h")
      _forbid("${_text}" "tidesdb_open(" "${_name} must not open TidesDB directly")
      _forbid("${_text}" "public TidesDB" "${_name} must not derive its own TidesDB handle")
   endif()
   if(NOT _name STREQUAL "mothership.cluster.remove.h" AND NOT _name STREQUAL "mothership.tidesdb.inline.store.h")
      string(REGEX MATCH "(^|[^A-Za-z0-9_])TidesDB [A-Za-z_][A-Za-z0-9_]*[({]" _direct "${_text}")
      if(_direct)
         message(FATAL_ERROR "${_name} must not hold a TidesDB handle of its own: ${_direct}")
      endif()
   endif()
   _forbid("${_text}" "mothershipInlineTidesDBAccessWaitMs" "${_name} must not queue on the control-store lock")
endforeach()

_require("${_daemon}" "MothershipInlineTidesDB::Role::owner" "the daemon's store table must own the stores")

# The mothership binary: --daemon runs the owner; everything else installs the
# client backend before any command can touch a store.
string(FIND "${_mothership}" "int main(int argc, char *argv[])" _main)
if(_main EQUAL -1)
   message(FATAL_ERROR "mothership main not found")
endif()
string(SUBSTRING "${_mothership}" ${_main} -1 _main_body)
string(FIND "${_main_body}" "MothershipDaemon::daemonMain(argc, argv, mothershipDaemonHooks())" _daemon_dispatch)
string(FIND "${_main_body}" "MothershipDaemon::installClient();" _install)
string(FIND "${_main_body}" "String operation;" _dispatch)
if(_daemon_dispatch EQUAL -1 OR _install EQUAL -1 OR _dispatch EQUAL -1 OR NOT _daemon_dispatch LESS _install OR NOT _install LESS _dispatch)
   message(FATAL_ERROR "mothership main must dispatch --daemon first and install the daemon client before any command")
endif()
_require("${_daemon}" "MothershipInlineTidesDBStore::directOpenForbidden() = true;" "client processes must fail closed without the daemon")
_require("${_store}" "Mothership control stores are opened only by the Mothership daemon" "a client handle must refuse to open a store itself")

# Fail closed: a second opener never waits for the store lock.  Only the
# daemon allows a bounded handoff from the predecessor that is closing it.
_require("${_store}" "int64_t ownerWaitMs = 0)" "a client prepare must not wait on the store lock")
_require("${_daemon}" "mothershipInlineTidesDBOwnerHandoffWaitMs" "the daemon alone waits for a predecessor's close")

# Store sections are never awaited inside a file lock wait, and refresh writes
# persist only what they observed.
_require("${_registry}" "fileLockOutsideSection(" "registry file locks must be taken outside store sections")
_require("${_mothership}" "clusterRegistry.persistClusterObservation(cluster, observed != nullptr, &cluster, &persistFailure)" "a refresh success must persist only its observation")
_require("${_mothership}" "clusterRegistry.persistClusterObservation(cluster, false, nullptr, &persistFailure)" "a refresh failure must persist only its observation")
_require("${_mothership}" "clusterRegistry.persistClusterObservation(cluster, true, &cluster, &persistFailure)" "a topology refresh must persist only its observation")

# The test harness stays a client: it never reaches into the daemon.
file(READ "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_netns_harness.sh" _harness)
foreach(_needle IN ITEMS "--daemon" "daemon/sock" "PRODIGY_MOTHERSHIP_DAEMON_LOCK_FD")
   _forbid("${_harness}" "${_needle}" "the harness must not start or address the Mothership daemon directly")
endforeach()

message(STATUS "mothership store owner contract ok")
