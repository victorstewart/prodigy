# Mothership as a native macOS program. Linux builds it from prodigy/dev.
#
#   cmake -S prodigy/mothership/macos -B .run/mothership-macos -GNinja
#   ninja -C .run/mothership-macos mothership tests
#   ctest --test-dir .run/mothership-macos

cmake_minimum_required(VERSION 3.21)
project(prodigy_mothership_macos LANGUAGES C CXX)

if (NOT APPLE)
   message(FATAL_ERROR "This project builds Mothership for macOS. Use prodigy/dev on Linux.")
endif()
if (NOT CMAKE_BUILD_TYPE)
   set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

get_filename_component(PRODIGY_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
get_filename_component(_default_basics "${PRODIGY_ROOT}/../basics" ABSOLUTE)
set(PRODIGY_BASICS_SOURCE_DIR "${_default_basics}" CACHE PATH "Basics checkout that includes platform/darwin")
if (NOT EXISTS "${PRODIGY_BASICS_SOURCE_DIR}/platform/darwin/compat.h")
   message(FATAL_ERROR "PRODIGY_BASICS_SOURCE_DIR has no macOS support: ${PRODIGY_BASICS_SOURCE_DIR}")
endif()

set(DEPOS_ROOT "${CMAKE_BINARY_DIR}/depos-root" CACHE PATH "Depos root")
set(DEPOS_BOOTSTRAP_DIR "${CMAKE_BINARY_DIR}/depos-bootstrap" CACHE PATH "Depos bootstrap state")
include("${PRODIGY_ROOT}/.depos.cmake")

set(_depofiles "")
foreach(_name IN ITEMS SG14 aegis bitsery cares cppsort gxhash itoa libcurl libssh2 lz4 nghttp2 openssl
                       rust-toolchain simdjson snappy static_type_info tidesdb zlib zstd)
   list(APPEND _depofiles "${PRODIGY_ROOT}/depofiles/${_name}.DepoFile")
endforeach()
depos_depend(FILES ${_depofiles})
_depos_ensure_registry_ready()
_depos_resolve_runtime(_depos_executable _depos_root _depos_local_mode _depos_namespace)
depos_default_variant(_depos_variant)
_depos_internal_namespace(_depos_store_namespace ${_depos_local_mode})

set(_embed "${PRODIGY_ROOT}/prodigy/dev/embed_file_bytes.cmake")
function(embed_source input symbol output)
   add_custom_command(
      OUTPUT "${output}"
      COMMAND "${CMAKE_COMMAND}" "-DINPUT=${input}" "-DOUTPUT=${output}" "-DSYMBOL=${symbol}" -P "${_embed}"
      DEPENDS "${input}" "${_embed}"
      VERBATIM)
endfunction()
set(_vdc "${CMAKE_BINARY_DIR}/generated/mothership.virtual.datacenter.provider.inc")
set(_vm "${CMAKE_BINARY_DIR}/generated/mothership.local.vm.boundary.inc")
embed_source("${PRODIGY_ROOT}/prodigy/mothership/mothership.virtual.datacenter.provider.sh" mothershipVirtualDatacenterProviderSource "${_vdc}")
embed_source("${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_kvm_boundary.py" mothershipLocalVMBoundarySource "${_vm}")

set(_rust "${_depos_root}/store/${_depos_variant}/rust_toolchain/${_depos_store_namespace}/1.97.1/bin")
set(_noise "${PRODIGY_ROOT}/prodigy/crypto/noise")
set(_noise_archive "${CMAKE_BINARY_DIR}/noise-target/release/libprodigy_noise.a")
file(GLOB_RECURSE _noise_sources CONFIGURE_DEPENDS "${_noise}/*.rs" "${_noise}/*.toml")
add_custom_command(
   OUTPUT "${_noise_archive}"
   COMMAND "${CMAKE_COMMAND}" -E env "CARGO_TARGET_DIR=${CMAKE_BINARY_DIR}/noise-target" "RUSTC=${_rust}/rustc"
           "${_rust}/cargo" build --locked --release --manifest-path "${_noise}/Cargo.toml"
   DEPENDS ${_noise_sources} "${_noise}/Cargo.lock"
   VERBATIM)
add_custom_target(noise_backend DEPENDS "${_noise_archive}")

add_library(mothership_common INTERFACE)
target_include_directories(mothership_common INTERFACE
   "${PRODIGY_BASICS_SOURCE_DIR}/platform/darwin" "${PRODIGY_BASICS_SOURCE_DIR}" "${PRODIGY_ROOT}" "${CMAKE_BINARY_DIR}/generated")
target_compile_options(mothership_common INTERFACE -include "${PRODIGY_BASICS_SOURCE_DIR}/platform/darwin/compat.h")
target_compile_definitions(mothership_common INTERFACE USE_MIMALLOC=0 BASICS_ENABLE_TIDESDB=1 CARES_STATICLIB)
target_link_libraries(mothership_common INTERFACE "${_noise_archive}")
add_dependencies(mothership_common noise_backend)

set(_iaas "${PRODIGY_ROOT}/prodigy/iaas")
set(_providers
   "${_iaas}/aws/aws.cpp" "${_iaas}/aws/aws.http.cpp" "${_iaas}/aws/aws.transport.cpp"
   "${_iaas}/azure/azure.cpp" "${_iaas}/gcp/gcp.cpp" "${_iaas}/vultr/vultr.cpp")
# /usr/bin/c++ searches /usr/local/include before -isystem directories, so an
# old Homebrew header there would replace a pinned one. -I comes first.
# A call newer than the deployment target links but crashes on older macOS.
function(mothership_program target)
   target_link_libraries(${target} PRIVATE mothership_common "-framework CoreFoundation" "-framework SystemConfiguration")
   set_target_properties(${target} PROPERTIES NO_SYSTEM_FROM_IMPORTED TRUE)
   target_compile_options(${target} PRIVATE
      -Wno-everything -Werror=unguarded-availability -Werror=unguarded-availability-new)
   depos_link(${target} PRIVATE
      SG14::SG14 aegis::aegis bitsery::bitsery cares::cares cppsort::cppsort gxhash::gxhash itoa::itoa libcurl::libcurl
      libssh2::libssh2 nghttp2::nghttp2 openssl openssl::ssl openssl::crypto simdjson::simdjson
      static_type_info::static_type_info tidesdb::tidesdb zlib::zlib zstd::zstd)
endfunction()

add_library(mothership_providers OBJECT ${_providers})
mothership_program(mothership_providers)
add_executable(mothership "${PRODIGY_ROOT}/prodigy/mothership/mothership.cpp" "${_vdc}" "${_vm}"
   $<TARGET_OBJECTS:mothership_providers>)
mothership_program(mothership)

# The Mothership tests that need no Linux host. Build with the tests target.
enable_testing()
add_custom_target(tests)
foreach(_test IN ITEMS cluster_registry provider_credential_registry registry_store_format vault)
   set(_name prodigy_mothership_${_test}_unit)
   add_executable(${_name} EXCLUDE_FROM_ALL "${PRODIGY_ROOT}/prodigy/dev/tests/${_name}.cpp" "${_vdc}" "${_vm}"
      $<TARGET_OBJECTS:mothership_providers>)
   mothership_program(${_name})
   add_dependencies(tests ${_name})
   add_test(NAME ${_name} COMMAND ${_name})
endforeach()
add_executable(prodigy_operator_monitoring_unit EXCLUDE_FROM_ALL "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_operator_monitoring_unit.cpp")
mothership_program(prodigy_operator_monitoring_unit)
add_dependencies(tests prodigy_operator_monitoring_unit)
add_test(NAME prodigy_operator_monitoring_unit COMMAND prodigy_operator_monitoring_unit)
# How Mothership reaches and sets up a machine, against a local sshd.
add_executable(prodigy_remote_bootstrap_unit EXCLUDE_FROM_ALL "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_remote_bootstrap_unit.cpp")
mothership_program(prodigy_remote_bootstrap_unit)
add_dependencies(tests prodigy_remote_bootstrap_unit)
add_test(NAME prodigy_remote_bootstrap_unit COMMAND prodigy_remote_bootstrap_unit)
# The apps' device client, and the pretend cluster they are developed against.
add_executable(prodigy_operator_client_unit EXCLUDE_FROM_ALL "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_operator_client_unit.cpp"
   "${PRODIGY_ROOT}/prodigy/apps/operator/client/operator.client.cpp")
mothership_program(prodigy_operator_client_unit)
add_dependencies(tests prodigy_operator_client_unit)
add_test(NAME prodigy_operator_client_unit COMMAND prodigy_operator_client_unit)
add_executable(practice_cluster EXCLUDE_FROM_ALL "${PRODIGY_ROOT}/prodigy/apps/operator/practice/practice.cluster.cpp")
mothership_program(practice_cluster)
add_test(NAME prodigy_mothership_daemon_cli_unit
   COMMAND bash "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_mothership_daemon_cli_unit.sh" $<TARGET_FILE:mothership>)
add_test(NAME prodigy_mothership_secret_store_unit
   COMMAND bash "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_mothership_secret_store_unit.sh" $<TARGET_FILE:mothership> $<TARGET_FILE:prodigy_mothership_vault_unit>)

# TidesDB links libatomic, which macOS builds into the compiler runtime. An
# empty target of that name replaces the missing library.
add_library(atomic INTERFACE)
