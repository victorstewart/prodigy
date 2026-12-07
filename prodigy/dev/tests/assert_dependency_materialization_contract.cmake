if (NOT DEFINED PRODIGY_ROOT)
   message(FATAL_ERROR "PRODIGY_ROOT is required")
endif()

function(require_contains file needle)
   file(READ "${file}" contents)
   string(FIND "${contents}" "${needle}" found)
   if (found EQUAL -1)
      message(FATAL_ERROR "${file} is missing: ${needle}")
   endif()
endfunction()

set(gxhash "${PRODIGY_ROOT}/depofiles/gxhash.DepoFile")
foreach(contract IN ITEMS
   "SHA256 2193998ffd0ae6e3db5e4a53d364d98255c2a44f268a11cafbe70a44fbec6768"
   "default-features = false"
   "DEPENDS rust_toolchain VERSION 1.97.1"
   "export RUSTC=\"\${dep:rust_toolchain}/bin/rustc\""
   "cargo build --offline"
   "x86_64) rustflags='-C target-cpu=x86-64 -C target-feature=+aes,+sse2'"
   "aarch64|arm64) rustflags='-C target-cpu=generic -C target-feature=+aes,+neon'"
)
   require_contains("${gxhash}" "${contract}")
endforeach()

set(rust_toolchain "${PRODIGY_ROOT}/depofiles/rust-toolchain.DepoFile")
foreach(contract IN ITEMS
   "VERSION 1.97.1"
   "SOURCE_VARIANT linux x86_64 URL https://static.rust-lang.org/dist/rust-1.97.1-x86_64-unknown-linux-gnu.tar.xz SHA256 88f28fa9af20594179f85d6df67078dfd6fa93e2f6da5e1e9b0ac4997988ca4f"
   "SOURCE_VARIANT linux aarch64"
   "SOURCE_VARIANT macos x86_64"
   "SOURCE_VARIANT macos aarch64"
   "\"\${DEPO_SOURCE_DIR}/install.sh\""
   "--prefix=\"\${DEPO_PREFIX}\" --disable-ldconfig"
   "ARTIFACT bin/rustc"
   "ARTIFACT bin/rustdoc"
   "ARTIFACT bin/cargo"
   "TARGET rust_toolchain::sysroot INTERFACE lib"
)
   require_contains("${rust_toolchain}" "${contract}")
endforeach()

set(openssl "${PRODIGY_ROOT}/depofiles/openssl.DepoFile")
foreach(contract IN ITEMS
   "SHA256 88224ea8adb1e1802465e2c9095decc7ab8b44b55b9bcf734745bfc2acfa4cd2"
   "Darwin:aarch64|Darwin:arm64) openssl_target=darwin64-arm64-cc"
   "Darwin:x86_64|Darwin:amd64) openssl_target=darwin64-x86_64-cc"
   "Linux:*) openssl_target=\"linux-\${DEPO_TARGET_ARCH}\""
   "CC=clang ./Configure"
)
   require_contains("${openssl}" "${contract}")
endforeach()

set(prodigy_dev "${PRODIGY_ROOT}/prodigy/dev/CMakeLists.txt")
foreach(contract IN ITEMS
   "Prodigy build-local Depos root"
   "Prodigy Depos root inherited from ENV{DEPOS_ROOT}"
   "Prodigy build-local Depos bootstrap state"
   [["$ENV{DEPOS_ROOT}"]]
   "--depos-root=\${PRODIGY_DEPOS_ROOT}"
)
   require_contains("${prodigy_dev}" "${contract}")
endforeach()

set(prodigy_sdk_mesh "${PRODIGY_ROOT}/prodigy/dev/tests/prodigy_dev_sdk_mesh_e2e_matrix.sh")
foreach(contract IN ITEMS
   [[--depos-root=*)]]
   [[local dep_store_root="${depos_root}/store"]]
)
   require_contains("${prodigy_sdk_mesh}" "${contract}")
endforeach()
file(READ "${prodigy_sdk_mesh}" prodigy_sdk_mesh_contents)
if (prodigy_sdk_mesh_contents MATCHES "REPO_ROOT}/\\.depos/\\.root")
   message(FATAL_ERROR "SDK mesh must consume the configured Depos root, not source-adjacent state.")
endif()

# Clusters exchange only BGP routes. No inter-cluster tunnel package may be
# materialized or staged by the dev build.
if (EXISTS "${PRODIGY_ROOT}/depofiles/masque-tunnel.DepoFile")
   message(FATAL_ERROR "Prodigy must not ship an inter-cluster tunnel DepoFile.")
endif()
file(READ "${prodigy_dev}" prodigy_dev_contents)
if (prodigy_dev_contents MATCHES "masque")
   message(FATAL_ERROR "Prodigy dev must not import an inter-cluster tunnel package.")
endif()
