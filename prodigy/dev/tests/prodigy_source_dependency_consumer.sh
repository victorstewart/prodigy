#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
  echo "Usage: bash $0 PRODIGY_ARCHIVE PRODIGY_DEPOFILE BASICS_DEPOFILE" >&2
  exit 2
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)
archive=$(realpath -- "$1")
candidate_depofile=$(realpath -- "$2")
basics_depofile=$(realpath -- "$3")
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/consumer"

# Keep the release's checksum, install recipe, and dependency declarations.
# Use the unpublished local archive as the source for this test only.
awk -v archive="$archive" '
  /^SOURCE URL / { print "SOURCE URL file://" archive; next }
  { print }
' "$candidate_depofile" > "$scratch/consumer/prodigy.DepoFile"
cp "$repo_root/.depos.cmake" "$scratch/consumer/.depos.cmake"
cat > "$scratch/consumer/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.25)
project(prodigy_release_consumer LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(${CMAKE_CURRENT_SOURCE_DIR}/.depos.cmake)
foreach(name IN ITEMS
    SG14 aegis bitsery cares gxhash itoa libcurl libssh2 liburing mimalloc
    nghttp2 openssl rust-toolchain static_type_info zlib)
  list(APPEND dependency_depofiles "${DEPENDENCY_RECIPE_DIR}/${name}.DepoFile")
endforeach()
depos_depend(FILES "${CMAKE_CURRENT_SOURCE_DIR}/prodigy.DepoFile"
                   "${BASICS_DEPOFILE}" ${dependency_depofiles})
_depos_ensure_registry_ready()

add_library(mesh_identity OBJECT mesh_identity.cpp)
target_link_libraries(mesh_identity PRIVATE prodigy::prodigy)
add_library(cross_cluster_route OBJECT cross_cluster_route.cpp)
target_link_libraries(cross_cluster_route PRIVATE prodigy::prodigy)
CMAKE
printf '#include <prodigy/container.mesh.identity.h>\n' > "$scratch/consumer/mesh_identity.cpp"
printf '#include <prodigy/cross.cluster.mesh.route.h>\n' > "$scratch/consumer/cross_cluster_route.cpp"

cmake -S "$scratch/consumer" -B "$scratch/build" \
  -DDEPOS_ROOT="${DEPOS_ROOT:-$scratch/depos}" -DDEPOS_EXECUTABLE="${DEPOS_EXECUTABLE:-}" \
  -DDEPENDENCY_RECIPE_DIR="$repo_root/depofiles" -DBASICS_DEPOFILE="$basics_depofile"
cmake --build "$scratch/build" --target mesh_identity cross_cluster_route
