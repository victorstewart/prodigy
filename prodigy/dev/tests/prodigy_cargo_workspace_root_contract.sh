#!/usr/bin/env bash
# Every in-repo cargo crate must be its own workspace root.
#
# Without a [workspace] table cargo walks up from the crate looking for an
# enclosing workspace. A checkout below an unrelated Cargo workspace (for
# example a ~/Cargo.toml in the build host's home directory) then fails every
# cargo command for that crate, with "multiple workspace roots" or "believes
# it's in a workspace when it's not".
#
# This test copies each crate below a hostile enclosing workspace and requires
# cargo metadata to resolve the crate as its own root.
set -euo pipefail

if [[ $# -ne 2 ]]; then
   echo "usage: $0 <prodigy-root> <cargo>" >&2
   exit 2
fi

ROOT_DIR="$1"
CARGO="$2"
CRATES=(
   prodigy/crypto/noise
   prodigy/discombobulator
   prodigy/sdk/rust
)

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

# Every tracked crate must be listed above, so a new crate cannot skip this check.
mapfile -t discovered < <(
   cd "${ROOT_DIR}" &&
   find prodigy -name Cargo.toml \
      -not -path '*/vendor/*' -not -path '*/target/*' -not -path '*/.run/*' \
      -printf '%h\n' | sort
)
mapfile -t listed < <(printf '%s\n' "${CRATES[@]}" | sort)
if [[ "${discovered[*]}" != "${listed[*]}" ]]; then
   echo "FAIL: crate list is stale: found [${discovered[*]}], listed [${listed[*]}]"
   exit 1
fi

failures=0
for crate in "${CRATES[@]}"; do
   outer="${TMP_DIR}/$(echo "${crate}" | tr '/' '_')"
   mkdir -p "${outer}/checkout"
   printf '[workspace]\nmembers = []\nresolver = "2"\n' > "${outer}/Cargo.toml"
   tar -C "${ROOT_DIR}/${crate}" --exclude=./target -cf - . | tar -C "${outer}/checkout" -xf -

   if output="$(cd "${outer}" && CARGO_TARGET_DIR="${outer}/target" "${CARGO}" metadata \
         --no-deps --offline --format-version 1 \
         --manifest-path "${outer}/checkout/Cargo.toml" 2>&1)" &&
      [[ "${output}" == *"\"workspace_root\":\"${outer}/checkout\""* ]]; then
      echo "PASS: ${crate} is its own workspace root"
   else
      echo "FAIL: ${crate} adopts an enclosing workspace"
      printf '%s\n' "${output}" | head -n 5
      failures=$((failures + 1))
   fi
done

exit $((failures == 0 ? 0 : 1))
