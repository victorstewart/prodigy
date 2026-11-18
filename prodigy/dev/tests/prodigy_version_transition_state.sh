#!/usr/bin/env bash
set -euo pipefail
if (( $# != 3 )); then
   echo 'usage: prodigy_version_transition_state.sh PREDECESSOR_HELPER CANDIDATE_HELPER CANDIDATE_NUMERIC_VERSION' >&2
   exit 2
fi
source_unit=$1
target_unit=$2
expected=$3
[[ -f "$source_unit" && -x "$source_unit" && -f "$target_unit" && -x "$target_unit" && ! "$source_unit" -ef "$target_unit" ]] || exit 2
source_version=$("$source_unit" version)
target_version=$("$target_unit" version)
if [[ ! $source_version =~ ^[1-9][0-9]{0,8}$ || $target_version != "$expected" || $((source_version + 1)) != "$target_version" ]]; then
   echo "invalid transition from $source_version to $target_version (expected $expected)" >&2
   exit 1
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"$source_unit" write "$work/state"
"$target_unit" read-mutate-reopen "$work/state"
"$target_unit" write-registration "$work/new-registration"
"$source_unit" read-registration "$work/new-registration"
"$source_unit" write-registration "$work/old-registration"
"$target_unit" read-registration "$work/old-registration"
printf 'qualified persisted state and both registration directions for %s -> %s\n' "$source_version" "$target_version"
