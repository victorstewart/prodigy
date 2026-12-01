#!/usr/bin/env bash
set -euo pipefail

harness="${1:?harness path required}"
temporary="$(mktemp -d)"
trap 'rm -rf "${temporary}"' EXIT
sed -n '/^resolve_fault_targets()/,/^}/p' "${harness}" >"${temporary}/function.sh"
source "${temporary}/function.sh"

tmpdir="${temporary}"
machines=3
fault_wait_file="${temporary}/barrier"
cluster_report() { printf 'clusterReport success=1\n' >"$1"; }
master_index_from_report() { printf '1\n'; }

printf 'GRAPH_TWO_PROBE_SEEDED seal=abcdef machines=3 fault_machine=2\n' >"${fault_wait_file}"
[[ "$(resolve_fault_targets probe-other)" == 2 ]]

printf 'GRAPH_TWO_PROBE_SEEDED seal=abcdef machines=3 fault_machine=3\n' >"${fault_wait_file}"
if resolve_fault_targets probe-other >/dev/null; then exit 1; fi

printf 'GRAPH_TWO_PROBE_SEEDED seal=abcdef machines=3 fault_machine=4\n' >"${fault_wait_file}"
if resolve_fault_targets probe-other >/dev/null; then exit 1; fi

printf 'GRAPH_TWO_PROBE_SEEDED seal=abcdef machines=3\n' >"${fault_wait_file}"
if resolve_fault_targets probe-other >/dev/null; then exit 1; fi
echo PROBE_OTHER_FAULT_UNIT_PASS
