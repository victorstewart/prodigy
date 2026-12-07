#!/usr/bin/env bash
set -euo pipefail

PRODIGY_BIN="${1:-}"
MOTHERSHIP_BIN="${2:-}"
WORKSPACE_ROOT="${3:-}"
CLUSTER_NAME="${4:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${PRODIGY_BIN}" || -z "${MOTHERSHIP_BIN}" ]]
then
   echo "usage: $0 /path/to/prodigy /path/to/mothership [''] [cluster-name]"
   exit 2
fi

if [[ -n "${WORKSPACE_ROOT}" ]]
then
   echo "FAIL: Mothership derives and owns the test-cluster workspace from the cluster UUID; pass '' instead of a workspace root"
   exit 2
fi

if [[ ! -x "${PRODIGY_BIN}" || ! -x "${MOTHERSHIP_BIN}" ]]
then
   echo "FAIL: prodigy and mothership must both be executable"
   exit 2
fi

PRODIGY_REAL="$(realpath "${PRODIGY_BIN}")"
MOTHERSHIP_REAL="$(realpath "${MOTHERSHIP_BIN}")"
PRODIGY_DIR="$(dirname "${PRODIGY_REAL}")"
MOTHERSHIP_DIR="$(dirname "${MOTHERSHIP_REAL}")"

if [[ "${PRODIGY_DIR}" != "${MOTHERSHIP_DIR}" ]]
then
   echo "FAIL: local test-cluster boot expects prodigy and mothership from the same build/install directory"
   exit 2
fi

timestamp="$(date -u +%Y%m%d-%H%M%S)"

if [[ -z "${CLUSTER_NAME}" ]]
then
   CLUSTER_NAME="test-local-3brain-${timestamp}"
fi

read -r -d '' REQUEST_JSON <<EOF || true
{
  "name": "${CLUSTER_NAME}",
  "deploymentMode": "test",
  "nBrains": 3,
  "machineSchemas": [
    {
      "schema": "test-brain",
      "kind": "vm",
      "vmImageURI": "test://netns-local"
    }
  ],
  "test": {
    "machineCount": 3,
    "brainBootstrapFamily": "ipv4",
    "enableFakeIpv4Boundary": false
  }
}
EOF

echo "creating test cluster via mothership createCluster"
echo "  clusterName=${CLUSTER_NAME}"

exec env \
   "${MOTHERSHIP_BIN}" createCluster "${REQUEST_JSON}"
