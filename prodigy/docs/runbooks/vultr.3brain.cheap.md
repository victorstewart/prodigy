# Vultr cheap 3-brain cluster runbook

This runbook creates a cheap 3-machine / 3-brain Prodigy cluster on Vultr, polls it, and removes it.

Validated cheap shape: `vx1-g-2c-8g`
Validated region: `ewr`
Validated image: `os:2284`
Validated auth mode: static Vultr API key in a local ignored environment file

The image was validated before Prodigy required [a recent kernel](../build.md) and a Btrfs `/containers`. `os:2284` is Ubuntu 24.04, with an older kernel and an ext4 root, so it no longer works. For cloud servers, use a snapshot of a prepared server. For bare metal, see [Bare metal](#bare-metal).

Keep early test runs short. Instances, VPCs, block storage, snapshots, and IP addresses can continue to bill depending on provider behavior.

## Requirements

- Built `mothership` and `prodigy` from this repository.
- Vultr API key.
- `curl` and `jq` for local API checks.
- Bootstrap SSH private key.
- TCP Fast Open enabled on target hosts.

## Required Vultr permissions

Vultr API keys are account-level credentials. Store them carefully, restrict allowed source IPs through Vultr API access controls where possible, and prefer a dedicated account/sub-account for automation.

The Prodigy Vultr path needs API access to manage:

```text
instances
bare metal servers, when used
VPCs / private networking
SSH keys or bootstrap metadata used by the run
block storage cleanup checks, when applicable
account metadata required by the provider adapter
```

## Authenticate locally

```bash
export MOTHERSHIP="${MOTHERSHIP:-./mothership}"
export RUN_ID="${RUN_ID:-$(date -u +%Y%m%d-%H%M%S)}"

cat > .env.vultr <<'EOF_VULTR'
export VULTR_API_KEY='REPLACE_ME'
EOF_VULTR

chmod 0600 .env.vultr
source .env.vultr

curl -fsS \
  -H "Authorization: Bearer ${VULTR_API_KEY}" \
  https://api.vultr.com/v2/account | jq .
```

## Create cluster

The Vultr runbook uses propagated static credential material because runtime machines need provider API access for the Vultr control path.

```bash
cat > vultr.cluster.json <<JSON
{
  "name": "vultr-3brain-${RUN_ID}",
  "deploymentMode": "remote",
  "provider": "vultr",
  "architecture": "x86_64",
  "providerScope": "ewr",
  "providerCredentialName": "vultr-3brain-${RUN_ID}-credential",
  "providerCredentialOverride": {
    "name": "vultr-3brain-${RUN_ID}-credential",
    "provider": "vultr",
    "mode": "staticMaterial",
    "material": "${VULTR_API_KEY}",
    "scope": "ewr",
    "allowPropagateToProdigy": true
  },
  "propagateProviderCredentialToProdigy": true,
  "controls": [
    {
      "kind": "unixSocket",
      "path": "/run/prodigy/control.sock"
    }
  ],
  "nBrains": 3,
  "machineSchemas": [
    {
      "schema": "vx1-g-2c-8g",
      "kind": "vm",
      "lifetime": "ondemand",
      "vmImageURI": "os:2284",
      "providerMachineType": "vx1-g-2c-8g",
      "budget": 3
    }
  ],
  "bootstrapSshUser": "root",
  "remoteProdigyPath": "/root/prodigy",
  "desiredEnvironment": "vultr"
}
JSON

time "${MOTHERSHIP}" createCluster "$(cat vultr.cluster.json)"
"${MOTHERSHIP}" clusterReport "vultr-3brain-${RUN_ID}"
```

## Bare metal

Not yet validated on a rented server. Use the same file with this machine schema, and a region that has the plan in stock (`GET https://api.vultr.com/v2/regions/{region}/availability?type=vbm` needs no key). Set `providerScope` and the credential's `scope` to that region. A schema without a `region` gets the same one:

```json
{
  "schema": "vbm-6c-32gb",
  "kind": "bareMetal",
  "lifetime": "ondemand",
  "vmImageURI": "os:2760",
  "providerMachineType": "vbm-6c-32gb",
  "budget": 3,
  "deployable": {
    "logicalCores": 10,
    "memoryMB": 27000,
    "artifactMB": 125000,
    "dataMB": 1600000
  }
}
```

`deployable` is the most that one new server of this type offers its containers: its cores and memory after Prodigy's own share (2 cores and 4 GiB), the space of `/containers`, and the space of the data mount. The values above are estimates for 12 threads, 32 GB, and two disks of 960 GB. If any schema of the cluster has no `deployable`, the cluster replaces lost Brains but buys no machine for a workload.

`os:2760` is Ubuntu 26.04 LTS, which ships Linux 7.0. Prodigy [no longer supports that kernel](../build.md), so installation stops after the server is bought and billed. Do not create the cluster from this image until it ships a supported kernel; no other image has been validated for bare metal. Its root is ext4. Prodigy joins the space that the system does not need on all disks into one volume for `/containers` and `/mnt/prodigy-data`, which takes one more restart on the first start; see [Vultr bare metal](../iaas-adapters.md#vultr-bare-metal).

Allow up to an hour for each group of servers, and 20 minutes more for each server that has to restart to join the private network. The first server is created alone, and the others together after it. If creation fails, look for the server IDs that the error names, and check that the servers are gone. `removeCluster` finds servers by their cluster tag, also when the error names none. Bare metal costs far more per hour than the cloud shape above.

If the master changes while it buys a replacement server, the new master does not know the outcome. It then holds the purchase, and buys nothing else, until you decide. `listMachinePurchases` shows it as held. Look for a server with the cluster's tag at Vultr. When there is one, wait until it is active, then run `resolveMachinePurchase <cluster> <operationID> adopt <cloudID>`. When there is none, run it with `release`.

## Remove cluster

```bash
time "${MOTHERSHIP}" removeCluster "vultr-3brain-${RUN_ID}"
```

## Cleanup verification

```bash
python - <<'PY_VULTR_CLEANUP'
import os, urllib.request
key = os.environ['VULTR_API_KEY']
for path in ['instances', 'bare-metals', 'blocks', 'vpcs']:
    req = urllib.request.Request(
        f'https://api.vultr.com/v2/{path}',
        headers={'Authorization': f'Bearer {key}'},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        print(path, r.read().decode())
PY_VULTR_CLEANUP
```
