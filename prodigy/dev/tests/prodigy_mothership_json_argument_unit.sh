#!/usr/bin/env bash
set -Eeuo pipefail

mothership_bin="${1:-}"
[[ -x "${mothership_bin}" ]] || {
   echo "usage: $0 /path/to/mothership" >&2
   exit 2
}

workdir="$(mktemp -d)"
trap 'rm -rf "${workdir}"' EXIT
# Never discover or contact a running local cluster from this input test.
export PRODIGY_MOTHERSHIP_SOCKET="${workdir}/unavailable.sock"

request='{"name":"json-argument-test","provider":"aws","mode":"awsImds","scope":"test/us-east-1","allowPropagateToProdigy":false}'
request_file="${workdir}/request.json"
printf '%s\n' "${request}" >"${request_file}"
invalid_file="${workdir}/invalid.json"
printf '{\n' >"${invalid_file}"

run_credential()
{
   local source="$1"
   local output="$2"
   local database="${workdir}/$3.tidesdb"
   PRODIGY_MOTHERSHIP_TIDESDB_PATH="${database}" "${mothership_bin}" createProviderCredential "${source}" >"${output}" 2>&1
}

run_credential "${request}" "${workdir}/inline.log" inline
printf '%s\n' "${request}" | PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/stdin.tidesdb" \
   "${mothership_bin}" createProviderCredential - >"${workdir}/stdin.log" 2>&1
run_credential "@${request_file}" "${workdir}/file.log" file

for output in "${workdir}/inline.log" "${workdir}/stdin.log" "${workdir}/file.log"
do
   grep -Eqx 'createProviderCredential success=1 created=1' "${output}" || {
      echo "credential input source did not succeed: ${output}" >&2
      cat "${output}" >&2
      exit 1
   }
done
# Creation timestamps differ between independent stores; compare their actual profile fields.
for source in inline stdin file; do
   sed -E 's/createdAtMs=[0-9]+/createdAtMs=TIME/g; s/updatedAtMs=[0-9]+/updatedAtMs=TIME/g' \
      "${workdir}/${source}.log" > "${workdir}/${source}.normalized"
done
cmp "${workdir}/inline.normalized" "${workdir}/stdin.normalized"
cmp "${workdir}/inline.normalized" "${workdir}/file.normalized"

if PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/invalid-json.tidesdb" \
   "${mothership_bin}" createProviderCredential "@${invalid_file}" >"${workdir}/invalid-json.log" 2>&1
then
   echo "invalid JSON argument file unexpectedly succeeded" >&2
   exit 1
fi
grep -Eqx 'invalid json for createProviderCredential' "${workdir}/invalid-json.log"

if PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/missing.tidesdb" \
   "${mothership_bin}" reserveApplicationID local "@${workdir}/missing.json" >"${workdir}/missing.log" 2>&1
then
   echo "missing JSON argument file unexpectedly succeeded" >&2
   exit 1
fi
grep -Eqx 'reserveApplicationID failed to read json file' "${workdir}/missing.log"

if PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/deploy-missing.tidesdb" \
   "${mothership_bin}" deploy local "@${workdir}/missing-deploy.json" "${workdir}/unused.blob" >"${workdir}/deploy-missing.log" 2>&1
then
   echo "missing deployment JSON argument file unexpectedly succeeded" >&2
   exit 1
fi
grep -Eqx 'deploy failed to read json file' "${workdir}/deploy-missing.log"

if PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/invalid.tidesdb" \
   "${mothership_bin}" reserveServiceID local '@' >"${workdir}/empty-path.log" 2>&1
then
   echo "empty JSON argument path unexpectedly succeeded" >&2
   exit 1
fi
grep -Eqx 'reserveServiceID @path is empty' "${workdir}/empty-path.log"

help="$(${mothership_bin} help)"
[[ "${help}" == *'deploy [target: local|clusterName|clusterUUID] [json|-|@path] [path to container blob]'* ]]
[[ "${help}" == *'reserveApplicationID [target: local|clusterName|clusterUUID] [json|-|@path]'* ]]
[[ "${help}" == *'reserveServiceID [target: dev|prod|local|clusterName|clusterUUID] [json|-|@path]'* ]]
[[ "${help}" == *'upsertApiCredentialSet [target: local|clusterName|clusterUUID] [json|-|@path]'* ]]

export PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/public-ingress.tidesdb"
for invalid in 198.18.0.1 198.18.0.1/31 198.18.0.1/32,198.18.0.1/32 198.18.0.2/32,198.18.0.1/32 198.19.0.1/32; do
   if "${mothership_bin}" configureTestClusterPublicIngressSource absent --keep --bind "${invalid}" >"${workdir}/public-ingress.log" 2>&1; then
      echo "invalid public ingress prefix unexpectedly accepted: ${invalid}" >&2
      exit 1
   fi
   grep -q 'public ingress bindings require one or two canonical 198.18/16 /32 prefixes' "${workdir}/public-ingress.log"
done
for selection in 198.18.0.1/32,198.18.0.2/32 --clear; do
   if "${mothership_bin}" configureTestClusterPublicIngressSource absent --keep --bind "${selection}" >"${workdir}/public-ingress.log" 2>&1; then
      echo "public ingress unexpectedly found the absent cluster" >&2
      exit 1
   fi
   grep -q 'record not found' "${workdir}/public-ingress.log"
done
unset PRODIGY_MOTHERSHIP_TIDESDB_PATH

# This command validates its JSON before it opens a control socket.  The local
# target is intentionally unavailable in this input-contract test; each valid
# source must therefore reach the same non-secret control-target failure.
api_request='{"applicationID":15,"upsertCredentials":[{"name":"input-contract","provider":"test","material":"not-a-secret"}]}'
api_file="${workdir}/api-request.json"
printf '%s\n' "${api_request}" >"${api_file}"
index=0
for source in "${api_request}" - "@${api_file}"; do
   index=$((index + 1))
   output="${workdir}/api-${index}.log"
   if [[ "${source}" == - ]]; then
      printf '%s\n' "${api_request}" | PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/api.tidesdb" \
         "${mothership_bin}" upsertApiCredentialSet local - >"${output}" 2>&1 && exit 1
   else
      PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/api.tidesdb" \
         "${mothership_bin}" upsertApiCredentialSet local "${source}" >"${output}" 2>&1 && exit 1
   fi
   ! grep -Eq 'not-a-secret|invalid json for upsertApiCredentialSet|json input exceeds' "${output}"
   grep -Eq '^failed to configure local control target:' "${output}"
done

for source in - "@${invalid_file}"; do
   output="${workdir}/api-invalid-$(basename "${source}" | tr '@/' '__').log"
   if [[ "${source}" == - ]]; then
      printf '{\n' | PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/api-invalid.tidesdb" \
         "${mothership_bin}" upsertApiCredentialSet local - >"${output}" 2>&1 && exit 1
   else
      PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/api-invalid.tidesdb" \
         "${mothership_bin}" upsertApiCredentialSet local "${source}" >"${output}" 2>&1 && exit 1
   fi
   grep -Eqx 'invalid json for upsertApiCredentialSet' "${output}"
done

oversize_file="${workdir}/api-oversize.json"
truncate -s $((4 * 1024 * 1024 + 1)) "${oversize_file}"
if PRODIGY_MOTHERSHIP_TIDESDB_PATH="${workdir}/api-oversize.tidesdb" \
   "${mothership_bin}" upsertApiCredentialSet local "@${oversize_file}" >"${workdir}/api-oversize.log" 2>&1
then
   echo "oversize API credential JSON unexpectedly succeeded" >&2
   exit 1
fi
grep -Eqx 'upsertApiCredentialSet json input exceeds 4194304 bytes' "${workdir}/api-oversize.log"

python3 - "${mothership_bin}" "${workdir}" <<'PY'
import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

binary, directory = sys.argv[1:]
directory = Path(directory)
control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
control.bind(str(directory / 'parse-only.sock'))
# A bound, non-listening socket satisfies target discovery without a live
# control plane. The absent artifact must stop deploy before any connection.
env = dict(os.environ, PRODIGY_MOTHERSHIP_SOCKET=str(directory / 'parse-only.sock'),
           PRODIGY_MOTHERSHIP_TIDESDB_PATH=str(directory / 'parse-only.tidesdb'))
plan = {
    'config': {'applicationID': 42, 'versionID': 1,
               'architecture': os.uname().machine,
               'type': 'ApplicationType::stateless', 'nLogicalCores': 1,
               'memoryMB': 64, 'filesystemMB': 64, 'storageMB': 64},
    'isStateful': False, 'stateless': {'nBase': 1, 'maxPerMachineRatio': 1.0,
                                     'maxPerRackRatio': 1.0},
    'apiCredentials': {'applicationID': 42, 'requiredCredentialNames': []},
}
missing_blob = directory / 'must-not-exist.artifact.zst'
assert not missing_blob.exists()
cases = [('explicit-empty', plan, 'no file exists at containerPath provided')]
omitted = copy.deepcopy(plan)
del omitted['apiCredentials']
cases.append(('omitted-policy', omitted, 'apiCredentials declaration required'))
missing_names = copy.deepcopy(plan)
del missing_names['apiCredentials']['requiredCredentialNames']
cases.append(('omitted-names', missing_names,
              'apiCredentials.requiredCredentialNames required; use [] only for an application without API credentials'))
duplicate = copy.deepcopy(plan)
duplicate['apiCredentials']['requiredCredentialNames'] = ['token', 'token']
cases.append(('duplicate-names', duplicate,
              'apiCredentials.requiredCredentialNames contains duplicate name'))

# Exercise the actual Mothership stateful parser and shared mode validator.
# A valid global plan stops at missing durable group admission, before RPCs.
global_plan = copy.deepcopy(plan)
global_plan['config']['type'] = 'ApplicationType::stateful'
global_plan['isStateful'] = True
del global_plan['stateless']
global_plan['stateful'] = {
    role + 'Prefix': (42 << 48) | (service << 40) | 1023
    for role, service in [('client', 9), ('sibling', 11), ('cousin', 12), ('seeding', 13), ('sharding', 14)]
}
global_plan['stateful'].update(neverShard=True, writerMode='globalSingleWriter')
cases.append(('global-app42', global_plan,
              'deploy failed: global single-writer deployment requires an admitted group before dispatch'))
local_plan = copy.deepcopy(global_plan)
local_plan['stateful']['writerMode'] = 'localSingleWriter'
cases.append(('global-opt-out', local_plan, 'no file exists at containerPath provided'))
all_masters = copy.deepcopy(global_plan)
all_masters['stateful']['writerMode'] = 'allMasters'
cases.append(('all-masters-enum', all_masters, 'no file exists at containerPath provided'))
legacy_plan = copy.deepcopy(global_plan)
del legacy_plan['stateful']['writerMode']
legacy_plan['stateful'].update(allMasters=False, globalSingleWriter=True)
cases.append(('legacy-global-app42', legacy_plan,
              'deploy failed: global single-writer deployment requires an admitted group before dispatch'))
for name, flags in [('all-first', {'allMasters': True, 'globalSingleWriter': True}),
                    ('global-first', {'globalSingleWriter': True, 'allMasters': True})]:
    candidate = copy.deepcopy(global_plan)
    del candidate['stateful']['writerMode']
    candidate['stateful'].update(flags)
    cases.append((name, candidate, 'deploy failed: stateful.allMasters and globalSingleWriter are mutually exclusive'))
for field in ('allMasters', 'globalSingleWriter'):
    candidate = copy.deepcopy(global_plan)
    candidate['stateful'][field] = False
    cases.append(('mixed-' + field, candidate, 'deploy failed: stateful.writerMode cannot be combined with legacy writer flags'))
for value, message in [(True, 'stateful.writerMode requires a string'),
                       ('unknown', 'stateful.writerMode must be localSingleWriter, allMasters, or globalSingleWriter')]:
    candidate = copy.deepcopy(global_plan)
    candidate['stateful']['writerMode'] = value
    cases.append(('invalid-enum-' + str(value), candidate, 'deploy failed: ' + message))
invalid_mode = 'deploy failed: globalSingleWriter requires a stateful unsharded single-writer plan with distinct mesh roles and no hostnet or horizontal scalers'
for name, field, value in [('global-sharded', 'neverShard', False),
                            ('global-role-collision', 'siblingPrefix', global_plan['stateful']['clientPrefix'])]:
    candidate = copy.deepcopy(global_plan)
    candidate['stateful'][field] = value
    cases.append((name, candidate, invalid_mode))
wrong_type = copy.deepcopy(legacy_plan)
wrong_type['stateful']['globalSingleWriter'] = 'true'
cases.append(('global-bool-required', wrong_type, 'deploy failed: stateful.globalSingleWriter requires a bool'))
hostnet = copy.deepcopy(global_plan)
hostnet['useHostNetworkNamespace'] = True
cases.append(('global-hostnet', hostnet, invalid_mode))

try:
    for name, candidate, expected in cases:
        path = directory / (name + '.json')
        path.write_text(json.dumps(candidate))
        result = subprocess.run([binary, 'deploy', 'local', '@' + str(path), str(missing_blob)],
                                env=env, capture_output=True, text=True, timeout=15)
        output = result.stdout + result.stderr
        assert result.returncode != 0 and expected in output.splitlines(), (name, result.returncode, output)
        assert 'mothership control connect' not in output, (name, output)
finally:
    control.close()
PY

# The provider-plan check must reject mutation-capable inputs before credential
# or cluster persistence, and must never invoke the create lifecycle.
python3 - "${mothership_bin}" "${workdir}" <<'PYTEST'
import copy
import json
import os
from pathlib import Path
import subprocess
import sys

binary, directory = sys.argv[1:]
directory = Path(directory)
base = {'name': 'must-not-create', 'deploymentMode': 'remote', 'provider': 'vultr',
        'providerCredentialName': 'not-registered',
        'machineSchemas': [{'schema': 'plan', 'kind': 'vm',
                            'providerMachineType': 'vhp-8c-16gb-amd'}]}
cases = []
for field in ('providerCredentialOverride', 'dnsProviderCredentialOverride'):
    candidate = copy.deepcopy(base)
    candidate[field] = {'material': 'must-not-persist'}
    cases.append((field, candidate, 'inline credentials, tunnel connectivity, and test inputs are not supported', []))
candidate = copy.deepcopy(base)
candidate['mothershipConnectivity'] = {'kind': 'tunnelProvider',
    'providerContainerBlobPath': '/must-not-read', 'dialEndpoint': 'example.com:443',
    'egressHost': '1.1.1.1', 'egressPort': 443}
cases.append(('tunnel', candidate, 'inline credentials, tunnel connectivity, and test inputs are not supported', []))
candidate = copy.deepcopy(base)
candidate['test'] = {}
cases.append(('test', candidate, 'inline credentials, tunnel connectivity, and test inputs are not supported', []))
for mode, provider, schemas in [('local', 'vultr', base['machineSchemas']),
                                 ('remote', 'aws', base['machineSchemas']),
                                 ('remote', 'vultr', [])]:
    candidate = copy.deepcopy(base)
    candidate.update(deploymentMode=mode, provider=provider, machineSchemas=schemas)
    cases.append((mode + provider + str(len(schemas)), candidate,
                  'requires remote Vultr and nonempty machineSchemas', []))
cases.append(('bundle-argument', base, 'usage: checkClusterProviderPlan', ['/must-not-read']))
for name, candidate, expected, extra in cases:
    database = directory / ('provider-plan-' + name + '.tidesdb')
    env = dict(os.environ, PRODIGY_MOTHERSHIP_TIDESDB_PATH=str(database))
    result = subprocess.run([binary, 'checkClusterProviderPlan', json.dumps(candidate), *extra],
                            env=env, capture_output=True, text=True, timeout=15)
    output = result.stdout + result.stderr
    assert result.returncode != 0 and expected in output, (name, result.returncode, output)
    assert 'must-not-persist' not in output, (name, output)
    assert not database.exists(), (name, 'rejection opened the registry')
    listing = subprocess.run([binary, 'printClusters'], env=env, capture_output=True, text=True, timeout=15)
    assert listing.returncode == 0 and 'printClusters success=1 count=0' in listing.stdout + listing.stderr, (name, listing.stdout, listing.stderr)
    credentials = subprocess.run([binary, 'pullProviderCredentials'], env=env, capture_output=True, text=True, timeout=15)
    assert credentials.returncode == 0 and 'pullProviderCredentials success=1 count=0' in credentials.stdout + credentials.stderr, (name, credentials.stdout, credentials.stderr)
PYTEST

[[ "${help}" == *'checkClusterProviderPlan [json|-|@path]'* ]]

# A new baseline intent must persist and resume before missing-cluster
# admission fails. This catches a second registry open while the first holds
# the database lock, without contacting a control plane or provider.
python3 - "${mothership_bin}" "${workdir}" <<'PYBASELINE'
import json
import os
from pathlib import Path
import subprocess
import sys

binary, directory = sys.argv[1:]
directory = Path(directory)
request = {
    'schema': 'mothership.nametag-source-baseline.v1',
    'operationUUID': '0x11',
    'clusterName': 'missing-baseline-cluster',
    'clusterUUID': '0x12',
    'probeDeploymentID': (11 << 48) | 1,
    'hotDeploymentID': (3 << 48) | 1,
    'coldDeploymentID': (4 << 48) | 1,
    'radarDeploymentID': (5 << 48) | 1,
    'pulseDeploymentID': (2 << 48) | 1,
    'truthDeploymentID': (10 << 48) | 1,
    'deadlineSeconds': 900,
}
path = directory / 'source-baseline.json'
path.write_text(json.dumps(request))
env = dict(os.environ, PRODIGY_MOTHERSHIP_TIDESDB_PATH=str(directory / 'baseline.tidesdb'))
for schema, resumes, expected in (
    ('mothership.nametag-source-baseline.v1', (False, False), 'new Nametag source baseline requires the single-shard protocol'),
    ('mothership.nametag-source-baseline.v2', (False, True), 'record not found'),
):
    request['schema'] = schema
    path.write_text(json.dumps(request))
    for resumed in resumes:
        result = subprocess.run([binary, 'nametagSourceBaseline', str(path)], env=env,
                                capture_output=True, text=True, timeout=15)
        output = result.stdout + result.stderr
        assert result.returncode != 0, output
        response = json.loads(next(line for line in output.splitlines() if line.startswith('{"success":')))
        assert response['success'] is False and response['resumed'] is resumed, response
        assert response['failure'] == expected, response
PYBASELINE

# Named ACME accounts: the account commands parse strictly, create is
# idempotent only for the identical contact, cluster requests reject an inline
# contact beside an account reference, and the store is owner-only.
python3 - "${mothership_bin}" "${workdir}" <<'PYACME'
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

binary, directory = sys.argv[1:]
root = Path(directory) / 'acme-accounts.tidesdb'
env = dict(os.environ, PRODIGY_MOTHERSHIP_TIDESDB_PATH=str(root))

def run(*args, ok=True):
    result = subprocess.run([binary, *args], env=env, capture_output=True, text=True, timeout=15)
    output = result.stdout + result.stderr
    assert (result.returncode == 0) == ok, (args, result.returncode, output)
    assert 'mothership control connect' not in output, (args, output)
    return output.splitlines()

account = {'name': 'letsencrypt-ops', 'accountEmail': 'ops@example.com', 'termsAgreed': True}
assert 'createACMEAccount success=1 created=1' in run('createACMEAccount', json.dumps(account))
account_file = Path(directory) / 'acme-account.json'
account_file.write_text(json.dumps(account))
assert 'createACMEAccount success=1 created=0' in run('createACMEAccount', '@' + str(account_file))
conflict = dict(account, accountEmail='security@example.com')
assert any('already exists with a different contact' in line for line in run('createACMEAccount', json.dumps(conflict), ok=False))

invalid = [
    ('{"name":"a","accountEmail":"ops@example.com","termsAgreed":true,"extra":1}', 'createACMEAccount invalid field'),
    ('{"name":"a","name":"b","accountEmail":"ops@example.com","termsAgreed":true}', 'createACMEAccount.name requires one string'),
    ('{"name":"a","accountEmail":"ops@example.com","termsAgreed":"yes"}', 'createACMEAccount.termsAgreed requires one bool'),
    ('{"name":"a","accountEmail":"ops@example.com"}', 'createACMEAccount requires name, accountEmail, and termsAgreed'),
    ('["not-an-object"]', 'createACMEAccount requires object json'),
    ('{"name":"a","accountEmail":"-ops@example.com","termsAgreed":true}',
     'createACMEAccount success=0 failure=acme account accountEmail must be local@domain with a dotted DNS name'),
    ('{"name":"a\\u0000b","accountEmail":"ops@example.com","termsAgreed":true}',
     'createACMEAccount success=0 failure=acme account name must be 1..64 characters of [A-Za-z0-9._-]'),
    ('{"name":"a","accountEmail":"ops@example.com","termsAgreed":false}',
     'createACMEAccount success=0 failure=acme account requires termsAgreed=true'),
]
for request, expected in invalid:
    assert expected in run('createACMEAccount', request, ok=False), (request, expected)

assert 'pullACMEAccounts success=1 count=1' in run('pullACMEAccounts')
assert 'pullACMEAccount success=1' in run('pullACMEAccount', 'letsencrypt-ops')
assert any(line.startswith('pullACMEAccount success=0') for line in run('pullACMEAccount', 'missing', ok=False))
assert 'updateACMEAccount success=1 changed=1 clusters=0 configured=0 failed=0' in run('updateACMEAccount', json.dumps(conflict))
assert 'updateACMEAccount success=1 changed=0 clusters=0 configured=0 failed=0' in run('updateACMEAccount', json.dumps(conflict))
assert any('acme account not found' in line for line in run('updateACMEAccount', json.dumps(dict(conflict, name='missing')), ok=False))

inline = {'accountEmail': 'ops@example.com', 'termsAgreed': True}
cluster = {'name': 'acme-cli', 'deploymentMode': 'local', 'dnsProvider': 'cloudflare', 'dnsProviderCredentialName': 'prod-dns'}
assert 'createCluster success=0 failure=acmeAccountName and inline acme are mutually exclusive' in \
    run('createCluster', json.dumps(dict(cluster, acme=inline, acmeAccountName='letsencrypt-ops')), ok=False)
assert 'createCluster success=0 failure=acme account not found' in \
    run('createCluster', json.dumps(dict(cluster, acmeAccountName='missing')), ok=False)
assert 'createCluster.acmeAccountName requires one string' in \
    run('createCluster', '{"name":"acme-cli","acmeAccountName":"letsencrypt-ops","acmeAccountName":"other"}', ok=False)
assert 'printClusters success=1 count=0' in run('printClusters')
dns = {'dnsProvider': 'cloudflare', 'dnsProviderCredentialName': 'prod-dns'}
assert 'enableClusterDNSACME success=0 failure=acmeAccountName and inline acme are mutually exclusive' in \
    run('enableClusterDNSACME', 'acme-cli', json.dumps(dict(dns, acme=inline, acmeAccountName='letsencrypt-ops')), ok=False)
assert 'enableClusterDNSACME success=0 failure=acme account not found' in \
    run('enableClusterDNSACME', 'acme-cli', json.dumps(dict(dns, acmeAccountName='missing')), ok=False)

store = root / 'acme_accounts'
assert stat.S_IMODE(store.stat().st_mode) == 0o700, oct(store.stat().st_mode)
for entry in store.rglob('*'):
    assert stat.S_IMODE(entry.lstat().st_mode) & 0o077 == 0, (entry, oct(entry.lstat().st_mode))

assert 'removeACMEAccount success=1 removed=1 name=letsencrypt-ops' in run('removeACMEAccount', 'letsencrypt-ops')
assert any(line.startswith('removeACMEAccount success=0') for line in run('removeACMEAccount', 'letsencrypt-ops', ok=False))
assert 'pullACMEAccounts success=1 count=0' in run('pullACMEAccounts')
PYACME

echo "PASS: mothership JSON inputs and deploy credential declarations use the active CLI parser"
