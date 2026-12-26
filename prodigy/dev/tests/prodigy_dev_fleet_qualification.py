#!/usr/bin/env python3
"""Runs a fleet of whole test clusters through failures, and records evidence.

This is a client of Mothership and nothing else: Mothership creates the
clusters, joins them with a simulated internet, deploys, injects the faults and
removes everything. The script asks, watches and judges.

    prodigy_dev_fleet_qualification.py PRODIGY MOTHERSHIP [phase ...]
"""

import contextlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

AGGREGATE = '2602:fdff::/40'
SHARED = '2602:fdff::/48'
REPOSITORY = pathlib.Path(__file__).resolve().parents[3]
PHASES = ('membership', 'master', 'site')


class Failure(Exception):
    pass


def fields(line):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line))


class Mothership:
    def __init__(self, binary, evidence):
        self.binary, self.evidence, self.count = binary, evidence, 0
        self.environment = {**os.environ, 'PRODIGY_MOTHERSHIP_TIDESDB_PATH': str(evidence / 'mothership.tidesdb')}

    def __call__(self, *arguments, timeout=60, check=True):
        self.count += 1
        started = time.time()
        with open(self.evidence / f'{self.count:04}-{arguments[0]}.log', 'w+') as log:
            try:
                status = subprocess.run([self.binary, *map(str, arguments)], stdout=log, stderr=subprocess.STDOUT, env=self.environment,
                                        timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                status = 'timeout'
            log.seek(0)
            output = log.read()
        with open(self.evidence / 'commands.jsonl', 'a') as receipts:
            print(json.dumps({'command': arguments, 'status': status, 'startedMs': int(started * 1000), 'endedMs': int(time.time() * 1000)}),
                  file=receipts)
        if check and status != 0:
            raise Failure(f'{arguments[0]} failed ({status}): {output[-2000:]}')
        return output


class Cluster:
    def __init__(self, mothership, name, machines, brains):
        self.mothership, self.name, self.machines = mothership, name, machines
        output = mothership('createCluster', json.dumps({
            'name': name, 'deploymentMode': 'test', 'nBrains': brains,
            'machineSchemas': [{'schema': 'fleet-machine', 'kind': 'vm', 'vmImageURI': 'test://virtual-datacenter'}],
            'bgp': {'enabled': True},
            'test': {'machineCount': machines, 'machineLogicalCores': 4, 'machineMemoryMB': 4096, 'machineStorageMB': 4096,
                     'brainBootstrapFamily': 'private6', 'enableFakeIpv4Boundary': False}}), timeout=300)
        workspace = re.search(r'test workspaceRoot=(\S+)', output)
        if workspace is None:
            raise Failure(f'createCluster did not report the workspace of {name}')
        self.workspace = pathlib.Path(workspace.group(1))
        manifest = json.loads((self.workspace / 'test-cluster-manifest.json').read_text())
        self.tag = manifest['datacenterFragment']
        self.slice = f'2602:fdff:{self.tag:x}::/48'

    def router(self):
        return json.loads((self.workspace / 'site-router.json').read_text())

    def announces(self, prefix):
        """How many machines carry a prefix to the site's router."""
        return sum(prefix in held for held in self.router()['sessions'].values())

    def router_log(self):
        return (self.workspace / 'site-router.log').read_text()

    def internet(self, **connection):
        self.mothership('configureTestClusterInternet', self.name, json.dumps(connection))

    def report(self):
        return self.mothership('clusterReport', self.name, check=False, timeout=15)

    def healthy(self):
        report = self.report()
        return len(re.findall(r'^\s*Machine: state=healthy ', report, re.M)) == self.machines

    def master(self):
        """The index of the machine whose Brain leads."""
        for index, block in enumerate(re.split(r'^\s*Machine: ', self.report(), flags=re.M)[1:]):
            if 'activeMaster=1' in block or 'currentMaster=1' in block:
                return index + 1
        raise Failure(f'{self.name} reports no master')


class Fleet:
    def __init__(self, mothership):
        self.mothership, self.clusters = mothership, {}

    def status(self):
        """{cluster: its fields, and those of its peers under `peers`}."""
        views, current = {}, None
        for line in self.mothership('fleetStatus', timeout=30, check=False).splitlines():
            if line.startswith('  cluster='):
                current = views.setdefault(fields(line)['cluster'], {**fields(line), 'peers': {}})
            elif line.startswith('    peer=') and current is not None:
                current['peers'][fields(line)['peer']] = fields(line)
        return views

    def connected(self, names=None):
        names = sorted(names or self.clusters)
        views = self.status()
        return all(name in views and views[name].get('answered') == '1' and
                   all(views[name]['peers'].get(peer, {}).get('linkUp') == '1' for peer in names if peer != name) for name in names)


class Qualification:
    def __init__(self, evidence, mothership):
        self.evidence, self.mothership, self.fleet, self.failures = evidence, mothership, Fleet(mothership), 0

    def expect(self, condition, name):
        line = f'{"PASS" if condition else "FAIL"}: {name}'
        print(line, flush=True)
        with open(self.evidence / 'results.txt', 'a') as results:
            print(line, file=results)
        self.failures += not condition

    def within(self, seconds, name, probe, every=0.5):
        """Waits for `probe` and records how long it took."""
        started = time.monotonic()
        while True:
            with contextlib.suppress(OSError, ValueError, KeyError):
                if probe():
                    self.expect(True, f'{name} ({time.monotonic() - started:.1f} s of {seconds} s)')
                    return True
            if time.monotonic() - started > seconds:
                self.expect(False, f'{name} (not within {seconds} s)')
                return False
            time.sleep(every)

    def create(self):
        for name in ('home', 'east', 'west'):
            self.fleet.clusters[name] = Cluster(self.mothership, name, 3, 3)
        for name, cluster in self.fleet.clusters.items():
            self.within(90, f'{name} is healthy', cluster.healthy)
        self.mothership('connectTestClusters', AGGREGATE, *self.fleet.clusters)
        for name, delay, preference in (('home', 60, 300), ('east', 20, 100), ('west', 80, 200)):
            self.fleet.clusters[name].internet(delayMs=delay, preference=preference)
        for name, cluster in self.fleet.clusters.items():
            self.within(30, f'every machine of {name} peers with its site', lambda c=cluster: len(c.router()['sessions']) >= c.machines)

    def membership(self):
        clusters = self.fleet.clusters
        self.mothership('createFleet', AGGREGATE)
        for name in clusters:
            self.mothership('addFleetCluster', name, timeout=120)
        self.within(60, 'every cluster holds a link to every other', self.fleet.connected)
        for name, cluster in clusters.items():
            self.within(30, f'every machine of {name} announces its slice', lambda c=cluster: c.announces(c.slice) == c.machines)
            self.within(60, f'every machine of {name} announces the shared prefix', lambda c=cluster: c.announces(SHARED) == c.machines)
        self.expect(all(cluster.router()['refused'] == {} for cluster in clusters.values()), 'no site announces what its provider would refuse')

    def master(self):
        east = self.fleet.clusters['east']
        index, before = east.master(), east.router_log()
        self.mothership('faultTestCluster', 'east', 'crash', index, 20000, 0, 0, 0, timeout=90)
        self.within(30, 'the links return with the new master', self.fleet.connected)
        withdrawn = [line for line in east.router_log()[len(before):].splitlines() if line.split(' ')[1] == 'withdraw']
        self.expect(not withdrawn, 'a new master withdraws no prefix')
        self.within(90, 'the crashed machine announces again', lambda: east.announces(east.slice) == east.machines)

    def site(self):
        clusters = self.fleet.clusters
        others = [name for name in clusters if name != 'west']
        clusters['west'].internet(up=False)
        self.within(30, 'the others see that west is gone',
                    lambda: all(self.fleet.status()[name]['peers']['west']['linkUp'] == '0' for name in others))
        self.expect(self.fleet.connected(others), 'the others stay connected')
        self.expect(all(clusters[name].announces(SHARED) == clusters[name].machines for name in others), 'and keep serving')
        clusters['west'].internet(up=True, delayMs=80, preference=200)
        self.within(30, 'west comes back without help', self.fleet.connected)
        clusters['west'].internet(up=True, lossPermille=1000)
        self.within(30, 'a silent failure is noticed too',
                    lambda: all(self.fleet.status()[name]['peers']['west']['linkUp'] == '0' for name in others))
        clusters['west'].internet(up=True, delayMs=80, preference=200)
        self.within(30, 'and ends without help', self.fleet.connected)
        clusters['west'].internet(up=True, delayMs=80, lossPermille=50, preference=200)
        time.sleep(10)
        self.expect(self.fleet.connected(), 'five percent loss each way does not cut a link')
        clusters['west'].internet(up=True, delayMs=80, preference=200)

    def remove(self):
        for cluster in self.fleet.clusters.values():
            kept = self.evidence / cluster.name
            kept.mkdir()
            for path in cluster.workspace.glob('*'):
                if path.is_file() and path.suffix in ('.log', '.json') and path.stat().st_size < 64 << 20:
                    shutil.copy(path, kept)
        for line in self.mothership('fleetStatus', check=False).splitlines():
            if line.startswith('  cluster='):
                self.mothership('removeFleetCluster', fields(line)['cluster'], '--force', '--now', check=False, timeout=60)
        for name, cluster in self.fleet.clusters.items():
            self.mothership('removeCluster', name, check=False, timeout=180)
            self.expect(not cluster.workspace.exists(), f'{name} leaves nothing behind')


def main():
    if len(sys.argv) < 3 or os.geteuid() != 0:
        raise SystemExit(__doc__)
    prodigy, mothership = (pathlib.Path(argument).resolve() for argument in sys.argv[1:3])
    if prodigy.parent != mothership.parent:
        raise SystemExit('Prodigy and Mothership must be sibling release artifacts')
    phases = sys.argv[3:] or PHASES
    if set(phases) - set(PHASES):
        raise SystemExit(f'phases: {" ".join(PHASES)}')
    (REPOSITORY / '.run').mkdir(exist_ok=True)
    evidence = pathlib.Path(tempfile.mkdtemp(prefix='prodigy-fleet-qualification.', dir=REPOSITORY / '.run'))
    print(f'FLEET_QUALIFICATION_EVIDENCE={evidence}', flush=True)
    run = Qualification(evidence, Mothership(mothership, evidence))
    try:
        run.create()
        for phase in phases:
            getattr(run, phase)()
    except Failure as failure:
        run.expect(False, str(failure))
    finally:
        run.remove()
    print(f'{run.failures} failed')
    sys.exit(1 if run.failures else 0)


if __name__ == '__main__':
    main()
