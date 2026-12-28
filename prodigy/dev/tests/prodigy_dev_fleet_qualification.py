#!/usr/bin/env python3
"""Runs a fleet of whole test clusters through failures, and records evidence.

This is a client of Mothership and nothing else: Mothership creates the
clusters, joins them with a simulated internet, deploys, injects the faults and
removes everything. The script asks, watches and judges.

    prodigy_dev_fleet_qualification.py PRODIGY MOTHERSHIP [last phase]

It tells one story, and a phase needs those before it: the cluster `home` runs a
store on its own, becomes a fleet and serves clients. `east` and `west` join, copy its data and
serve too. The store grows in all three at once. A master and then a whole site
fail. In the end the clients move away from `home`, and it is removed. Clients
write all the while, and at the end every write that was confirmed to a client
has to be in every copy.
"""

import contextlib
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

AGGREGATE = '2602:fdff::/40'
SHARED = '2602:fdff::/48'
CLIENTS = '2602:fdff::4650:1', 7400  # the front's address in the shared prefix
SHARED4 = '192.88.99.0/24'  # public, and nobody's: the retired 6to4 relays had it
CLIENTS4 = '192.88.99.80', 7400
STORE, FRONT = 'FleetProbeStore', 'FleetProbeFront'
CORES = 4
# What Prodigy keeps of each machine for itself (ProdigyMachineReservedResources).
RESERVED_CORES, RESERVED_MEMORY_MB = 2, 4096
CONNECTIONS = {'home': (60, 300), 'east': (20, 100), 'west': (80, 200)}  # round trip in ms, and who gets clients first
TESTS = pathlib.Path(__file__).resolve().parent
REPOSITORY = TESTS.parents[2]
PHASES = ('home', 'join', 'growth', 'master', 'site', 'move')


class Failure(Exception):
    pass


def fields(line):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line))


class Mothership:
    def __init__(self, binary, evidence):
        self.binary, self.evidence, self.count = binary, evidence, 0
        # The evidence may be on a mount shared with the host, where Mothership's socket cannot be.
        self.state = pathlib.Path(tempfile.mkdtemp(prefix='prodigy-fleet-qualification.', dir='/run')) / 'mothership.tidesdb'
        self.environment = {**os.environ, 'PRODIGY_MOTHERSHIP_TIDESDB_PATH': str(self.state)}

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
            print(json.dumps({'command': [*map(str, arguments)], 'status': status, 'startedMs': int(started * 1000), 'endedMs': int(time.time() * 1000)}),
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
            'bgp': {'enabled': True}, 'sharedCpuOvercommit': 2,
            'test': {'machineCount': machines, 'machineLogicalCores': CORES, 'machineMemoryMB': RESERVED_MEMORY_MB + 4096, 'machineStorageMB': 8192,
                     'storageDeviceCount': 1, 'storageDeviceMB': 2048,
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
        """Changes the connection. What is not named is as at the start."""
        delay, preference = CONNECTIONS[self.name]
        self.mothership('configureTestClusterInternet', self.name, json.dumps({'delayMs': delay, 'preference': preference, **connection}))

    def stores(self, said='storage'):
        """What the members of the store call the disks that they run on, or something else they said when they started."""
        logs = self.mothership('containerLogs', self.name, STORE, 262144, check=False, timeout=30)
        return {fields(line)[said] for line in logs.splitlines() if 'fleet-probe start=' in line and ' storage=' in line}

    def copies(self):
        """{group: {member: {origin tag: (count, digest)}}}, as each member of the store said last."""
        found = {}
        for line in self.mothership('containerLogs', self.name, STORE, 262144, check=False, timeout=30).splitlines():
            if 'fleet-probe holds ' in line:
                said = fields(line)
                totals = {int(key[4:]): (int(value.split(':')[0]), int(value.split(':')[1], 16))
                          for key, value in said.items() if key.startswith('from') and ':' in value}
                found.setdefault(int(said['group']), {})[said['member']] = totals
        return found

    def report(self):
        return self.mothership('clusterReport', self.name, check=False, timeout=15)

    def healthy(self):
        report = self.report()
        return len(re.findall(r'^\s*Machine: state=healthy ', report, re.M)) == self.machines

    def machine_reports(self):
        """What the report says of each machine, by the machine's index."""
        nodes = json.loads((self.workspace / 'test-cluster-manifest.json').read_text())['nodes']
        found = {}
        for block in re.split(r'^\s*Machine: ', self.report(), flags=re.M)[1:]:
            # The report lists the machines in any order.
            address = re.search(r' sshAddress=(\S+)', block).group(1)
            found[next(node['index'] for node in nodes if address in (node['ipv4'], node['private6']))] = block
        return found

    def master(self):
        """The index of the machine whose Brain leads."""
        for index, block in self.machine_reports().items():
            if 'activeMaster=1' in block or 'currentMaster=1' in block:
                return index
        raise Failure(f'{self.name} reports no master')

    def runs(self, application, reports=None):
        """The machines that run a copy of this application."""
        if reports is None:
            reports = self.machine_reports()
        return {index for index, block in reports.items()
                if application in re.search(r'^\s*placement .*? applications=(\S*)', block, re.M).group(1).split(',')}


def mix(value):
    value = (value ^ value >> 30) * 0xBF58476D1CE4E5B9 & 0xFFFFFFFFFFFFFFFF
    value = (value ^ value >> 27) * 0x94D049BB133111EB & 0xFFFFFFFFFFFFFFFF
    return value ^ value >> 31


class Client(threading.Thread):
    """Writes to one shard group without a pause, at the address that all
    clusters share. It repeats a write until somebody confirms it."""

    def __init__(self, group, evidence):
        super().__init__(daemon=True)
        self.group, self.log = group, open(evidence / f'client-{group}.jsonl', 'w')
        self.confirmed = {}  # tag: the writes that this cluster confirmed
        self.doubtful = set()  # writes that got no answer once: any cluster may have them too
        self.answers = []  # (when, seconds it took, tag)
        self.stopping = threading.Event()

    def ask(self, connection, request):
        connection.sendall(request.encode() + b'\n')
        reply = b''
        while not reply.endswith(b'\n'):
            received = connection.recv(512)
            if not received:
                raise OSError('closed')
            reply += received
        return reply.decode().strip()

    def run(self):
        connection, write, first = None, 1, None
        while not self.stopping.is_set():
            started = time.monotonic()
            first = first or started
            try:
                connection = connection or socket.create_connection(CLIENTS, timeout=2)
                reply = self.ask(connection, f'write {self.group} {write} 1')
            except OSError as error:
                reply = f'error {error}'
                if connection is not None:
                    connection.close()
                connection = None
            ended = time.monotonic()
            print(json.dumps({'write': write, 'at': time.time(), 'seconds': round(ended - started, 4), 'reply': reply}), file=self.log, flush=True)
            if reply.startswith('wrote '):
                tag = int(fields(reply)['cluster'])
                self.confirmed.setdefault(tag, set()).add(write)
                self.answers.append((ended, ended - first, tag))
                write, first = write + 1, None
                time.sleep(0.05)
            else:
                self.doubtful.add(write)
                time.sleep(0.1)

    def stop(self):
        self.stopping.set()
        self.join(10)

    def since(self, moment):
        return [answer for answer in list(self.answers) if answer[0] >= moment]

    def wrong(self, tag, held):
        """Why a copy cannot be right about the writes taken in a cluster, or None."""
        count, digest = held
        confirmed, doubtful = self.confirmed.get(tag, set()), sorted(self.doubtful - self.confirmed.get(tag, set()))
        for write in confirmed:
            digest ^= mix(write)
        extra = count - len(confirmed)
        if extra < 0:
            return f'{-extra} confirmed writes are missing'
        # What is left must be some of the doubtful writes. XOR has a basis.
        reached = {0: 0}
        for write in doubtful[:18]:
            reached = {**{value ^ mix(write): size + 1 for value, size in reached.items()}, **reached}
        return None if digest in reached or len(doubtful) > 18 else 'it holds other writes than those that were sent'


class Phone(threading.Thread):
    """Keep the same socket and the home front's connection ID across every move."""

    def __init__(self, home, evidence):
        super().__init__(daemon=True)
        logs = home.mothership('containerLogs', home.name, FRONT, 262144, timeout=30)
        ids = re.findall(r'fleet-probe quic front=([0-9a-fA-F]+) cid=([0-9a-fA-F]{32})\b', logs)
        if not ids:
            raise Failure('no home front reported a QUIC connection ID')
        name, cid = ids[-1]
        self.request = b'\x40' + bytes.fromhex(cid) + b'read'
        self.expected = f'quic cluster={home.tag} front={home.tag}/{name}'
        self.log = evidence / 'phone.jsonl'
        self.answers = []
        self.wrong = None
        self.stopping = threading.Event()
        self.started = time.monotonic()

    def run(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as connection, self.log.open('w') as log:
                connection.connect((CLIENTS[0], CLIENTS[1] + 1))
                connection.settimeout(0.2)
                while not self.stopping.is_set():
                    started = time.monotonic()
                    try:
                        connection.send(self.request)
                        reply = connection.recv(512).decode('ascii', errors='replace').strip()
                        if reply == self.expected:
                            self.answers.append((started, time.monotonic()))
                        else:
                            self.wrong = reply
                    except OSError as error:
                        reply = f'error {error}'
                    elapsed = time.monotonic() - started
                    print(json.dumps({'at': time.time(), 'seconds': round(elapsed, 4), 'reply': reply}), file=log, flush=True)
                    self.stopping.wait(max(0, 0.2 - elapsed))
        except OSError as error:
            self.wrong = str(error)

    def stop(self):
        self.stopping.set()
        self.join()

    def longest_gap(self):
        times = [self.started, *(ended for _, ended in self.answers), time.monotonic()]
        return max(b - a for a, b in zip(times, times[1:]))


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
    def __init__(self, evidence, mothership, prodigy):
        self.evidence, self.mothership, self.prodigy = evidence, mothership, prodigy
        self.fleet, self.clients, self.failures = Fleet(mothership), [], 0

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

    # ---- what the phases share

    def create(self):
        for name in CONNECTIONS:
            self.fleet.clusters[name] = Cluster(self.mothership, name, 3, 3)
        self.connect()

    def connect(self):
        for name, cluster in self.fleet.clusters.items():
            self.within(90, f'{name} is healthy', cluster.healthy)
        self.mothership('connectTestClusters', AGGREGATE, *self.fleet.clusters)
        for name, cluster in self.fleet.clusters.items():
            cluster.internet()
            self.within(30, f'every machine of {name} peers with its site', lambda c=cluster: len(c.router()['sessions']) >= c.machines)

        # A client of the fleet reaches its IPv4 addresses through the simulated internet too.
        subprocess.run(['ip', 'route', 'replace', SHARED4, 'via', '100.65.0.1', 'dev', 'vdhinternet', 'src', '100.65.0.2'], check=True)

    def shell(self, command, *arguments, timeout=30):
        """One of the functions that make the probe application's plans and image."""
        script = f'source "$1/prodigy_dev_discombobulator_artifact_helpers.sh"; source "$1/prodigy_dev_fleet_probe_plans.sh"; shift; {command} "$@"'
        done = subprocess.run(['bash', '-euo', 'pipefail', '-c', script, 'bash', TESTS, *map(str, arguments)],
                              capture_output=True, text=True, timeout=timeout)
        if done.returncode != 0:
            raise Failure(f'{command} failed: {done.stdout[-1000:]}{done.stderr[-1000:]}')
        return done.stdout

    def deploy(self, name, plan, target='fleet', timeout=240):
        path = self.evidence / f'{name}.json'
        path.write_text(json.dumps(plan, indent=2))
        return self.mothership('deploy', target, f'@{path}', self.image, f'--wait={timeout}', timeout=timeout + 30)

    def store_plan(self, grows):
        plan = json.loads(self.shell('prodigy_dev_fleet_probe_store_plan', STORE, self.architecture, CORES - RESERVED_CORES))
        if not grows:
            del plan['verticalScalers']
        return plan

    def write_to(self, group):
        client = Client(group, self.evidence)
        self.clients.append(client)
        client.start()
        return client

    def served_by(self, name, seconds=30):
        """Waits until all clients are answered in a cluster."""
        tag = self.fleet.clusters[name].tag

        def answered():
            recent = [client.answers[-5:] for client in self.clients]
            return all(len(last) == 5 and all(answer[2] == tag for answer in last) for last in recent)
        return self.within(seconds, f'clients are answered in {name}', answered, every=0.1)

    def ipv4_served_by(self, name, seconds=30):
        """Waits until a client that has only IPv4 is answered in a cluster, over TCP and over UDP."""
        tag = self.fleet.clusters[name].tag

        def answered(kind):
            with socket.socket(socket.AF_INET, kind) as client:
                client.settimeout(2)
                client.connect(CLIENTS4)
                client.send(b'read 0\n')
                return f'holds cluster={tag} ' in client.recv(4096).decode()
        for kind, transport in ((socket.SOCK_STREAM, 'TCP'), (socket.SOCK_DGRAM, 'UDP')):
            self.within(seconds, f'an IPv4 client is answered in {name} over {transport}', lambda: answered(kind))

    def own_address(self, cluster):
        """Index zero puts the application ID in the last word of the cluster's /96."""
        address = f"{cluster.slice.removesuffix('::/48')}:ffff:0:1:0:{self.front_id:x}"

        def answered(kind):
            with socket.socket(socket.AF_INET6, kind) as client:
                client.settimeout(2)
                client.connect((address, CLIENTS[1] + 2))
                client.sendall(b'read 0\n')
                if kind == socket.SOCK_STREAM:
                    with client.makefile('rb') as stream:
                        reply = stream.readline(4096)
                else:
                    reply = client.recv(4096)
                return (reply.startswith(f'holds cluster={cluster.tag} '.encode()) and
                        f' front={cluster.tag}/'.encode() in reply)
        for kind, transport in ((socket.SOCK_STREAM, 'TCP'), (socket.SOCK_DGRAM, 'UDP')):
            self.within(30, f'{cluster.name} answers at {address} over {transport}', lambda: answered(kind))

    def undisturbed(self, started, seconds, name):
        """No client waited longer than this for an answer since then."""
        waits = [max((answer[1] for answer in client.since(started)), default=float('inf')) for client in self.clients]
        self.expect(max(waits) <= seconds, f'{name}: the longest wait of a client was {max(waits):.2f} s of {seconds} s')

    def copied(self, names):
        """Whether three members of every group in these clusters hold the same, and all that clients were told is kept."""
        said = [self.fleet.clusters[name].copies() for name in names]
        for client in self.clients:
            held = [totals for groups in said for totals in groups.get(client.group, {}).values()]
            best = max(held, key=lambda totals: sum(count for count, _ in totals.values()), default=None)
            if best is None or any(sum(totals == best for totals in groups.get(client.group, {}).values()) < 3 for groups in said):
                return False
            if sum(count for count, _ in best.values()) < sum(map(len, client.confirmed.values())):
                return False
        return True

    def settled(self, names, seconds, name):
        """Stops the clients for a moment and compares every copy with what they were told."""
        for client in self.clients:
            client.stop()
        ledger = self.clients
        if self.within(seconds, name, lambda: self.copied(names), every=1):
            groups = self.fleet.clusters[names[0]].copies()
            for client in ledger:
                best = max(groups[client.group].values(), key=lambda totals: sum(count for count, _ in totals.values()))
                problems = {tag: client.wrong(tag, best.get(tag, (0, 0))) for tag in {*best, *client.confirmed}}
                self.expect(not any(problems.values()), f'group {client.group} holds each of the {sum(map(len, client.confirmed.values()))} '
                            f'confirmed writes and no others{"".join(f"; from {tag}: {problem}" for tag, problem in problems.items() if problem)}')

    # ---- the story

    def home(self):
        """A cluster that has run on its own becomes a fleet of one, with its store."""
        home = self.fleet.clusters['home']
        self.architecture = 'aarch64' if os.uname().machine in ('aarch64', 'arm64') else 'x86_64'
        self.image = self.evidence / 'fleet-probe.zst'
        self.shell('prodigy_dev_fleet_probe_artifact', self.prodigy.parent / 'prodigy_fleet_probe_container', self.prodigy.parent, self.architecture,
                   self.evidence / 'image', self.image, timeout=600)
        alone = self.store_plan(grows=False)
        del alone['fleet']
        self.deploy('store-alone', alone, 'home')
        self.within(60, 'the store runs before there is a fleet', lambda: len(home.stores()) == 3)
        before = home.stores()
        self.expect(home.stores('tag') == {str(home.tag)}, 'its members know their datacenter tag when they start')
        self.mothership('createFleet', AGGREGATE, SHARED4)
        self.mothership('addFleetCluster', 'home', timeout=120)
        self.within(30, 'every machine of home announces its slice', lambda: home.announces(home.slice) == home.machines)
        self.deploy('store', self.store_plan(grows=False))
        self.within(60, 'the store goes on in the fleet with its data', lambda: home.stores() == before)
        output = self.deploy('front', json.loads(self.shell('prodigy_dev_fleet_probe_front_plan', FRONT, STORE, self.architecture, *CLIENTS, CLIENTS4[0])))
        assigned = re.search(r'deploy assigned applicationID=(\d+)', output)
        if not assigned:
            raise Failure('the front deployment did not report its application ID')
        self.front_id = int(assigned.group(1))
        self.within(60, 'every machine of home announces the shared prefix', lambda: home.announces(SHARED) == home.machines)
        self.within(30, 'and the shared IPv4 prefix', lambda: home.announces(SHARED4) == home.machines)
        self.write_to(0)
        self.served_by('home')
        self.ipv4_served_by('home')
        self.own_address(home)

    def join(self):
        """Two clusters join, copy what there is and then serve."""
        clusters, started = self.fleet.clusters, time.monotonic()
        for name in ('east', 'west'):
            self.mothership('addFleetCluster', name, '--hold', timeout=120)
        self.within(60, 'every cluster holds a link to every other', self.fleet.connected)
        for name in ('east', 'west'):
            cluster = clusters[name]
            self.within(30, f'every machine of {name} announces its slice', lambda c=cluster: c.announces(c.slice) == c.machines)
            self.within(180, f'{name} runs the store', lambda c=cluster: len(c.copies().get(0, {})) >= 3, every=2)
            self.expect(cluster.announces(SHARED) == 0, f'{name} takes no clients while it is held')
            self.expect(cluster.stores('tag') == {str(cluster.tag)}, f'members of {name} know its tag when they start')
        self.expect(all(answer[2] == clusters['home'].tag for answer in self.clients[0].since(started)), 'home alone answers clients until then')
        for name in ('east', 'west'):
            self.mothership('serveFleetCluster', name)
            self.within(90, f'every machine of {name} announces the shared prefix', lambda c=clusters[name]: c.announces(SHARED) == c.machines)
        self.served_by('east')
        self.ipv4_served_by('east')
        for cluster in clusters.values():
            self.own_address(cluster)
        self.undisturbed(started, 5, 'two clusters joined')
        self.expect(all(cluster.router()['refused'] == {} for cluster in clusters.values()), 'no site announces what its provider would refuse')

    def growth(self):
        """The store gets a second shard group everywhere, and nobody notices."""
        started = time.monotonic()
        self.deploy('store', self.store_plan(grows=True))
        for name, cluster in self.fleet.clusters.items():
            self.within(240, f'{name} has a second shard group', lambda c=cluster: 'group=1' in self.mothership(
                'containerLogs', c.name, STORE, 262144, check=False, timeout=30), every=2)
        self.write_to(1)
        self.served_by('east')
        self.within(60, 'writes to the new group reach every cluster', lambda: all(
            sum(sum(count for count, _ in totals.values()) > 0 for totals in cluster.copies().get(1, {}).values()) >= 3
            for cluster in self.fleet.clusters.values()), every=2)
        self.undisturbed(started, 5, 'the store grew')

    def master(self):
        """The machine whose Brain leads the busiest cluster crashes."""
        east, started = self.fleet.clusters['east'], time.monotonic()
        index, before = east.master(), east.router_log()
        remaining = east.runs(FRONT) - {index}
        self.mothership('faultTestCluster', 'east', 'crash', index, 20000, 0, 0, 0, timeout=90)
        self.within(30, 'the links return with the new master', self.fleet.connected)
        # It returns with nothing, and takes the shared prefix up only once the new master has decided.
        self.within(90, 'the crashed machine announces again', lambda: all(east.announces(prefix) == east.machines for prefix in (east.slice, SHARED)))
        withdrawn = [line for line in east.router_log()[len(before):].splitlines() if line.split(' ')[1] == 'withdraw']
        # Without a copy that answers, the site must send its clients elsewhere.
        if remaining:
            self.expect(not withdrawn, 'a new master withdraws no prefix')
        self.undisturbed(started, 15, 'a machine crashed')

    def site(self):
        """A site is cut off, fails silently, and loses packets."""
        clusters = self.fleet.clusters
        others = [name for name in clusters if name != 'east']
        sees = lambda up: all(self.fleet.status()[name]['peers']['east']['linkUp'] == up for name in others)

        started = time.monotonic()
        clusters['east'].internet(up=False)
        self.served_by('west')
        self.within(30, 'the others see that east is gone', lambda: sees('0'))
        self.undisturbed(started, 10, 'the busiest site was cut off')
        started = time.monotonic()
        time.sleep(15)
        self.undisturbed(started, 1, 'without it nobody waits for it')
        clusters['east'].internet()
        self.within(30, 'east comes back without help', self.fleet.connected)
        self.within(120, 'and serves again', lambda: clusters['east'].announces(SHARED) == clusters['east'].machines)

        clusters['east'].internet(lossPermille=1000)
        self.within(30, 'a silent failure is noticed too', lambda: sees('0'))
        clusters['east'].internet()
        self.within(30, 'and ends without help', self.fleet.connected)

        clusters['west'].internet(lossPermille=50)
        time.sleep(10)
        self.expect(self.fleet.connected(), 'five percent loss each way does not cut a link')
        clusters['west'].internet()

    def move(self):
        """The clients leave home for good, and then home goes."""
        clusters, home = self.fleet.clusters, self.fleet.clusters['home']
        self.served_by('east', 120)
        home.internet(preference=1)
        self.served_by('home', 60)
        phone = Phone(home, self.evidence)

        def same_front(when):
            since = time.monotonic()
            self.within(5, f'the same home front answers the phone {when}',
                        lambda: bool(phone.answers) and phone.answers[-1][0] >= since, every=0.1)

        phone.start()
        try:
            same_front('at home')
            home.internet()
            self.served_by('east')
            same_front('through east')
            home.internet(preference=1)
            self.served_by('home')
            same_front('back at home')
            started = time.monotonic()
            self.mothership('drainFleetCluster', 'home')
            self.within(30, 'home stops taking clients', lambda: home.announces(SHARED) == 0 and home.announces(SHARED4) == 0)
            self.served_by('east')
            self.ipv4_served_by('east')
            same_front('through east after the drain')
        finally:
            phone.stop()
        gap = phone.longest_gap()
        self.expect(phone.wrong is None and bool(phone.answers) and gap <= 5,
                    f'the phone kept its home front for {len(phone.answers)} answers, longest gap {gap:.2f} s of 5 s')
        self.mothership('removeFleetCluster', 'home', timeout=300)
        self.within(60, 'the fleet goes on without home', lambda: 'home' not in self.fleet.status() and self.fleet.connected(('east', 'west')))
        self.keep(home)
        self.mothership('removeCluster', 'home', timeout=180)
        del clusters['home']
        self.expect(not home.workspace.exists(), 'home leaves nothing behind')
        time.sleep(5)
        self.undisturbed(started, 5, 'home was moved away from and removed')

    # ---- the end

    def keep(self, cluster):
        """Copies a cluster's logs before it is removed."""
        kept = self.evidence / cluster.name
        kept.mkdir(exist_ok=True)
        for path in cluster.workspace.glob('*'):
            if path.is_file() and path.suffix in ('.log', '.json') and path.stat().st_size < 64 << 20:
                shutil.copy(path, kept)
        for report in ((), (STORE,), (FRONT,)):
            output = self.mothership('applicationReport' if report else 'clusterReport', cluster.name, *report, check=False, timeout=30)
            (kept / f'report-{"-".join(report) or "cluster"}.txt').write_text(output)
        for name in (STORE, FRONT):
            (kept / f'containers-{name}.txt').write_text(self.mothership('containerLogs', cluster.name, name, 1 << 20, check=False, timeout=30))

    def remove(self):
        for client in self.clients:
            client.stop()
        for cluster in self.fleet.clusters.values():
            self.keep(cluster)
        for line in self.mothership('fleetStatus', check=False).splitlines():
            if line.startswith('  cluster='):
                self.mothership('removeFleetCluster', fields(line)['cluster'], '--force', '--now', check=False, timeout=60)
        for name, cluster in self.fleet.clusters.items():
            self.mothership('removeCluster', name, check=False, timeout=180)
            self.expect(not cluster.workspace.exists(), f'{name} leaves nothing behind')
        with contextlib.suppress(OSError):
            shutil.copy(self.mothership.state / 'daemon' / 'daemon.log', self.evidence / 'mothership-daemon.log')


def prepare_probe():
    # Building the probe's images mounts things. A mount namespace of its own keeps those out of everybody else's.
    if os.environ.get('PRODIGY_DEV_FLEET_PRIVATE_MOUNT_NS') != '1':
        os.environ['PRODIGY_DEV_FLEET_PRIVATE_MOUNT_NS'] = '1'
        os.execvp('unshare', ['unshare', '--mount', sys.executable, *sys.argv])
    (REPOSITORY / '.run').mkdir(exist_ok=True)


def main():
    if len(sys.argv) not in (3, 4) or os.geteuid() != 0:
        raise SystemExit(__doc__)
    prodigy, mothership = (pathlib.Path(argument).resolve() for argument in sys.argv[1:3])
    if prodigy.parent != mothership.parent:
        raise SystemExit('Prodigy and Mothership must be sibling release artifacts')
    last = sys.argv[3] if len(sys.argv) == 4 else PHASES[-1]
    if last not in PHASES:
        raise SystemExit(f'phases: {" ".join(PHASES)}')
    prepare_probe()
    evidence = pathlib.Path(tempfile.mkdtemp(prefix='prodigy-fleet-qualification.', dir=REPOSITORY / '.run'))
    print(f'FLEET_QUALIFICATION_EVIDENCE={evidence}', flush=True)
    run = Qualification(evidence, Mothership(mothership, evidence), prodigy)
    try:
        run.create()
        for phase in PHASES[:PHASES.index(last) + 1]:
            print(f'---- {phase}: {getattr(run, phase).__doc__}', flush=True)
            getattr(run, phase)()
        run.settled(['home'] if last == 'home' else list(run.fleet.clusters), 60, 'every copy ends up the same')
    except Failure as failure:
        run.expect(False, str(failure))
    finally:
        run.remove()
    print(f'{run.failures} failed')
    sys.exit(1 if run.failures else 0)


if __name__ == '__main__':
    main()
