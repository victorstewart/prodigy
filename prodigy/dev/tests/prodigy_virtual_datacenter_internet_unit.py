#!/usr/bin/env python3
"""Runs the provider's simulated internet between two stand-in sites.

The test enters its own network, mount and PID namespace first. Each stand-in
provider owns a parent namespace with a bridge and two machine namespaces, as
the real one does, and a small BGP speaker runs on each machine.
"""

import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

from prodigy_test_signal import signal_group

AGGREGATE = '2602:fdff::/40'
SHARED = '2602:fdff:0::/48'
WORKSPACES = '/var/lib/prodigy-test-clusters'
SKIP = 77

STAND_IN = r'''
set -Eeuo pipefail
workspace="$2" domain=0
[[ ! "${13}" =~ -d([0-9]+)/ ]] || domain=$((BASH_REMATCH[1] - 1))
v6=fd00:10 global=2001:db8:100
[[ "$domain" == 0 ]] || { v6+=":$(printf %x "$domain")"; global+=":$(printf %x "$domain")"; }
mount -t tmpfs tmpfs /run/netns
mkdir -p "$workspace"
parent="pvd-p-$$"
ip netns add "$parent"
ip -n "$parent" link set lo up
ip -n "$parent" link add vdcbr0 mtu 1500 type bridge mcast_snooping 0
ip -n "$parent" addr add "10.0.$domain.1/24" dev vdcbr0
ip -n "$parent" -6 addr add "$v6::1/64" nodad dev vdcbr0
ip -n "$parent" -6 addr add "$global::1/64" nodad dev vdcbr0
ip -n "$parent" link set vdcbr0 up
for index in 1 2; do
  octet=$((9 + index)) hex=$(printf %x $((9 + index))) child="pvd-m$index-$$"
  ip netns add "$child"
  ip -n "$child" link set lo up
  ip -n "$child" link add bond0 mtu 1500 type veth peer name "vp$index" netns "$parent"
  ip -n "$parent" link set "vp$index" mtu 1500 master vdcbr0 up
  ip -n "$child" addr add "10.0.$domain.$octet/24" dev bond0
  ip -n "$child" -6 addr add "$v6::$hex/64" nodad dev bond0
  ip -n "$child" -6 addr add "$global::$hex/64" nodad dev bond0
  ip -n "$child" link set bond0 up
  ip -n "$child" -6 route replace default via "$v6::1" dev bond0
  ip -n "$child" route replace default via "10.0.$domain.1" dev bond0
done
echo "$$" > "$workspace/virtual-datacenter.identity"
echo "$$" > "$workspace/virtual-datacenter.pid"
sleep infinity
'''

failures = 0


def expect(condition, name):
    global failures
    print(f'{"PASS" if condition else "FAIL"}: {name}', flush=True)
    failures += not condition


def run(*command, check=True, **options):
    done = subprocess.run(command, capture_output=True, text=True, **options)
    if check and done.returncode != 0:
        raise SystemExit(f'FAIL: {" ".join(command)}: {done.stdout}{done.stderr}')
    return done


def wait_for(probe, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if probe():
            return True
        time.sleep(0.05)
    return False


class Site:
    def __init__(self, tag, provider):
        self.tag, self.domain, self.provider = tag, tag - 1, provider
        cluster = f'0x{0xa0 + tag:x}'
        self.workspace = f'{WORKSPACES}/prodigy-vdc-{cluster}'
        self.socket = f'/tmp/prodigy-vdc-{cluster}{f"-d{tag}" if tag > 1 else ""}/mothership.sock'
        self.slice = f'2602:fdff:{tag:x}::/48'
        self.global6 = '2001:db8:100' + (f':{self.domain:x}' if self.domain else '')
        self.gateway = 'fd00:10' + (f':{self.domain:x}' if self.domain else '') + '::1'
        shutil.rmtree(self.workspace, ignore_errors=True)
        script = os.memfd_create('stand-in', 0)
        os.write(script, STAND_IN.encode())
        arguments = [self.workspace, '2', '1', '1448', '0', '1', '1', '1', '1', '0', '1', self.socket]
        self.process = subprocess.Popen(['unshare', '--mount', '--propagation', 'private', '--', 'bash', f'/proc/self/fd/{script}', '--serve',
                                         *arguments], pass_fds=[script], start_new_session=True)
        if not wait_for(lambda: os.path.exists(f'{self.workspace}/virtual-datacenter.pid')):
            raise SystemExit('FAIL: the stand-in provider did not start')
        self.pid = int(pathlib.Path(self.workspace, 'virtual-datacenter.pid').read_text())

    def machine(self, index):
        return f'/proc/{self.pid}/root/run/netns/pvd-m{index}-{self.pid}'

    def call(self, operation, *arguments, check=True):
        return run('bash', self.provider, operation, self.workspace, self.socket, *map(str, arguments), check=check)

    def router(self):
        return json.loads(pathlib.Path(self.workspace, 'site-router.json').read_text())

    def log(self):
        return pathlib.Path(self.workspace, 'site-router.log').read_text()

    def serve(self, index, address, answer):
        """Answers UDP on `address`, which the machine takes as its own."""
        run('nsenter', f'--net={self.machine(index)}', 'ip', '-6', 'addr', 'replace', f'{address}/128', 'dev', 'lo')
        sock = inside(self.machine(index), lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
        sock.bind((address, 7000))

        def loop():
            while True:
                _, peer = sock.recvfrom(100)
                sock.sendto(answer.encode(), peer)
        threading.Thread(target=loop, daemon=True).start()


def inside(namespace, work):
    result = []

    def body():
        with open(namespace) as handle:
            os.setns(handle.fileno(), os.CLONE_NEWNET)
        result.append(work())
    thread = threading.Thread(target=body)
    thread.start()
    thread.join()
    return result[0]


def ask(address, seconds=1.0, source=None, namespace=None):
    """What a client is answered from an address, or None."""
    make = lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock = inside(namespace, make) if namespace else make()
    with sock:
        if source:
            sock.bind((source, 0))
        sock.settimeout(seconds)
        try:
            sock.sendto(b'who', (address, 7000))
            return sock.recvfrom(100)[0].decode()
        except OSError:
            return None


class Speaker:
    """The announcing half of a machine, as Prodigy's own BGP hub sends it."""

    def __init__(self, site, index):
        self.next_hop = f'{site.global6}::{9 + index:x}'
        self.sock = inside(site.machine(index), lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
        self.sock.connect((site.gateway, 179))
        capabilities = bytes([1, 4, 0, 2, 0, 1, 0x40, 2, 1, 0x2c])
        self.send(1, struct.pack('!BHH4s', 4, 35870, 180, bytes([10, 0, site.domain, 9 + index])) +
                  bytes([len(capabilities) + 2, 2, len(capabilities)]) + capabilities)
        self.alive = True
        threading.Thread(target=self.keep, daemon=True).start()

    def send(self, kind, body=b''):
        self.sock.sendall(b'\xff' * 16 + struct.pack('!HB', 19 + len(body), kind) + body)

    def keep(self):
        while self.alive:
            try:
                self.send(4)
            except OSError:
                return
            time.sleep(2)

    @staticmethod
    def nlri(prefix):
        network, bits = prefix.split('/')
        return bytes([int(bits)]) + socket.inet_pton(socket.AF_INET6, network)[:(int(bits) + 7) // 8]

    def update(self, attributes):
        self.send(2, struct.pack('!HH', 0, len(attributes)) + attributes)

    def announce(self, prefix):
        reach = struct.pack('!HBB', 2, 1, 16) + socket.inet_pton(socket.AF_INET6, self.next_hop) + b'\0' + self.nlri(prefix)
        self.update(bytes([0x40, 1, 1, 0, 0x40, 2, 4, 2, 1]) + struct.pack('!H', 35870) + bytes([0x80, 14, len(reach)]) + reach)

    def withdraw(self, prefix):
        body = struct.pack('!HB', 2, 1) + self.nlri(prefix)
        self.update(bytes([0x80, 15, len(body)]) + body)

    def close(self):
        self.alive = False
        self.sock.close()


def test(provider):
    sites = [Site(tag, provider) for tag in (1, 2)]
    first, second = sites
    refused = first.call('--internet-join', '2602:fdff::/48', check=False)
    expect(refused.returncode != 0, 'an aggregate that is no /40 is refused')
    expect(first.call('--internet-set', 1, 0, 0, 100, check=False).returncode != 0, 'a site that has not joined cannot be configured')
    for site in sites:
        site.call('--internet-join', AGGREGATE)
    first.call('--internet-join', AGGREGATE)
    expect(all(site.router()['sessions'] == {} for site in sites), 'both sites join, and joining again changes nothing')

    speakers = {(site.tag, index): Speaker(site, index) for site in sites for index in (1, 2)}
    for (tag, _), speaker in speakers.items():
        speaker.announce(sites[tag - 1].slice)
    expect(wait_for(lambda: all(len(site.router()['routes'].get(site.slice, [])) == 2 for site in sites)), 'both machines carry their slice')
    for site in sites:
        for index in (1, 2):
            site.serve(index, f'2602:fdff:{site.tag:x}::7', f'site{site.tag}')
            site.serve(index, '2602:fdff::9', f'site{site.tag}')
            site.serve(index, f'{site.global6}::{9 + index:x}', f'machine{index}')
    expect(ask('2602:fdff:1::7') == 'site1' and ask('2602:fdff:2::7') == 'site2', 'a client reaches each cluster at its slice')
    machine = first.machine(1)
    expect(ask('2602:fdff:2::7', namespace=machine) == 'site2', 'a machine of one site reaches the other site')
    expect(ask('2001:db8:100:1::a', namespace=machine) == 'machine1', 'machines have addresses of their own on the internet')
    expect(ask('2602:fdff:2::7', namespace=machine, source='fd00:10::a') is None, 'a private source does not cross the internet')
    expect(ask('2602:fdff::9') is None, 'nobody announces the shared prefix yet')

    for speaker in speakers.values():
        speaker.announce(SHARED)
    second.call('--internet-set', 1, 0, 0, 200)
    expect(wait_for(lambda: ask('2602:fdff::9', 0.3) == 'site1'), 'the preferred site gets the clients of the shared prefix')
    first.call('--internet-set', 1, 0, 0, 300)
    expect(wait_for(lambda: ask('2602:fdff::9', 0.3) == 'site2'), 'a changed preference moves the clients')
    first.call('--internet-set', 1, 0, 0, 100)
    expect(wait_for(lambda: ask('2602:fdff::9', 0.3) == 'site1'), 'and moves them back')
    for index in (1, 2):
        speakers[1, index].withdraw(SHARED)
    expect(wait_for(lambda: ask('2602:fdff::9', 0.3) == 'site2') and ask('2602:fdff:1::7') == 'site1',
           'a site that withdraws the shared prefix keeps its slice')
    for index in (1, 2):
        speakers[1, index].announce(SHARED)
    expect(wait_for(lambda: ask('2602:fdff::9', 0.3) == 'site1'), 'the clients return with the announcement')

    first.call('--internet-set', 0, 0, 0, 100)
    expect(ask('2602:fdff::9') == 'site2' and ask('2602:fdff:1::7', 0.3) is None, 'a site that is cut off loses its clients to the other')
    expect(len(first.router()['sessions']) == 2, 'its machines keep their sessions')
    first.call('--internet-set', 1, 0, 0, 100)
    expect(wait_for(lambda: ask('2602:fdff::9', 0.3) == 'site1') and ask('2602:fdff:1::7') == 'site1', 'and takes them back when it returns')
    first.call('--internet-set', 1, 80, 0, 100)
    started = time.monotonic()
    answer = ask('2602:fdff:1::7')
    took = time.monotonic() - started
    expect(answer == 'site1' and 0.075 < took < 0.3, f'the delay is the round trip ({took * 1000:.0f} ms)')
    first.call('--internet-set', 1, 0, 1000, 100)
    expect(ask('2602:fdff:1::7', 0.3) is None and SHARED.replace(':0::', '::') in first.router()['exported'],
           'a silent failure keeps the routes')
    first.call('--internet-set', 1, 0, 0, 100)

    speakers[1, 1].announce('2602:fdff:1:5::/64')
    speakers[1, 1].announce('2602:fdff:2::/48')
    expect(wait_for(lambda: len(first.router()['refused']) == 2), 'a long prefix and another site\'s slice are not carried')
    expect(ask('2602:fdff:2::7') == 'site2', 'the owner keeps its slice')
    speakers[1, 1].withdraw('2602:fdff:1:5::/64')
    speakers[1, 1].withdraw('2602:fdff:2::/48')

    speakers[1, 1].close()
    expect(wait_for(lambda: len(first.router()['routes'].get(first.slice, [])) == 1), 'a closed session takes its routes')
    speakers[1, 2].alive = False
    expect(wait_for(lambda: first.router()['routes'] == {}) and 'hold timer expired' in first.log(), 'a silent machine loses its session')
    expect(ask('2602:fdff::9') == 'site2', 'the shared prefix moves with the last machine')

    leave = lambda site: site.call('--internet-leave')
    leave(first)
    expect('pvd-internet' in run('ip', 'netns', 'list').stdout and ask('2602:fdff:2::7') == 'site2', 'the other site stays when one leaves')
    signal_group(second.process.pid, 9)
    second.process.wait()
    leave(second)
    expect('pvd-internet' not in run('ip', 'netns', 'list').stdout and not os.path.exists('/sys/class/net/vdhinternet') and
           not os.path.exists('/run/prodigy-test-internet.aggregate'), 'the last site to leave removes the internet, also without its provider')
    expect('error' not in first.log() + second.log(), 'no router command failed')
    if 'error' in first.log() + second.log():
        print(first.log(), second.log())
    signal_group(first.process.pid, 9)


def main():
    provider = os.path.abspath(sys.argv[1])
    if os.geteuid() != 0 or not os.path.isdir('/proc/sys/net/ipv6'):
        print('SKIP: needs root and a kernel with IPv6')
        return SKIP
    if sys.argv[2:] != ['--isolated']:
        host = os.readlink('/proc/self/ns/net')
        return subprocess.run(['unshare', '--net', '--mount', '--pid', '--fork', '--kill-child', '--mount-proc', '--propagation', 'private', '--',
                               sys.executable, os.path.abspath(__file__), provider, '--isolated'],
                              env={**os.environ, 'PRODIGY_TEST_HOST_NETNS': host}).returncode
    if os.readlink('/proc/self/ns/net') == os.environ['PRODIGY_TEST_HOST_NETNS']:
        raise SystemExit('FAIL: the test is still in the host network namespace')
    for path in (WORKSPACES, '/run'):
        os.makedirs(path, exist_ok=True)
        run('mount', '-t', 'tmpfs', 'tmpfs', path)
    os.makedirs('/run/netns')
    run('ip', 'link', 'set', 'lo', 'up')
    test(provider)
    print(f'{failures} failed')
    return 1 if failures else 0


sys.exit(main())
