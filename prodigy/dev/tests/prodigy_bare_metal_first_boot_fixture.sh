#!/usr/bin/env bash
# Linux amd64 only. Supply an Ubuntu 26.04 cloud image and the built bootstrap
# unit. The network is private. If the image lacks the installer's packages,
# point PRODIGY_FIRST_BOOT_DEBS at a flat directory with their offline closure.
set -euo pipefail
skip() { echo "SKIP: $*" >&2; exit 77; }
[[ $(uname -s) == Linux && $(uname -m) == x86_64 && ${PRODIGY_DEV_TEST_BOUNDARY:-} != apple-container ]] ||
   skip 'requires a Linux amd64 KVM host'
[[ -c /dev/kvm ]] && (exec 9<>/dev/kvm) 2>/dev/null || skip 'cannot open /dev/kvm'
image=${1:-${PRODIGY_UBUNTU_CLOUD_IMAGE:-}}
unit=${2:-$PWD/prodigy_remote_bootstrap_unit}
[[ -n $image ]] || skip 'set PRODIGY_UBUNTU_CLOUD_IMAGE or pass the cloud image as argument one'
[[ -f $image && -x $unit ]] || { echo 'FAIL: missing cloud image or bootstrap unit' >&2; exit 1; }
for tool in ip unshare qemu-img qemu-system-x86_64 cloud-localds python3 fallocate sfdisk e2fsck resize2fs mkfs.ext4 ssh-keygen ssh; do
   command -v "$tool" >/dev/null || skip "missing $tool"
done
# No fixture key is reachable from another host or even the host's loopback.
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
parent="$(readlink /proc/self/ns/net) $(readlink /proc/self/ns/mnt)"
exec unshare --user --map-root-user --mount --net --pid --fork --kill-child --mount-proc -- \
   python3 - "$here" "$image" "$unit" "$parent" <<'PY'
import errno, json, os, select, shutil, signal, socket, subprocess as sp, sys, tempfile, time, uuid
from pathlib import Path

here, image, unit = (Path(x).resolve(strict=True) for x in sys.argv[1:4])
def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

parent_net, parent_mnt = sys.argv[4].split()
require(os.readlink('/proc/self/ns/net') != parent_net, 'network boundary')
require(os.readlink('/proc/self/ns/mnt') != parent_mnt, 'mount boundary')
require({name for _, name in socket.if_nameindex()} == {'lo'}, 'unexpected network device')
os.umask(0o077)
os.environ['LC_ALL'] = 'C'
os.environ.pop('SSH_AUTH_SOCK', None)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
scratch = here.parents[2] / '.run'
scratch.mkdir(exist_ok=True)
require(shutil.disk_usage(scratch).free >= 20 << 30, 'need 20 GiB free')
firmware = Path(os.getenv('PRODIGY_FIRST_BOOT_OVMF', '/usr/share/OVMF'))
code, variables = firmware / 'OVMF_CODE_4M.fd', firmware / 'OVMF_VARS_4M.fd'
require(code.is_file() and variables.is_file(), 'need OVMF 4M firmware')
debs = os.getenv('PRODIGY_FIRST_BOOT_DEBS')
packages = sorted(Path(debs).resolve().glob('*.deb')) if debs else []

def run(*args, timeout=120, **kw):
    return sp.run(args, check=True, timeout=timeout, **kw)

def output(*args):
    return run(*args, stdout=sp.PIPE).stdout

# The fixture never opens a host block device. Copy allocated ranges only.
def copy_ranges(source, target, start, size, dest):
    end = start + size
    with open(source, 'rb') as src, open(target, 'r+b') as dst:
        pos = start
        while pos < end:
            try:
                pos = os.lseek(src.fileno(), pos, os.SEEK_DATA)
            except OSError as e:
                if e.errno == errno.ENXIO:
                    break
                raise
            if pos >= end:
                break
            stop = min(end, os.lseek(src.fileno(), pos, os.SEEK_HOLE))
            while pos < stop:
                n = os.copy_file_range(src.fileno(), dst.fileno(), min(stop-pos, 16 << 20), pos, dest + pos-start)
                require(n > 0, 'short image copy')
                pos += n

def layout():
    table = json.loads(output('sfdisk', '--json', 'system.raw'))['partitiontable']
    require(table['label'] == 'gpt' and table['sectorsize'] == 512, 'expected 512-byte GPT cloud image')
    root = max(table['partitions'], key=lambda p: p['start'])
    require(root['node'].endswith('system.raw1'), 'expected root partition 1 physically last')
    return root['start'] * 512, root['size'] * 512

def prepare(gib):
    # The boothook disables growpart. Model the provider's full-disk ext4
    # install first, not just a larger virtual device and a tiny root.
    run('qemu-img', 'convert', '-O', 'raw', str(image), 'system.raw', timeout=300)
    start, old = layout()
    require(Path('system.raw').stat().st_size < gib << 30, 'base image too large')
    with open('system.raw', 'r+b') as disk:
        disk.truncate(gib << 30)
    run('sfdisk', '--relocate', 'gpt-bak-std', 'system.raw')
    run('sfdisk', '--quiet', '--wipe', 'never', '--wipe-partitions', 'never', '-N', '1', 'system.raw', input=b'size=+\n')
    new_start, size = layout()
    require(start == new_start and size >= (gib-4) << 30, 'root did not fill the system disk')
    with open('root.ext4', 'xb') as root:
        root.truncate(old)
    copy_ranges('system.raw', 'root.ext4', start, old, 0)
    require(sp.run(['e2fsck', '-pf', 'root.ext4'], timeout=120).returncode in (0, 1), 'initial ext4 check')
    run('resize2fs', 'root.ext4', str(size // 4096 * 4) + 'K')
    run('e2fsck', '-fn', 'root.ext4')
    require(Path('root.ext4').stat().st_size == size // 4096 * 4096, 'filesystem growth failed')
    run('fallocate', '--punch-hole', '--offset', str(start), '--length', str(size), 'system.raw')
    copy_ranges('root.ext4', 'system.raw', 0, size, start)
    Path('root.ext4').unlink()
    with open('other.raw', 'xb') as other:
        other.truncate(240 << 30)
    shutil.copyfile(variables, 'vars.fd')
    return start, size

def guest(case, phase, resets):
    # QMP supplies actual guest resets. Never infer a reboot from a lost SSH connection.
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    command = ['qemu-system-x86_64', '-accel', 'kvm', '-machine', 'q35', '-cpu', 'host', '-m', '3072',
               '-smp', '2', '-nodefaults', '-display', 'none', '-qmp', 'stdio', '-S',
               '-serial', 'file:' + str(logs / (case + '-' + phase + '.log')),
               '-drive', f'if=pflash,format=raw,readonly=on,file={code}',
               '-drive', 'if=pflash,format=raw,file=vars.fd',
               '-drive', 'file=seed.iso,format=raw,media=cdrom,readonly=on',
               '-netdev', f'user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:22',
               '-device', 'virtio-net-pci,netdev=net']
    for idx, disk in enumerate(('system', 'other')):
        command += ['-drive', f'if=none,id={disk},format=raw,file={disk}.raw',
                    '-device', f'nvme,drive={disk},serial={identities[idx]},bootindex={idx+1}']
    if case == 'watchdog':
        command += ['-device', 'pcie-pci-bridge,id=legacy', '-device', 'i6300esb,bus=legacy', '-action', 'watchdog=poweroff']
    ssh = ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=4',
           '-o', 'HostKeyAlias=fixture', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=known',
           '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlgorithms=ssh-ed25519',
           '-i', 'client', '-p', str(port), 'ubuntu@127.0.0.1']
    vm = sp.Popen(command, stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0)
    observed = []
    def record(event):
        if event.get('event') == 'WATCHDOG':
            raise RuntimeError('watchdog fired')
        if event.get('event') == 'RESET' and event['data']['guest']:
            observed.append(event)
    def qmp(name):
        vm.stdin.write(json.dumps({'execute': name}).encode() + b'\n')
        while True:
            require(select.select([vm.stdout], [], [], 10)[0], 'QMP timeout')
            response = json.loads(vm.stdout.readline())
            record(response)
            require('error' not in response, 'QMP failure')
            if 'return' in response:
                return
    def remote(script, **kw):
        return run(*ssh, 'sudo -n dash -eu', input=script, timeout=300, **kw)
    try:
        qmp('qmp_capabilities')
        qmp('cont')
        deadline = time.monotonic() + 600
        while True:
            qmp('query-status')
            require(len(observed) <= resets, 'extra restart')
            if len(observed) == resets:
                try:
                    if sp.run([*ssh, 'true'], timeout=8, stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0:
                        break
                except sp.TimeoutExpired:
                    pass
            require(time.monotonic() < deadline, 'boot or SSH timed out')
            time.sleep(2)
        # 2 is done, with recoverable errors.
        remote(b'cloud-init status --wait --long || [ "$?" = 2 ]\n. /etc/os-release\ntest "$VERSION_ID" = 26.04\n')
        state = remote(b'cat /var/lib/prodigy-system-disk\n', stdout=sp.PIPE).stdout
        print(f'{case} {phase}:', state.decode(errors='replace'), flush=True)
        if case == 'small':
            require(state.startswith(b'The system keeps its whole disk: its partition is smaller'), 'small disk changed')
        else:
            require(state.startswith(b'The system has 48 GiB of its disk'), 'shrink failed')
        if case == 'watchdog':
            remote(b'test -c /dev/watchdog0\n')
        if phase == 'install':
            if packages:
                remote(b'mkdir /run/offline\n')
                for index, package in enumerate(packages):
                    with package.open('rb') as deb:
                        run(*ssh, f'sudo -n tee /run/offline/{index}.deb >/dev/null', stdin=deb)
                remote(b'DEBIAN_FRONTEND=noninteractive apt-get --no-download -y install /run/offline/*.deb\n')
            remote(b'for t in lvcreate mkfs.xfs mkfs.btrfs sfdisk; do command -v "$t" >/dev/null; done\nmkdir -p /containers\n' + installer)
            remote(b'touch /containers/first-boot-test /mnt/prodigy-data/first-boot-test\n'
                   b'findmnt -nro UUID -M /containers >/var/tmp/first-boot-ids\n'
                   b'findmnt -nro UUID -M /mnt/prodigy-data >>/var/tmp/first-boot-ids\n')
            # Starting Prodigy is what mounts both volumes after a restart.
            remote(b'''cat >/etc/systemd/system/prodigy.service <<'UNIT'
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=mountpoint /containers
ExecStart=mountpoint /mnt/prodigy-data
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable prodigy.service
''')
        if phase == 'remount':
            remote(b'systemctl is-active prodigy.service\n')
        if phase in ('install', 'remount'):
            remote(b'''test "$(findmnt -nro FSTYPE -M /containers)" = btrfs
test "$(findmnt -nro FSTYPE -M /mnt/prodigy-data)" = xfs
# Btrfs mount device numbers can be anonymous. Compare the block sources.
verify_source() {
    source=$(findmnt -nro SOURCE --nofsroot -M "$1")
    actual=$(readlink -e "$source")
    expected=$(readlink -e "/dev/mapper/prodigy-$2")
    test -b "$actual"
    test "$actual" = "$expected"
}
verify_source /containers containers
verify_source /mnt/prodigy-data data
test -f /containers/first-boot-test && test -f /mnt/prodigy-data/first-boot-test || exit 1
{ findmnt -nro UUID -M /containers; findmnt -nro UUID -M /mnt/prodigy-data; } | cmp - /var/tmp/first-boot-ids
''')
            if case == 'equal':
                remote(b'''devices=$(lvs --noheadings --segments -o devices prodigy/data)
set -- /dev/nvme*n1
test "$#" = 2
for disk do case "$devices" in *"$disk"*) ;; *) exit 1;; esac; done
''')
        qmp('query-status')
        require(len(observed) == resets, 'wrong guest restart count')
        remote(b'sync\nsystemd-run --on-active=2s systemctl poweroff\n')
        require(vm.wait(timeout=120) == 0, 'unclean QEMU exit')
        for line in vm.stdout:
            record(json.loads(line))
        require(len(observed) == resets, 'extra restart during shutdown')
    finally:
        if vm.poll() is None:
            vm.terminate()
            try:
                vm.wait(timeout=10)
            except sp.TimeoutExpired:
                vm.kill()
                vm.wait(timeout=10)

run('ip', 'link', 'set', 'lo', 'up')
installer = output('sed', '-n', '/void prodigyAppendBareMetalStorageCommand(/,/)SH"_ctv/p', str(here / '../../remote.bootstrap.h'))
installer = installer.split(b'R"SH(\n', 1)[1].split(b'\n)SH"', 1)[0] + b'\n'
require(b'vgcreate --yes' in installer, 'installer extraction failed')
logs = Path(tempfile.mkdtemp(prefix='first-boot-logs-', dir=scratch))
print('Private console logs:', logs, flush=True)
with tempfile.TemporaryDirectory(dir=scratch) as tmp:
    os.chdir(tmp)
    run(str(unit), env={**os.environ, 'PRODIGY_TEST_WRITE_USER_DATA': str(Path.cwd() / 'user-data')}, timeout=300)
    require(b'text/cloud-boothook' in Path('user-data').read_bytes(), 'missing first-boot data')
    run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', 'client')
    Path('known').write_text('fixture ' + (here / 'assets/ssh/sshd_host_ed25519.pub').read_text())
    for case in ('equal', 'small', 'occupied', 'watchdog'):
        identities = [uuid.uuid4().hex[:16] for _ in range(2)]
        start, full = prepare(100 if case == 'small' else 240)
        Path('meta').write_text(json.dumps({'instance-id': str(uuid.uuid4()), 'public-keys': [Path('client.pub').read_text().strip()]}))
        # The guest's network has no way out, so nothing may wait for it.
        Path('network').write_text('{"version": 2, "ethernets": {"net": {"match": {"driver": "virtio_net"}, "dhcp4": true, "optional": true}}}')
        if case == 'watchdog':
            # Ubuntu blacklists watchdog drivers, so load this one by its name first.
            part = b'--=prodigy=\nContent-Type: text/cloud-boothook\n'
            before, after = Path('user-data').read_bytes().split(part)
            Path('user-data').write_bytes(before + part + b'\n#!/bin/sh\nmodprobe i6300esb\n' + part + after)
        run('cloud-localds', '--network-config=network', 'seed.iso', 'user-data', 'meta')
        if case == 'occupied':
            run('mkfs.ext4', '-q', '-F', 'other.raw')
            run('cp', '--reflink=auto', '--sparse=always', 'other.raw', 'saved.raw')
        guest(case, 'boot', 0 if case == 'small' else 1)
        require(layout() == (start, full if case == 'small' else 48 << 30), 'wrong root partition size')
        run('e2fsck', '-fn', f'system.raw?offset={start}')
        if case in ('equal', 'occupied'):
            guest(case, 'install', 0)
            if case == 'equal':
                guest(case, 'remount', 0)
            else:
                run('cmp', 'saved.raw', 'other.raw', timeout=600)
                Path('saved.raw').unlink()
        for f in ('system.raw', 'other.raw', 'vars.fd', 'seed.iso'):
            Path(f).unlink()
        print('PASS bare_metal_first_boot_' + case, flush=True)
    os.chdir(scratch)
PY
