#!/usr/bin/env bash
# Runs prodigy_bare_metal_disk_fixture.sh in a KVM guest that it throws away,
# for a Linux host whose own disks and device-mapper must not be touched.
# Takes an Ubuntu 26.04 cloud image, which already has the fixture's tools.
set -euo pipefail
skip() { echo "SKIP: $*" >&2; exit 77; }
[[ "$(uname -sm)" == 'Linux x86_64' && -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || skip 'requires a Linux amd64 KVM host'
[[ -n "${1:-}" ]] || skip 'pass an Ubuntu 26.04 cloud image'
image="$(realpath -e "$1")"
for tool in cloud-localds qemu-img qemu-system-x86_64 timeout; do command -v "${tool}" >/dev/null || skip "missing ${tool}"; done
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
mkdir -p "${root}/.run"
work="$(mktemp -d "${root}/.run/disk-guest-XXXXXX")"
trap 'rm -f "${work}"/{system.qcow2,seed.iso,test.tar,user-data,meta-data}' EXIT
echo "Console log: ${work}/console"

tar -C "${root}" -cf "${work}/test.tar" prodigy/remote.bootstrap.h prodigy/dev/tests/prodigy_bare_metal_disk_fixture.sh
echo '{"instance-id": "disks"}' >"${work}/meta-data"
cat >"${work}/user-data" <<'YAML'
#cloud-config
write_files:
  - path: /run/prodigy-disposable-linux
    content: prodigy-disposable-linux-v1
runcmd:
  # A login prompt that starts here hangs up the console and loses the output.
  - systemctl mask --now serial-getty@ttyS0.service
  # udev would bring back the volume group of a case that has just ended.
  - "echo 'global { event_activation = 0 }' >>/etc/lvm/lvmlocal.conf"
  - mkdir /test
  - tar -C /test -xf /dev/vdb
  - |
    TMPDIR=/var/tmp bash /test/prodigy/dev/tests/prodigy_bare_metal_disk_fixture.sh >/dev/ttyS0 2>&1
    echo "fixture exit $?" >/dev/ttyS0
power_state: {mode: poweroff, condition: true}
YAML
cloud-localds "${work}/seed.iso" "${work}/user-data" "${work}/meta-data"
qemu-img create -q -f qcow2 -b "${image}" -F qcow2 "${work}/system.qcow2" 60G
timeout --kill-after=10 2400 qemu-system-x86_64 -accel kvm -machine q35 -cpu host -smp 4 -m 8192 -nodefaults -display none -no-reboot \
   -drive "file=${work}/system.qcow2,if=virtio" -drive "file=${work}/test.tar,format=raw,if=virtio,readonly=on" \
   -drive "file=${work}/seed.iso,format=raw,media=cdrom,readonly=on" -serial "file:${work}/console"
tr -d '\r' <"${work}/console" | sed -n '/bare_metal_disk_/,/fixture exit/p'
tr -d '\r' <"${work}/console" | grep -q 'fixture exit 0$'
