#!/usr/bin/env bash
# Runs prodigy_container_storage_layout_unit's real-Btrfs ownership fixture
# on a private loop-mounted Btrfs image. The mount exists only in a private
# mount namespace, and the loop device is released when it is unmounted.
# Privileged: only as root on a disposable Linux guest or sacrificial host.
set -euo pipefail

unit="${1:-}"
[[ -x "${unit}" ]] || { echo "usage: $0 /path/to/prodigy_container_storage_layout_unit" >&2; exit 2; }
marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
if [[ "$(uname -s)" != Linux || "${EUID}" -ne 0 ]] || ! command -v mkfs.btrfs >/dev/null || ! command -v btrfs >/dev/null ||
   [[ "${PRODIGY_DEV_TEST_BOUNDARY:-}" != apple-container && "$(cat "${marker}" 2>/dev/null)" != prodigy-disposable-linux-v1 ]]
then
   echo "SKIP: the Btrfs ownership fixture needs root inside a disposable Linux boundary"
   exit 77
fi

work="$(mktemp -d)"
trap 'rm -rf -- "${work}"' EXIT
truncate -s 1G "${work}/fixture.btrfs"
mkfs.btrfs -q -f "${work}/fixture.btrfs"
mkdir "${work}/mount"
unshare --mount --propagation private -- bash -c '
   set -euo pipefail
   mount -o loop "$1/fixture.btrfs" "$1/mount"
   status=0
   "$2" "$1/mount" || status=$?
   umount "$1/mount"
   exit "${status}"
' _ "${work}" "${unit}"
