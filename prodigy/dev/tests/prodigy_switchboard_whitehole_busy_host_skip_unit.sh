#!/usr/bin/env bash
# A host where another Mothership or VDC is running is busy, not broken: the
# isolated whitehole runner must refuse before any namespace or BPF work and
# report SKIP (77) rather than FAIL.  A stand-in pgrep reports that owner; the
# stand-in unit records whether the runner ever got as far as launching it.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]
then
   echo "SKIP: the whitehole runner checks guest ownership only as root"
   exit 77
fi

for command in find findmnt ip mount readlink umount unshare
do
   command -v "${command}" >/dev/null 2>&1 || { echo "SKIP: the whitehole runner needs ${command}"; exit 77; }
done

tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/bin"
printf '#!/bin/sh\nexit 0\n' > "${work}/bin/pgrep"
printf '#!/bin/sh\ntouch "%s/launched"\n' "${work}" > "${work}/unit"
chmod 0755 "${work}/bin/pgrep" "${work}/unit"

status=0
output="$(PATH="${work}/bin:${PATH}" PRODIGY_DEV_ALLOW_BPF_ATTACH=1 \
   bash "${tests_dir}/prodigy_switchboard_whitehole_isolated_unit.sh" "${work}/unit" 2>&1)" || status=$?

if [[ "${status}" -ne 77 || "${output}" != "SKIP: switchboard whitehole unit requires exclusive guest ownership"* ]]
then
   echo "FAIL: busy host was not reported as SKIP (status=${status}): ${output}"
   exit 1
fi
if [[ -e "${work}/launched" ]]
then
   echo "FAIL: busy host still launched the whitehole unit"
   exit 1
fi
echo "PASS: whitehole runner skips on a busy host before launching the unit"
