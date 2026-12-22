#!/usr/bin/env bash
set -euo pipefail

provider="${1:-}"
launcher="${2:-}"
[[ -r "${provider}" && -r "${launcher}" ]] || {
   echo "usage: $0 /path/to/mothership.virtual.datacenter.provider.sh /path/to/prodigy_dev_test_cluster.sh" >&2
   exit 2
}

# run_machine mounts over /var/lib, /root and /containers, so it only runs as
# root inside the approved disposable Linux guest, and even there only inside
# a private mount namespace rooted in a tmpfs jail.
if [[ "$(uname -s)" != Linux || "${EUID}" -ne 0 ]] || ! bash "${launcher}" --check-boundary >/dev/null 2>&1
then
   echo "SKIP: run_machine mount ordering needs root inside the approved disposable Linux guest" >&2
   exit 77
fi

work="$(mktemp -d /tmp/prodigy-vdc-run-machine-unit.XXXXXX)"
trap 'rm -rf -- "${work}"' EXIT
mkdir -p "${work}/stub" "${work}/jail"

# Load only run_machine and the mounts it makes, without entering the dispatcher.
awk '
   /^(run_machine|mount_machine_roots)\(\)$/ { found++; copying=1 }
   copying { print }
   copying && /^}$/ { finished++; copying=0 }
   END { exit(found == 2 && finished == 2 ? 0 : 1) }
' "${provider}" > "${work}/stub/run-machine.sh"

# The runtime handoff: reached only if every machine mount landed. The
# workspace sits under /var/lib exactly as Mothership derives it, so the
# machine /var/lib bind must not strand the machine_root paths after it.
cat > "${work}/stub/ip" <<'EOF'
#!/usr/bin/env bash
workspace=/var/lib/prodigy-test-clusters/prodigy-vdc-0x1
[[ -e /var/lib/machine-var-lib.marker && -e /root/machine-root.marker && -d /containers/store &&
   -d /mnt/prodigy-vdc-workspace/machines/1 && -d "${workspace}/machines/1/root" ]] || exit 3
# Production prodigy.service creates /var/lib/prodigy 0700 before start; the
# fake machine must match it (task-attempt journals live beneath it).
[[ -d /var/lib/prodigy && "$(stat -c %a /var/lib/prodigy)" == 700 &&
   -d "${workspace}/machines/1/var/lib/prodigy" ]] || { echo MISSING_VAR_LIB_PRODIGY; exit 4; }
echo RUN_MACHINE_REACHED_RUNTIME
EOF
cat > "${work}/stub/case.sh" <<'EOF'
set -euo pipefail
source /stub/run-machine.sh
# Per-machine bpffs is the provider's own concern, covered elsewhere.
mountpoint() { return 0; }
findmnt() { echo bpf; }
workspace=/var/lib/prodigy-test-clusters/prodigy-vdc-0x1
machine_root="${workspace}/machines/1"
filesystem_root=/mnt/prodigy-vdc-1
mkdir -p "${machine_root}/root" "${machine_root}/var/lib" "${machine_root}/var/log/prodigy" \
   "${workspace}/boot" "${workspace}/transport-tls" "${filesystem_root}/machines/1" \
   "${filesystem_root}/storage/1" "${filesystem_root}/machine-bpffs/machine1"
touch "${machine_root}/var/lib/machine-var-lib.marker" "${machine_root}/root/machine-root.marker"
run_machine "${workspace}" "${machine_root}" "${filesystem_root}/machines/1" "${filesystem_root}/storage/1" 0 \
   pvd-m1-1 "${workspace}/boot/1.json" "${workspace}/transport-tls/1.json" 1 1 '' \
   "${filesystem_root}/machine-bpffs/machine1" 1
EOF
chmod +x "${work}/stub/ip"

cat > "${work}/jail.sh" <<'EOF'
set -euo pipefail
jail="$1"
stub="$2"
mount -t tmpfs -o mode=0755 tmpfs "${jail}"
mkdir -p "${jail}"/{usr,etc,dev,proc,sys,tmp,mnt,root,var/lib,var/log,stub}
for path in usr etc dev
do
   mount --rbind "/${path}" "${jail}/${path}"
done
mount -t proc proc "${jail}/proc"
for path in bin sbin lib lib64
do
   if [[ -L "/${path}" ]]
   then
      ln -s "$(readlink "/${path}")" "${jail}/${path}"
   elif [[ -d "/${path}" ]]
   then
      mkdir "${jail}/${path}"
      mount --rbind "/${path}" "${jail}/${path}"
   fi
done
cp -a "${stub}/." "${jail}/stub/"
exec chroot "${jail}" /usr/bin/env PATH=/stub:/usr/bin:/usr/sbin bash /stub/case.sh
EOF

output="$(unshare --mount --propagation private -- bash "${work}/jail.sh" "${work}/jail" "${work}/stub" 2>&1)" || {
   printf '%s\n' "${output}" >&2
   echo "FAIL: run_machine did not reach the runtime with the workspace under /var/lib" >&2
   exit 1
}
grep -qx RUN_MACHINE_REACHED_RUNTIME <<< "${output}" || {
   printf '%s\n' "${output}" >&2
   echo "FAIL: run_machine skipped the runtime handoff" >&2
   exit 1
}
echo "PASS: run_machine keeps machine_root reachable after binding the machine /var/lib"
