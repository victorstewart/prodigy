"""Exercise the real provider EXIT handler with a competing public-boundary owner."""
import pathlib
import re
import subprocess
import sys
import tempfile


def main():
    provider = pathlib.Path(sys.argv[1]).read_text()
    cleanup = re.search(r"^cleanup\(\)\n\{.*?^\}", provider, re.M | re.S).group()
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        lock = root / "boundary.lock"
        lock.mkdir()
        # No privileged command is executed. Record shared operations and
        # allow the release command to act on only this disposable lock.
        harness = r"""
set -e
cd "$1"
verification=$3
boundary_lock="$PWD/boundary.lock"
boundary_owned=$2
fake_boundary=1
machine_count=0
machine_pids=() child_names=() storage_mounts=()
ready_path=unused seed_runtime_path=unused runtime_path=unused cleanup_receipt_path=receipt
control_socket_path=unused/socket cgroup_control= cgroup_root= cgroup_scope=
filesystem_root=unused filesystem_image=unused boundary_bpffs=unused host_edge=unused
parent_ns=unused runtime_identity=123 host_ipv4_forward= host_ipv6_forward= private4_subnet=unused
workspace=unused adopted_mode=0 adoption_committed=0 cleaned=0
ip() { :; }
iptables() { echo ipv4 >> events; }
ip6tables() { echo ipv6 >> events; }
public_ingress_policy() { echo ingress >> events; }
sysctl() { echo forwarding >> events; }
vdc_resolve_owned_boundary() { return 1; }
mountpoint() { return 1; }
sleep() { :; }
kill() { :; }
xargs() { cat > /dev/null; }
find() { :; }
rmdir() { [[ ${!#} != "$boundary_lock" ]] || command rmdir -- "$boundary_lock"; }
rm() {
    for path; do
        if [[ $path == "$boundary_lock" ]]; then command rmdir -- "$boundary_lock"; fi
    done
    return 0
}
restore_cgroup_scope_if_idle() { :; }
vdc_owned_resources_absent() { echo verified >> events; [[ $verification != fail ]]; }
vdc_cleanup_receipt_text() { echo clean; }
atomic_write() { echo "$2" > "$1"; }
"""
        def exercise(owned, verification):
            (root / "events").write_text("")
            result = subprocess.run(["bash", "-c", harness + "\n" + cleanup + "\ncleanup", "test",
                                     directory, str(owned), verification], capture_output=True, text=True)
            return result.returncode, (root / "events").read_text().splitlines()
        code, events = exercise(0, "ok")
        assert code == 0 and events == ["verified"] and lock.is_dir(), (code, events)
        code, events = exercise(1, "fail")
        assert code != 0 and "ipv6" in events and lock.is_dir(), (code, events)
        code, events = exercise(1, "ok")
        assert code == 0 and "ipv4" in events and events[-1] == "verified" and not lock.exists(), (code, events)
        print("Competing cleanup preserved the serving lock and rules; owner released it after verified cleanup.")


if __name__ == "__main__":
    main()
