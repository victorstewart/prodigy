"""Capture and verify the exact provider-owned Prodigy runtime for a serial upgrade."""
import hashlib
import json
import os
import re
import sys
from pathlib import Path


SCHEMA = "prodigy.serial-upgrade.runtime.v1"
IDENTITY_KEYS = ("pid", "starttime", "netns", "mntns")


def machines(text):
    result = {}
    for block in re.split(r"(?m)^\s*Machine: ", text)[1:]:
        identifiers = re.findall(r"(?m)^\s*identity uuid=(0x[0-9a-f]+)\b", block)
        if len(identifiers) != 1 or int(identifiers[0], 16) == 0 or identifiers[0] in result:
            raise ValueError("missing or duplicate machine identity")
        digests = re.findall(r"(?m)^\s*maintenance [^\n]*?\bapprovedBundleSHA256=([^\s]*)", block)
        ready = block.startswith("state=healthy ") and bool(re.search(
            r"(?m)^\s*lifecycle controlPlaneReachable=1 runtimeReady=1\b", block))
        result[identifiers[0]] = digests[0] if ready and len(digests) == 1 else None
    return result


def report_addresses(text):
    result = {}
    for block in re.split(r"(?m)^\s*Machine: ", text)[1:]:
        identifier = re.findall(r"(?m)^\s*identity uuid=(0x[0-9a-f]+)\b", block)
        addresses = re.findall(r"\bprivateAddresses=([^\s]+)", block)
        if len(identifier) != 1 or len(addresses) != 1:
            raise ValueError("cluster report lacks one machine identity/address binding")
        for address in addresses[0].split(","):
            address = address.split("/", 1)[0]
            if not re.fullmatch(r"[0-9a-fA-F:.]+", address) or address in result:
                raise ValueError("duplicate or malformed report private address")
            result[address] = identifier[0]
    return result


def application(text):
    values = []
    for key in ("versionID", "nTarget", "nDeployed", "nHealthy"):
        matches = re.findall(rf"(?:^|\s){key}:\s*(\d+)(?=\s|$)", text)
        if len(matches) != 1:
            return None
        values.append(int(matches[0]))
    version, target, deployed, healthy = values
    if not re.search(r"(?m)^\s*state: DeploymentState::running\s*$", text):
        return None
    members = re.findall(r"(?m)^\s*containerRuntime: [^\n]*?\buuid=(\d+)\b", text)
    if target < 1 or healthy != target or deployed != target or len(members) != target or len(set(members)) != target:
        return None
    return (version, frozenset(members)) if all(int(uuid) > 0 for uuid in members) else None


def proc_metadata(proc_root, pid):
    if not isinstance(pid, int) or pid < 2:
        raise ValueError("invalid provider runtime PID")
    process = proc_root / str(pid)
    pieces = (process / "stat").read_text().rsplit(") ", 1)
    if len(pieces) != 2:
        raise ValueError("malformed provider runtime stat")
    fields = pieces[1].split()
    if len(fields) <= 19 or not fields[19].isdigit() or int(fields[19]) == 0:
        raise ValueError("missing provider runtime starttime")
    return {"pid": pid, "starttime": fields[19],
            "netns": str((process / "ns/net").readlink()),
            "mntns": str((process / "ns/mnt").readlink())}


def proc_identity(proc_root, pid):
    metadata = proc_metadata(proc_root, pid)
    executable = proc_root / str(pid) / "exe"
    # An exec preserves PID, start time and namespaces. Verify that the inode
    # hashed through the open fd is still the executable referenced by proc.
    with executable.open("rb") as stream:
        hasher = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(chunk)
        digest = hasher.hexdigest()
        if not os.path.samestat(os.fstat(stream.fileno()), executable.stat()) or proc_metadata(proc_root, pid) != metadata:
            raise ValueError("provider runtime changed while hashing executable")
    return {**metadata, "exeSHA256": digest}


def require_identity(value, label):
    if not isinstance(value, dict) or set(value) != set(IDENTITY_KEYS):
        raise ValueError(f"malformed {label} identity")
    if not isinstance(value["pid"], int) or value["pid"] < 2 or \
       not isinstance(value["starttime"], str) or not value["starttime"].isdigit() or \
       not all(isinstance(value[key], str) and re.fullmatch(r"(?:net|mnt):\[\d+\]", value[key])
               for key in ("netns", "mntns")):
        raise ValueError(f"malformed {label} identity")


def capture(workspace_text, manifest_path, cluster_report, output_path, proc_root=Path("/proc")):
    requested_workspace = Path(workspace_text)
    workspace = requested_workspace.resolve()
    manifest = json.loads(Path(manifest_path).read_text())
    manifest_workspace = Path(manifest.get("workspaceRoot", "")) if isinstance(manifest, dict) else Path()
    if not requested_workspace.is_absolute() or not isinstance(manifest, dict) or \
       not manifest_workspace.is_absolute() or manifest_workspace.resolve() != workspace or \
       not isinstance(manifest.get("nodes"), list) or not manifest["nodes"]:
        raise ValueError("provider manifest is outside the requested workspace")
    runtime_identity = (workspace / "virtual-datacenter.identity").read_text().strip()
    runtime_pids = (workspace / "virtual-datacenter.runtime").read_text().splitlines()
    provider_pid = int((workspace / "virtual-datacenter.pid").read_text().strip())
    if not runtime_identity.isdigit() or int(runtime_identity) == 0 or \
       not all(re.fullmatch(r"[1-9][0-9]*", pid or "") for pid in runtime_pids) or \
       manifest.get("parentPid") != provider_pid:
        raise ValueError("invalid provider runtime boundary")
    nodes = sorted(manifest["nodes"], key=lambda node: node.get("index", 0) if isinstance(node, dict) else 0)
    if len(nodes) != len(runtime_pids) or not all(isinstance(node, dict) for node in nodes) or [node.get("index") for node in nodes] != list(range(1, len(nodes) + 1)):
        raise ValueError("provider node indexes do not match runtime PID list")
    address_to_uuid = report_addresses(Path(cluster_report).read_text())
    provider = proc_metadata(proc_root, provider_pid)
    members, seen_pids = [], {provider_pid}
    seen_namespaces = {(provider["netns"], provider["mntns"])}
    for index, (node, runtime_pid) in enumerate(zip(nodes, runtime_pids), 1):
        expected_namespace = f"pvd-m{index}-{runtime_identity}"
        if not isinstance(node, dict) or not {"index", "pid", "namespace", "ipv4"}.issubset(node) or \
           node["pid"] != int(runtime_pid) or node["namespace"] != expected_namespace or node["ipv4"] not in address_to_uuid:
            raise ValueError("provider node does not bind report member to its runtime PID")
        identity = proc_identity(proc_root, node["pid"])
        if identity["pid"] in seen_pids or (identity["netns"], identity["mntns"]) in seen_namespaces:
            raise ValueError("provider runtime member is outside its distinct machine boundary")
        seen_pids.add(identity["pid"])
        seen_namespaces.add((identity["netns"], identity["mntns"]))
        members.append({"machineUUID": address_to_uuid[node["ipv4"]], "machineIndex": index,
                        "namespace": expected_namespace, **identity})
    if len({member["machineUUID"] for member in members}) != len(members):
        raise ValueError("provider report binding has duplicate machine UUID")
    snapshot = {"schema": SCHEMA, "workspace": str(workspace), "runtimeIdentity": runtime_identity,
                "provider": {key: provider[key] for key in IDENTITY_KEYS}, "members": members}
    Path(output_path).write_text(json.dumps(snapshot, sort_keys=True) + "\n")


def snapshot_members(path, proc_root, count, expected_uuids, check_executables):
    value = json.loads(Path(path).read_text())
    if not isinstance(value, dict) or set(value) != {"schema", "workspace", "runtimeIdentity", "provider", "members"} or \
       value["schema"] != SCHEMA or not isinstance(value["workspace"], str) or not value["workspace"].startswith("/") or \
       not isinstance(value["runtimeIdentity"], str) or not value["runtimeIdentity"].isdigit() or not isinstance(value["members"], list):
        raise ValueError("malformed provider runtime snapshot")
    require_identity(value["provider"], "provider")
    observed_provider = proc_metadata(proc_root, value["provider"]["pid"])
    if {key: observed_provider[key] for key in IDENTITY_KEYS} != value["provider"]:
        raise ValueError("provider identity changed")
    members, pids = {}, {value["provider"]["pid"]}
    namespaces = {(value["provider"]["netns"], value["provider"]["mntns"])}
    for member in value["members"]:
        required = {"machineUUID", "machineIndex", "namespace", *IDENTITY_KEYS, "exeSHA256"}
        if not isinstance(member, dict) or set(member) != required or \
           not isinstance(member["machineUUID"], str) or not re.fullmatch(r"0x[0-9a-f]+", member["machineUUID"]) or \
           not isinstance(member["machineIndex"], int) or member["machineIndex"] < 1 or \
           member["namespace"] != f"pvd-m{member['machineIndex']}-{value['runtimeIdentity']}" or \
           not isinstance(member["exeSHA256"], str) or not re.fullmatch(r"[0-9a-f]{64}", member["exeSHA256"]):
            raise ValueError("malformed provider runtime member")
        require_identity({key: member[key] for key in IDENTITY_KEYS}, "provider member")
        uuid = member["machineUUID"]
        if uuid in members or member["pid"] in pids or (member["netns"], member["mntns"]) in namespaces:
            raise ValueError("duplicate provider runtime membership")
        observed = (proc_identity if check_executables else proc_metadata)(proc_root, member["pid"])
        if {key: observed[key] for key in IDENTITY_KEYS} != {key: member[key] for key in IDENTITY_KEYS}:
            raise ValueError("provider member identity changed")
        if check_executables and observed["exeSHA256"] != member["exeSHA256"]:
            raise ValueError("provider member executable changed after capture")
        pids.add(member["pid"])
        namespaces.add((member["netns"], member["mntns"]))
        members[uuid] = member
    if len(members) != count or set(members) != expected_uuids:
        raise ValueError("provider runtime membership differs from cluster")
    return value, members


def converged(count, archive_digest, baseline_cluster, current_cluster, baseline_app, current_app,
              target_elf_digest, baseline_snapshot, current_snapshot, proc_root=Path("/proc")):
    if count < 1 or not re.fullmatch(r"[0-9a-f]{64}", archive_digest) or \
       not re.fullmatch(r"[0-9a-f]{64}", target_elf_digest):
        return False
    source, current = machines(baseline_cluster), machines(current_cluster)
    expected_app = application(baseline_app)
    if not (len(source) == count and all(source.values()) and source.keys() == current.keys() and
            all(value == archive_digest for value in current.values()) and expected_app is not None and
            application(current_app) == expected_app):
        return False
    before, before_members = snapshot_members(baseline_snapshot, proc_root, count, set(source), False)
    after, after_members = snapshot_members(current_snapshot, proc_root, count, set(source), True)
    if {key: before[key] for key in ("workspace", "runtimeIdentity", "provider")} != \
       {key: after[key] for key in ("workspace", "runtimeIdentity", "provider")}:
        return False
    for uuid in source:
        fields = ("machineIndex", "namespace", *IDENTITY_KEYS)
        if {key: before_members[uuid][key] for key in fields} != {key: after_members[uuid][key] for key in fields} or \
           after_members[uuid]["exeSHA256"] != target_elf_digest:
            return False
    return True


def main(arguments):
    if arguments and arguments[0] == "capture":
        if len(arguments) not in (5, 6):
            raise ValueError("usage: capture workspace manifest cluster-report output-json [proc-root]")
        capture(*arguments[1:5], Path(arguments[5]) if len(arguments) == 6 else Path("/proc"))
        return True
    if arguments and arguments[0] == "verify":
        if len(arguments) not in (10, 11):
            raise ValueError("usage: verify count archive-sha baseline-cluster current-cluster baseline-app current-app target-elf-sha baseline-snapshot current-snapshot [proc-root]")
        count, archive, baseline_cluster, current_cluster, baseline_app, current_app, target_elf, before, after = arguments[1:10]
        proc_root = Path(arguments[10]) if len(arguments) == 11 else Path("/proc")
        return converged(int(count), archive, *(Path(path).read_text() for path in
                         (baseline_cluster, current_cluster, baseline_app, current_app)), target_elf, before, after, proc_root)
    raise ValueError("expected capture or verify")


if __name__ == "__main__":
    try:
        observed = main(sys.argv[1:])
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
    sys.exit(0 if observed else 1)
