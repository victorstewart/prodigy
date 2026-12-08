#!/usr/bin/env python3
"""Fail the suite if any test writes the host's staged update bundle.

`/root/prodigy.bundle.new.tar.zst` is where a production Brain or Neuron stages
an update bundle, and staging creates `.incoming.XXXXXX` siblings beside it.
A test that stages a bundle must point that path below its own private root
(`prodigySetStagedBundlePathOverride`). A test that forgets leaves copies of
its fixture bundle in the host's /root.

ctest runs `snapshot` before every test and `verify` after the last one, as a
fixture that every test in this directory requires, so `ctest -j` and
`ctest -R <one test>` are both covered. `verify` reports each guarded entry
that appeared or changed and fails. It never deletes anything: a leaked entry
is evidence for whoever removes it.

`selftest` proves `verify` catches a new entry and a rewritten one, and passes
an untouched root, against a temporary directory.
"""

import contextlib
import io
import json
import os
import sys
import tempfile

GUARDED_PREFIXES = ("prodigy.bundle.new.tar.zst",)
DEFAULT_ROOT = "/root"


def scan(root):
    """Return the guarded entries in root, or None if root cannot be read."""
    entries = {}
    try:
        names = os.listdir(root)
    except FileNotFoundError:
        return entries
    except PermissionError:
        return None
    for name in names:
        if not name.startswith(GUARDED_PREFIXES):
            continue
        try:
            st = os.lstat(os.path.join(root, name))
        except FileNotFoundError:
            continue
        entries[name] = [st.st_ino, st.st_size, st.st_mtime_ns]
    return entries


def snapshot(state_path, root):
    entries = scan(root)
    with open(state_path, "w") as handle:
        json.dump({"root": root, "entries": entries}, handle)
    if entries is None:
        print(f"host write guard: {root} is not readable; nothing a test can write there either")
    else:
        print(f"host write guard: recorded {len(entries)} guarded entries in {root}")
    return 0


def leaks(before, after):
    found = []
    for name, identity in sorted(after.items()):
        if name not in before:
            found.append(f"new {name}")
        elif before[name] != identity:
            found.append(f"rewritten {name}")
    return found


def verify(state_path, root):
    try:
        with open(state_path) as handle:
            state = json.load(handle)
    except (OSError, ValueError) as error:
        print(f"FAIL: host write guard has no snapshot at {state_path}: {error}")
        return 1
    if state.get("root") != root:
        print(f"FAIL: host write guard snapshot is for {state.get('root')}, not {root}")
        return 1
    before = state.get("entries")
    after = scan(root)
    if before is None or after is None:
        print(f"host write guard: {root} is not readable; skipped")
        return 0
    found = leaks(before, after)
    if found:
        print(f"FAIL: tests wrote the host staged update bundle path in {root}:")
        for line in found:
            print(f"  {line}")
        print("Point the staging path below the test's private root with prodigySetStagedBundlePathOverride.")
        return 1
    print(f"PASS: no test wrote a guarded entry in {root}")
    return 0


def selftest():
    failures = 0

    def quiet(call, *args):
        # The guarded calls report as they would in a real run; keep those
        # lines out of this test's own PASS/FAIL output.
        with contextlib.redirect_stdout(io.StringIO()):
            return call(*args)

    def expect(condition, name):
        nonlocal failures
        print(("PASS: " if condition else "FAIL: ") + name)
        failures += 0 if condition else 1

    with tempfile.TemporaryDirectory(prefix="prodigy-host-write-guard.") as work:
        root = os.path.join(work, "root")
        os.mkdir(root)
        state = os.path.join(work, "state.json")
        existing = os.path.join(root, "prodigy.bundle.new.tar.zst")
        with open(existing, "w") as handle:
            handle.write("installed")
        with open(os.path.join(root, "unrelated"), "w") as handle:
            handle.write("x")

        quiet(snapshot, state, root)
        with open(os.path.join(root, "unrelated"), "w") as handle:
            handle.write("changed")
        expect(quiet(verify, state, root) == 0, "host_write_guard_passes_untouched_guarded_entries")

        leaked = os.path.join(root, "prodigy.bundle.new.tar.zst.incoming.AbC123")
        with open(leaked, "w") as handle:
            handle.write("not-the-target")
        expect(quiet(verify, state, root) == 1, "host_write_guard_fails_on_new_incoming_stage")
        os.unlink(leaked)

        with open(existing, "w") as handle:
            handle.write("rewritten-by-a-test")
        os.utime(existing, ns=(1, 1))
        expect(quiet(verify, state, root) == 1, "host_write_guard_fails_on_rewritten_staged_bundle")

        expect(quiet(verify, os.path.join(work, "missing.json"), root) == 1,
               "host_write_guard_fails_without_snapshot")
    return 0 if failures == 0 else 1


def main(argv):
    if len(argv) == 2 and argv[1] == "selftest":
        return selftest()
    if len(argv) in (3, 4) and argv[1] in ("snapshot", "verify"):
        root = argv[3] if len(argv) == 4 else DEFAULT_ROOT
        return snapshot(argv[2], root) if argv[1] == "snapshot" else verify(argv[2], root)
    print(f"usage: {argv[0]} snapshot|verify STATE [ROOT] | selftest", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
