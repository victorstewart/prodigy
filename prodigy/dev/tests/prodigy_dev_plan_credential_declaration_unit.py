#!/usr/bin/env python3
"""Every deployment plan a dev harness writes must declare apiCredentials.

Mothership rejects a deploy without that declaration ("apiCredentials
declaration required"), so a harness plan lacking it fails only after a test
cluster is up.  Each plan the harnesses write carries minimumSubscriberCapacity;
require the declaration in the same plan object.
"""

from pathlib import Path
import re
import sys

TESTS = Path(__file__).resolve().parent
CAPACITY = re.compile(r'^\s*"?minimumSubscriberCapacity"?\s*:')
WINDOW = 12


def undeclared(path: Path) -> list[int]:
    lines = path.read_text(encoding="utf-8").splitlines()
    missing = []
    for index, line in enumerate(lines):
        if not CAPACITY.match(line):
            continue
        # The declaration sits beside the plan's other top-level keys.
        nearby = lines[max(0, index - WINDOW):index + WINDOW]
        if not any("apiCredentials" in candidate for candidate in nearby):
            missing.append(index + 1)
    return missing


def main() -> int:
    failures = []
    for path in sorted(TESTS.glob("prodigy_dev_*.sh")):
        failures.extend(f"{path.name}:{line}" for line in undeclared(path))
    for failure in failures:
        print(f"FAIL: deployment plan without apiCredentials declaration: {failure}")
    if failures:
        return 1
    print("PASS: every dev harness deployment plan declares apiCredentials")
    return 0


if __name__ == "__main__":
    sys.exit(main())
