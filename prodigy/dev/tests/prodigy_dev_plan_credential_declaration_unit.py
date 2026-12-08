#!/usr/bin/env python3
"""Every deployment plan a dev harness writes must declare apiCredentials.

Mothership rejects a deploy without that declaration ("apiCredentials
declaration required"), so a harness plan lacking it fails only after a test
cluster is up.  Each plan the harnesses write carries minimumSubscriberCapacity;
require the declaration in the same plan object.

Mothership derives apiCredentials.applicationID from the plan's top-level name
and rejects a plan that carries it, so the declaration must not name one.
"""

from pathlib import Path
import re
import sys

TESTS = Path(__file__).resolve().parent
CAPACITY = re.compile(r'^\s*"?minimumSubscriberCapacity"?\s*:')
CREDENTIAL_APPLICATION_ID = re.compile(r'''apiCredentials['"]?\s*:\s*\{[^{}]*applicationID''')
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


def derived_application_ids(path: Path) -> list[int]:
    text = path.read_text(encoding="utf-8")
    return [text.count("\n", 0, match.start()) + 1 for match in CREDENTIAL_APPLICATION_ID.finditer(text)]


def main() -> int:
    failures = []
    for path in sorted(TESTS.glob("prodigy_dev_*.sh")):
        failures.extend(f"deployment plan without apiCredentials declaration: {path.name}:{line}"
                        for line in undeclared(path))
        failures.extend(f"deployment plan names the derived apiCredentials.applicationID: {path.name}:{line}"
                        for line in derived_application_ids(path))
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print("PASS: every dev harness deployment plan declares apiCredentials without an applicationID")
    return 0


if __name__ == "__main__":
    sys.exit(main())
