#!/usr/bin/env python3
"""Every privileged harness test must end itself before CTest kills it.

CTest kills a timed-out test with SIGKILL, so no trap in it runs and a test
cluster it created leaks. Each privileged harness test therefore runs under
prodigy_dev_test_deadline.sh with an internal deadline below its TIMEOUT. This
contract reads the tests as CTest registered them and checks that.

A privileged harness test is one that runs through the delegated-scope launcher,
or a RUN_SERIAL test that runs a prodigy_dev_*.sh script.
"""

import json
import re
import subprocess
import sys

RUNNER = "prodigy_dev_test_deadline.sh"
LAUNCHER = "prodigy_dev_delegated_scope.sh"
DEADLINE = "PRODIGY_DEV_TEST_DEADLINE_SECONDS"
MIN_MARGIN_SECONDS = 60


def properties_of(test):
    return {entry["name"]: entry["value"] for entry in test.get("properties", [])}


def is_privileged(test, properties):
    command = test.get("command", [])
    names = [argument.rsplit("/", 1)[-1] for argument in command]
    if LAUNCHER in names and "selftest" not in command:
        return True
    return bool(properties.get("RUN_SERIAL")) and any(
        re.fullmatch(r"prodigy_dev_[A-Za-z0-9_]+\.sh", name) for name in names)


def failures_of(test, properties):
    failures = []
    command = test.get("command", [])
    names = [argument.rsplit("/", 1)[-1] for argument in command]
    if RUNNER not in names:
        failures.append(f"does not run under {RUNNER}")
    else:
        runner_index = names.index(RUNNER)
        scripts = [index for index, name in enumerate(names)
                   if name.endswith(".sh") and name not in (RUNNER, LAUNCHER)]
        if not scripts or min(scripts) < runner_index:
            failures.append(f"{RUNNER} does not wrap the test script")
        if LAUNCHER in names and names.index(LAUNCHER) > runner_index:
            failures.append(f"{RUNNER} must run inside the delegated scope, not around it")
    timeout = properties.get("TIMEOUT")
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        failures.append("has no explicit TIMEOUT")
        return failures
    environment = properties.get("ENVIRONMENT", [])
    if isinstance(environment, str):
        environment = [environment]
    values = [entry.split("=", 1)[1] for entry in environment if entry.startswith(DEADLINE + "=")]
    if len(values) != 1 or not re.fullmatch(r"[1-9][0-9]*", values[0]):
        failures.append(f"needs exactly one positive {DEADLINE}, got {values}")
        return failures
    deadline = int(values[0])
    if timeout - deadline < MIN_MARGIN_SECONDS:
        failures.append(f"deadline {deadline}s leaves under {MIN_MARGIN_SECONDS}s before TIMEOUT {timeout:g}s")
    return failures


def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} /path/to/ctest /path/to/build", file=sys.stderr)
        return 2
    ctest, build = sys.argv[1:]
    listing = subprocess.run([ctest, "--test-dir", build, "--show-only=json-v1"],
                             check=True, capture_output=True, text=True).stdout
    tests = json.loads(listing)["tests"]
    privileged = 0
    failed = 0
    for test in tests:
        properties = properties_of(test)
        if not is_privileged(test, properties):
            continue
        privileged += 1
        failures = failures_of(test, properties)
        environment = properties.get("ENVIRONMENT", [])
        summary = f"{test['name']} TIMEOUT={properties.get('TIMEOUT')} env={environment}"
        if failures:
            failed += 1
            print(f"FAIL: {summary}: {'; '.join(failures)}")
        else:
            print(f"PASS: {summary}")
    if privileged == 0:
        print("FAIL: found no privileged harness tests; the classification no longer matches the registry")
        return 1
    if failed:
        return 1
    print(f"PASS: {privileged} privileged harness tests end before their CTest TIMEOUT")
    return 0


if __name__ == "__main__":
    sys.exit(main())
