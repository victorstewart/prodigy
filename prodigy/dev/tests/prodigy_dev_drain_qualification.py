#!/usr/bin/env python3
"""Empty and remove a store member under continuous writes, first away from the master and then on it.

    prodigy_dev_drain_qualification.py PRODIGY MOTHERSHIP
"""

import os
import pathlib
import re
import sys
import tempfile
import time

from prodigy_dev_fleet_qualification import Cluster, Failure, Mothership, Qualification, REPOSITORY, STORE, prepare_probe


def healthy_versions(home):
    report = home.mothership('applicationReport', home.name, STORE, check=False, timeout=15)
    versions = set()
    for block in re.split(r'^\s*versionID: ', report, flags=re.M)[1:]:
        block = block.partition('containerRuntimes:')[0]
        fields = dict(re.findall(r'^\s*(\w+): (\S+)', block, re.M))
        if fields.get('state') == 'DeploymentState::running' and all(fields.get(key) == '3' for key in ('nTarget', 'nDeployed', 'nHealthy')):
            versions.add(int(block.split()[0]))
    return versions


def drain(run, master):
    home = run.fleet.clusters['home'] = Cluster(run.mothership, 'home', 4, 3)
    run.connect()
    run.home()
    if run.failures:
        raise Failure('home did not become ready')

    reports = home.machine_reports()
    members = home.runs(STORE, reports)
    leaders = [i for i, block in reports.items() if 'currentMaster=1 ' in block]
    if len(reports) != 4 or len(leaders) != 1:
        raise Failure('expected four machines with one master')
    leader = leaders[0]
    if len(members) != 3:
        raise Failure('expected a store member on each of three machines')
    if master and leader not in members:
        print('The master has no store member. Trying another cluster.', flush=True)
        return False

    index = leader if master else min(members - {leader})
    identities = {i: re.search(r'identity uuid=(\S+)', block).group(1) for i, block in reports.items()}
    uuid = identities.pop(index)
    disks = f'machine{index}.storage*'
    if not any(home.workspace.glob(disks)):
        raise Failure(f'machine {index} had no disks before removal')

    client = run.clients[0]
    print(f'Removing machine {index} with master on {leader}', flush=True)
    run.mothership('removeTestClusterMachine', 'home', uuid, '--wait=600', timeout=840)
    removed = time.monotonic()
    run.within(15, 'the client confirms new writes after removal', lambda: len(client.since(removed)) >= 5, every=0.1)
    run.expect(not any(home.workspace.glob(disks)), 'the removed machine left no disks')

    def recovered():
        report = home.report()
        remaining = re.findall(r'^\s*identity uuid=(\S+)', report, re.M)
        return (len(remaining) == 3 and set(remaining) == set(identities.values()) and
                report.count('Machine: state=healthy ') == 3 and 'currentMaster=1 ' in report and
                home.runs(STORE) == set(identities) and healthy_versions(home))

    if not run.within(90, 'only the three other machines remain, each with a healthy store member', recovered):
        raise Failure('store did not recover before the next release')
    before = healthy_versions(home)
    if not before:
        raise Failure('missing store version before the next release')
    plan = run.store_plan(grows=False)
    plan['config']['memoryMB'] += 64
    run.deploy('store-after-removal', plan)
    run.within(90, 'a new store release runs on all three machines',
               lambda: healthy_versions(home) - before and home.runs(STORE) == set(identities))
    released = time.monotonic()
    run.within(15, 'the client keeps writing after the release', lambda: len(client.since(released)) >= 5, every=0.1)
    run.expect(client.is_alive(), 'the client wrote throughout the test')
    run.settled(['home'], 60, 'all three copies agree after removal and release')
    run.undisturbed(0, 15, 'removal and release')
    return True


def main():
    if len(sys.argv) != 3 or os.geteuid() != 0:
        raise SystemExit(__doc__)
    prodigy, mothership = (pathlib.Path(argument).resolve() for argument in sys.argv[1:])
    if prodigy.parent != mothership.parent:
        raise SystemExit('Prodigy and Mothership must be sibling release artifacts')
    prepare_probe()
    evidence = pathlib.Path(tempfile.mkdtemp(prefix='prodigy-drain-qualification.', dir=REPOSITORY / '.run'))
    print(f'DRAIN_QUALIFICATION_EVIDENCE={evidence}', flush=True)
    for role, attempts in (('non-master', 1), ('master', 6)):
        for attempt in range(1, attempts + 1):
            folder = evidence / f'{role}-{attempt}'
            folder.mkdir()
            run = Qualification(folder, Mothership(mothership, folder), prodigy)
            try:
                complete = drain(run, role == 'master')
            except Failure as failure:
                run.expect(False, str(failure))
            finally:
                run.remove()
            if run.failures:
                raise SystemExit(1)
            if complete:
                break
        else:
            run.expect(False, 'no master held a store member in six clusters')
            raise SystemExit(1)


if __name__ == '__main__':
    main()
