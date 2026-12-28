# Prodigy Dev Master-Assignment Failure Scenarios

This catalog is scoped to dev-mode bring-up in isolated network namespaces.

## Automated in `prodigy_dev_master_failure_matrix.sh`

1. `baseline_master1`
2. `follower2_transient_partition_heals_master1`
3. `follower3_transient_partition_heals_master1`
4. `follower2_permanent_partition_master1`
5. `master_transient_partition_requires_failover_master1`
6. `master_permanent_partition_requires_failover_master1`
7. `master_transient_crash_requires_failover_master1`
8. `follower2_transient_crash_recovers_master1`
9. `follower3_transient_crash_recovers_master1`
10. `master_permanent_crash_requires_failover_master1`
11. `master_transient_partition_requires_failover_master2`
12. `master_transient_partition_requires_failover_master3`
13. `no_majority_partition_1_2_master1`
14. `no_majority_partition_1_3_master1`
15. `no_majority_partition_2_3_master1`
16. `no_majority_partition_1_2_then_heal_master1`
17. `no_majority_crash_1_2_master1`
18. `follower2_flap_heals_master1`
19. `master_flap_recovers_quorum_master1`

Each case asserts one or more of:
- quorum master availability after fault
- leadership stability or change
- leadership change during fault window
- peer-mesh recovery after healing a transient partition

`master_permanent_crash_requires_failover` also gives the new master work while
the old one stays down: a task completes, and a stateful application is deployed
and then updated by replacing its members.

## Removing the master's machine

`prodigy_dev_deployments_matrix.sh --only-case=<name>` runs these one at a
time. Mothership's `removeTestClusterMachine` does the removal while four
clients use an application on the public endpoint:

- `master_machine_removal_hands_over`: the role moves to a Brain that stays,
  Mothership repeats the request, the machine leaves the topology and the
  provider, and a deployment afterwards runs. Failed requests are counted. The
  application may stop answering for at most 2 seconds.
- `master_machine_removal_refused_without_majority`: with one of the two Brains
  that would stay down, the request fails and changes nothing.
- `master_machine_removal_master_killed`: the client is stopped during the
  hand-over and the outgoing master crashes. Repeating the command under the
  new master finishes the removal.

## Public traffic through a fault

`prodigy_dev_deployments_matrix.sh --only-case=<name>` runs these one at a
time. Four clients keep a connection to one named container, and four open a new
connection five times a second. A master change, a reconnecting Neuron and a
router that returns take nothing out of forwarding, so the allowed outage is
none: no judged connection may break, and each request has 1 second.

- `public_traffic_master_crash`: the master's machine, which hosts no instance,
  is lost for good. Everything is judged from the crash until 35 seconds after
  the new master leads all the other machines.
- `public_traffic_worker_link`: a worker's link is down for 36 seconds. Its
  Neuron ends the silent control stream after 30 seconds; a shorter fault
  reconnects nothing. After 40 seconds the master may take the machine for lost
  and move its container. While the link is down, only connections to a container
  elsewhere are judged. New connections are judged from 5 seconds after it is
  up, and connections to the worker's own container from its new stream on.
- `public_traffic_drain_router_restart`: a canary becomes the new version while
  a machine without instances is down for 18 seconds. The old instance must
  drain, and be gone 45 seconds after that machine is back. No router may wait
  for the renewal of its stream at 60 seconds or the hard end at 120 seconds.
- `public_traffic_kill_during_master_change`: a container's process is killed on
  the ingress machine, then the master crashes. The next process needs 30
  seconds to start, so it is ready under the new master. New connections must
  then reach it and last.

A cluster whose placement or timing does not reach the situation is no verdict:
the case starts another, at most six.

## A machine that goes silent

`prodigy_dev_deployments_matrix.sh --only-case=worker_goes_silent` cuts the
link of a machine without a Brain for good. Unlike a crashed process, the
machine closes no connection. Within 100 seconds the master must stop calling it
healthy, and then its container must run on another machine while clients keep
using the application.

`--only-case=lone_brain_loses_a_worker` expects the same of a cluster with one
Brain, which still hears the other machines.

`--only-case=lone_brain_loses_its_network` cuts the link of the only Brain for
160 seconds, which is longer than it takes to give up a silent machine and to
retire it. Nobody can take over, so the Brain must take itself for the one that
is cut off. Afterwards every machine is still a member and runs the containers
that it ran before.

## Data that lost members leave

`prodigy_dev_deployments_matrix.sh --only-case=<name>` runs these one at a
time. Machines with stateful members are down for 150 seconds, so the members
are replaced, and return with the old data on their loop images. While they are
away the cluster report must list the data with the reason that its machine is
away.

- `stateful_copy_deleted_once_whole`: one of three members was lost. Within 180
  seconds of the machine's return the data must be gone, deleted by the machine
  because the master named it, and the application must be whole.
- `stateful_copy_kept_after_majority_loss`: two of three were lost together, on
  at most one Brain. The data must stay for longer than the master's 60-second
  interval. `deleteStatefulCopy` must refuse without `acceptLastCopy`, delete
  exactly one copy with it, and leave the other.

`extractStatefulCopy` needs a machine with an SSH server, which these machines
don't have. `prodigy_mothership_stateful_copies_unit` runs its script on files.

## Upgrade handover

The serial upgrade gate covers the rolling Prodigy upgrade with real bundles:
followers first, `masterTransferred` only after both are ready, then the old
master restarts (`serial_upgrade_runtime_qualification.md`).

## Not Yet Automated (tracked gaps)

1. Simultaneous follower upgrades:
   Expected flow: never lose majority while upgrades are staggered.
2. Long-running repeated partition flapping with randomized jitter:
   Expected flow: no split-brain and eventual convergence after flap ends.
3. Mothership disconnect/reconnect while cluster is healthy:
   Expected flow: control-plane reconnect without unsafe reconfiguration.

## Current Full-Matrix Status (latest run)

- Total cases: 19
- Passed: 19
- Failed: none
- Latest isolated-netns run: `prodigy_dev_master_failure_matrix.close_epoch_fix.20260424T032520Z.log`

## Current Upgrade-Sim Status (latest run)

- Total cases: 1
- Passed: 1
- Failed: none
- `mothership_update_prodigy_handover_master1`: update dispatched and master handover observed
