#!/usr/bin/env bash
# Run one runtime harness test in a cgroup of its own, with cpuset delegated.
#
# The virtual-datacenter provider places Mothership's fake machines below the
# cgroup Mothership starts in. It needs the cpuset controller there, and it
# takes that whole cgroup: it moves every process in it into its control
# group. A login session's scope offers no cpuset on a host whose root does
# not enable it, and under ctest that scope also holds ctest and every other
# running test. On a systemd host, each test therefore gets a transient scope
# with cpuset, cpu, memory and pids delegated; systemd enables those
# controllers on the scope's ancestors for as long as it exists.
#
# A guest without systemd as its init (an Apple Container) is itself the
# boundary: the test runs in the guest's cgroup, and ctest runs these tests
# with RUN_SERIAL so nothing else shares it.
#
# `selftest` reports the cgroup a command launched this way receives.
set -euo pipefail

(( $# > 0 )) || { echo "usage: $0 COMMAND [ARG...] | selftest" >&2; exit 2; }

if [[ "$1" == selftest ]]
then
   [[ -d /run/systemd/system && "${EUID}" -eq 0 ]] || { echo "SKIP: needs root on a systemd host" >&2; exit 77; }
   cgroup="$(bash "$0" bash -c 'cut -d: -f3 /proc/self/cgroup')"
   controllers=" $(<"/sys/fs/cgroup${cgroup}/cgroup.controllers") "
   status=0
   if [[ "${cgroup}" == */run-*.scope && "${cgroup}" != "$(cut -d: -f3 /proc/self/cgroup)" ]]
   then
      echo "PASS: delegated_scope_runs_the_test_in_its_own_transient_scope"
   else
      echo "FAIL: delegated_scope_runs_the_test_in_its_own_transient_scope cgroup=${cgroup}"
      status=1
   fi
   if [[ "${controllers}" == *" cpuset "* && "${controllers}" == *" cpu "* &&
         "${controllers}" == *" memory "* && "${controllers}" == *" pids "* ]]
   then
      echo "PASS: delegated_scope_offers_cpuset_cpu_memory_pids"
   else
      echo "FAIL: delegated_scope_offers_cpuset_cpu_memory_pids controllers=${controllers}"
      status=1
   fi
   literal="$(bash "$0" printf '%s' '$HOME')"
   if [[ "${literal}" == '$HOME' ]]
   then
      echo "PASS: delegated_scope_passes_arguments_unexpanded"
   else
      echo "FAIL: delegated_scope_passes_arguments_unexpanded got=${literal}"
      status=1
   fi
   exit "${status}"
fi

if [[ -d /run/systemd/system && "${EUID}" -eq 0 ]] && command -v systemd-run >/dev/null
then
   exec systemd-run --scope --quiet --collect --expand-environment=no \
      -p Delegate="cpuset cpu memory pids" -- "$@"
fi
exec "$@"
