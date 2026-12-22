#!/usr/bin/env bash
# Run one runtime harness test in a cgroup of its own, with cpuset delegated.
#
# The virtual-datacenter provider places Mothership's fake machines below the
# cgroup Mothership starts in. It needs the cpuset controller there, and it
# takes that whole cgroup: it moves every process in it into its control
# group. So each test gets a fresh cgroup holding only the test's processes,
# with cpuset, cpu, memory and pids available.
#
# Prodigy tests run inside a private PID namespace
# (tests/prodigy_test_pid_namespace.sh), where systemd cannot place a caller
# into a transient scope. That wrapper therefore creates the delegated cgroup
# outside the namespace and names it in PRODIGY_TEST_DELEGATED_CGROUP; this
# script runs the test in a new child of it and removes that child afterwards.
# Without a delegated cgroup, or outside a disposable Linux guest or a marked
# sacrificial host, the test skips (77) and says why.
#
# `selftest` reports the cgroup a command launched this way receives.
set -euo pipefail

(( $# > 0 )) || { echo "usage: $0 COMMAND [ARG...] | selftest" >&2; exit 2; }
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

parent="${PRODIGY_TEST_DELEGATED_CGROUP:-}"
if [[ -z "${parent}" ]]
then
   echo "SKIP: no delegated cgroup: PRODIGY_TEST_DELEGATED_CGROUP is unset; run the tests as root through prodigy/dev/tests/prodigy_test_pid_namespace.sh on a cgroup v2 host" >&2
   exit 77
fi
if [[ "${parent}" != /sys/fs/cgroup/* || ! -f "${parent}/cgroup.subtree_control" ]]
then
   echo "FAIL: PRODIGY_TEST_DELEGATED_CGROUP=${parent} is not a cgroup v2 directory" >&2
   exit 1
fi

if [[ "$1" == selftest ]]
then
   own="$(cut -d: -f3 /proc/self/cgroup)"
   # The test's cgroup is removed when it exits, so it reports its own
   # controllers while it runs. These commands touch nothing but that cgroup.
   export PRODIGY_TEST_DELEGATED_SCOPE_SELFTEST=1
   report="$(bash "$0" bash -c 'c="$(cut -d: -f3 /proc/self/cgroup)"; echo "${c}"; cat "/sys/fs/cgroup${c}/cgroup.controllers"')"
   cgroup="${report%%$'\n'*}"
   controllers=" ${report#*$'\n'} "
   status=0
   if [[ "/sys/fs/cgroup${cgroup}" == "${parent}"/test-* && "${cgroup}" != "${own}" ]]
   then
      echo "PASS: delegated_scope_runs_the_test_in_its_own_delegated_cgroup"
   else
      echo "FAIL: delegated_scope_runs_the_test_in_its_own_delegated_cgroup cgroup=${cgroup} parent=${parent}"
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
   if [[ ! -d "/sys/fs/cgroup${cgroup}" ]]
   then
      echo "PASS: delegated_scope_removes_the_test_cgroup"
   else
      echo "FAIL: delegated_scope_removes_the_test_cgroup left=${cgroup}"
      status=1
   fi
   exit "${status}"
fi

# Every test launched here may create a virtual datacenter, namespaces, mounts
# or loop devices. An ordinary host is not a place for that, and several of
# the tests start their cluster without asking, so the one gate is here.
if [[ "${PRODIGY_TEST_DELEGATED_SCOPE_SELFTEST:-}" != 1 ]] &&
      ! boundary="$(bash "$(dirname "${BASH_SOURCE[0]}")/prodigy_dev_test_cluster.sh" --check-boundary 2>&1)"
then
   echo "SKIP: ${boundary}" >&2
   exit 77
fi

leaf="${parent}/test-$$-${RANDOM}"
mkdir "${leaf}"

remove_leaf()
{
   # A test's own leftovers end with it, usually the idle Mothership daemon
   # that served its private state. The leaf holds nothing but this test's
   # processes, so killing the cgroup can reach no one else.
   local pid left=""
   for pid in $(find "${leaf}" -name cgroup.procs -exec cat {} + 2>/dev/null)
   do
      left+=" $(cat "/proc/${pid}/comm" 2>/dev/null || echo exited)"
   done
   if [[ -n "${left}" ]]
   then
      echo "NOTE: ending processes the test left:${left}" >&2
      echo 1 >"${leaf}/cgroup.kill" || true
      for _ in $(seq 1 100)
      do
         grep -q '^populated 0' "${leaf}/cgroup.events" 2>/dev/null && break
         sleep 0.05
      done
   fi
   # Depth first: whatever the test left below its cgroup, once empty.
   find "${leaf}" -depth -type d -exec rmdir {} + 2>/dev/null || true
   [[ ! -d "${leaf}" ]] || echo "WARN: test cgroup ${leaf} still holds processes" >&2
}
trap remove_leaf EXIT

# The child moves itself (writing 0 names the writer) before it execs the
# test, so nothing but the test's own processes ever runs in the leaf.
( echo 0 > "${leaf}/cgroup.procs" && exec "$@" ) 0<&0 &
child=$!
trap 'prodigy_test_signal TERM "${child}"' TERM INT HUP
status=0
while :
do
   wait "${child}" && status=0 || status=$?
   # A trapped signal interrupts wait (status > 128) while the child runs on.
   (( status > 128 )) && kill -0 "${child}" 2>/dev/null || break
done
exit "${status}"
