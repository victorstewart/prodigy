#!/usr/bin/env bash
# The real mothership binary behind its on-demand daemon: each command must
# behave exactly like a plain process (streams, exit codes, cwd-relative
# paths), N concurrent commands must share one daemon, a different binary must
# drain the old daemon and start its own, and `mothership stop` must drain it.
# Unprivileged; everything lives in a private temporary directory.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

mothership="${1:?usage: $0 /path/to/mothership}"
mothership="$(cd "$(dirname "$mothership")" && pwd)/$(basename "$mothership")"
[ -x "$mothership" ] || { echo "FAIL: $mothership is not executable" >&2; exit 1; }

root="$(mktemp -d /tmp/prodigy-mothership-daemon-cli-XXXXXX)" || exit 1
export PRODIGY_MOTHERSHIP_TIDESDB_PATH="$root/state"
export PRODIGY_MOTHERSHIP_DAEMON_DIR="$root/daemon"
export PRODIGY_MOTHERSHIP_DAEMON_IDLE_SECONDS=300
daemon_log="$root/daemon/daemon.log"

failures=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }
check() { local name="$1"; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
# grep -c prints 0 and fails when nothing matches; a missing log is 0 too.
starts() { local count; count="$(grep -c '^start pid=' "$daemon_log" 2>/dev/null)"; echo "${count:-0}"; }
daemon_pid() { cat "$root/daemon/daemon.pid" 2>/dev/null || true; }
# The reaper can remove a zombie between testing its directory and reading
# status. Check for disappearance after the read, including a failed read.
finished() {
  [[ "$1" =~ ^[1-9][0-9]*$ ]] && {
    if [ "$(uname -s)" = Darwin ]; then
      case "$(ps -o stat= -p "$1")" in ''|Z*) return 0 ;; *) return 1 ;; esac
    fi
    grep -q '^State:[[:space:]]*[ZX]' "/proc/$1/status" 2>/dev/null || [ ! -d "/proc/$1" ]
  }
}

cleanup() {
  "$mothership" stop > /dev/null 2>&1 || true
  PRODIGY_MOTHERSHIP_TIDESDB_PATH="$root/state" PRODIGY_MOTHERSHIP_DAEMON_DIR="$root/daemon" "$root/mothership-next" stop > /dev/null 2>&1 || true
  local pid
  pid="$(daemon_pid)"
  if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && ! finished "$pid"; then prodigy_test_signal KILL "$pid" 2>/dev/null || true; fi
  rm -rf "$root"
}
trap cleanup EXIT

# --- stream and exit-code fidelity -------------------------------------------
# Command substitution returns only when every holder of the pipe has closed it,
# so a daemon that kept the command's stdout would hang here.
started=$(date +%s)
out="$(timeout 60 "$mothership" printClusters 2> "$root/err")"
status=$?
elapsed=$(( $(date +%s) - started ))
err="$(cat "$root/err")"
check "printClusters exits 0 through the daemon" test "$status" -eq 0
check "printClusters reports an empty registry" grep -q 'printClusters success=1 count=0' <<< "$out$err"
check "the command's output pipe closes when the command exits (${elapsed}s)" test "$elapsed" -lt 30
check "the first command started the daemon" test "$(starts)" -eq 1
printf '%s\n' "$out" > "$root/print.out"
printf '%s\n' "$err" > "$root/print.err"

out="$("$mothership" removeCluster missing-cluster 2> "$root/err")"
status=$?
err="$(cat "$root/err")"
check "removeCluster of a missing cluster fails with the command's own exit code" test "$status" -eq 1
check "the failure is reported by the command itself" grep -q 'removeCluster' <<< "$out$err"

"$mothership" printClusters extra > /dev/null 2>&1
check "an argument error exits 1" test "$?" -eq 1

# A relative store path resolves against the command's own working directory.
mkdir -p "$root/cwd"
(cd "$root/cwd" && PRODIGY_MOTHERSHIP_TIDESDB_PATH=relative-state "$mothership" printClusters > /dev/null 2>&1)
check "a relative store path resolves against the command's cwd" test "$?" -eq 0 -a -d "$root/cwd/relative-state/clusters"

# --- concurrency ---------------------------------------------------------------
pids=()
for index in $(seq 1 16); do
  timeout 60 "$mothership" printClusters > "$root/concurrent.$index" 2>&1 &
  pids+=($!)
done
concurrent_failures=0
for index in "${!pids[@]}"; do
  wait "${pids[index]}" || {
    echo "concurrent command $((index + 1)) exited $?" >&2
    cat "$root/concurrent.$((index + 1))" >&2
    concurrent_failures=$((concurrent_failures + 1))
  }
done
check "16 concurrent commands all succeed" test "$concurrent_failures" -eq 0
check "the concurrent commands shared the one daemon" test "$(starts)" -eq 1

# --- closed streams --------------------------------------------------------------
# A supervisor may start a command without stdin, stdout or stderr. The daemon it
# starts must still own the lock: without it a second one could open the stores.
lock_held() {
  python3 - "$root/daemon/lock" <<'PY'
import fcntl, sys
with open(sys.argv[1], "r+") as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(0)
sys.exit(1)
PY
}
closed_failures=0
for closed in '<&-' '>&-' '2>&-' '<&- >&- 2>&-'; do
  "$mothership" stop > /dev/null 2>&1
  eval "timeout 60 \"\$mothership\" printClusters $closed" > "$root/closed.out" 2>&1 && lock_held || {
    echo "printClusters $closed failed, or its daemon does not hold the lock" >&2
    cat "$root/closed.out" >&2
    closed_failures=$((closed_failures + 1))
  }
done
check "a command without standard streams starts a daemon that holds the lock" test "$closed_failures" -eq 0
starts_before=$(starts)

# --- version mismatch ----------------------------------------------------------
cp "$mothership" "$root/mothership-next" &&
  printf '\n' >> "$root/mothership-next" &&
  chmod 0700 "$root/mothership-next" || exit 1
old_pid="$(daemon_pid)"
"$root/mothership-next" printClusters > "$root/next.out" 2>&1
check "a different binary's command succeeds" test "$?" -eq 0
check "it drained the old daemon" grep -q '^drain requested' "$daemon_log"
for _ in $(seq 1 200); do finished "$old_pid" && break; sleep 0.05; done
check "the old daemon exited" finished "$old_pid"
check "a new daemon started for the new binary" test "$(starts)" -eq $((starts_before + 1))
new_sha="$(sha256sum "$root/mothership-next" | cut -d' ' -f1)"
check "the new daemon runs the new binary" grep -q "sha256=$new_sha" "$daemon_log"

# --- stop ----------------------------------------------------------------------
new_pid="$(daemon_pid)"
stop_out="$("$root/mothership-next" stop)"
status=$?
check "stop drains and reports the running daemon" test "$status" -eq 0
check "stop names the daemon it stopped" grep -q "stop success=1 running=1 pid=$new_pid" <<< "$stop_out"
check "the stopped daemon is gone" finished "$new_pid"
check "stop removed the socket" test ! -e "$root/daemon/sock"
stop_out="$("$root/mothership-next" stop)"
check "stop without a daemon reports none running" grep -q 'stop success=1 running=0' <<< "$stop_out"

if [ "$failures" -ne 0 ]; then
  echo "--- daemon.log" >&2
  cat "$daemon_log" >&2 2>/dev/null || echo "(no daemon log)" >&2
  echo "--- last command stderr" >&2
  cat "$root/err" >&2 2>/dev/null || true
  echo "--- first command and replacement command" >&2
  cat "$root/print.out" "$root/print.err" "$root/next.out" >&2 || true
  # A full shared /tmp looks like a daemon that never started.
  echo "--- scratch filesystem" >&2
  df -h "$root" >&2 2>/dev/null || true
  echo "FAILURES: $failures" >&2
  exit 1
fi
echo "ALL PASS"
