#!/usr/bin/env bash
# Verifies that scripts/pocket-ic-cleanup.sh terminates tracked PocketIC servers on
# success, failure, signal, and SIGTERM-ignoring process groups without touching
# unrelated pocket-ic processes.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d "${TMPDIR:-/tmp}/teevm-pocket-ic-cleanup-test.XXXXXX")
unrelated_pid=""
cleanup_test() {
    if [[ -n "$unrelated_pid" ]]; then
        kill -KILL "$unrelated_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup_test EXIT

# Fake pocket-ic that honors --version, writes its port file, and shuts down on SIGTERM.
fake_bin="$work/pocket-ic"
cat > "$fake_bin" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    echo "pocket-ic-server 16.1.0"
    exit 0
fi
port_file=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --port-file) port_file="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [[ -n "$port_file" ]]; then
    printf '12345\n' > "$port_file"
fi
trap 'rm -f "$port_file"; exit 0' TERM INT
while true; do
    sleep 1 &
    wait $! || true
done
EOF
chmod 0755 "$fake_bin"

# Fake pocket-ic that ignores SIGTERM and spawns a child in its own process group.
stubborn_bin="$work/pocket-ic-stubborn"
cat > "$stubborn_bin" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
    echo "pocket-ic-server 16.1.0"
    exit 0
fi
port_file=""
child_pid_file=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --port-file) port_file="$2"; shift 2 ;;
        --child-pid-file) child_pid_file="$2"; shift 2 ;;
        *) shift ;;
    esac
done
trap '' TERM
sleep 60 &
child_pid=$!
if [[ -n "$child_pid_file" ]]; then
    printf '%s\n' "$child_pid" > "$child_pid_file"
fi
if [[ -n "$port_file" ]]; then
    printf '12345\n' > "$port_file"
fi
wait "$child_pid" || true
EOF
chmod 0755 "$stubborn_bin"

spawn_detached() {
    python3 - "$@" <<'PY'
import subprocess, sys
proc = subprocess.Popen(
    sys.argv[1:],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
print(proc.pid)
PY
}

wait_for_file() {
    local path="$1"
    local i=0
    while [[ ! -s "$path" && "$i" -lt 50 ]]; do
        sleep 0.05
        i=$((i + 1))
    done
    [[ -s "$path" ]] || { echo "timed out waiting for $path" >&2; exit 1; }
}

assert_dead() {
    local label="$1"
    local pid="$2"
    local i=0
    while [[ "$i" -lt 100 ]]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        local state
        state=$(ps -p "$pid" -o state= 2>/dev/null | tr -d '[:space:]' || true)
        case "$state" in
            ""|Z*) return 0 ;;
        esac
        sleep 0.05
        i=$((i + 1))
    done
    echo "$label: process $pid is still running" >&2
    exit 1
}

# Start an unrelated pocket-ic process outside the cleanup helper.
unrelated_port="$work/unrelated.port"
unrelated_pid=$(spawn_detached "$fake_bin" --port-file "$unrelated_port")
wait_for_file "$unrelated_port"

# 1. Successful exit cleans up the detached server and its port file.
port_ok="$work/ok.port"
pid_ok_file="$work/ok.pid"
(
    unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
    export POCKET_IC_BIN="$fake_bin"
    source scripts/pocket-ic-cleanup.sh
    pocket_ic_cleanup_enable
    [[ "$("$POCKET_IC_BIN" --version)" == "pocket-ic-server 16.1.0" ]]
    pid=$(spawn_detached "$POCKET_IC_BIN" --port-file "$port_ok")
    printf '%s\n' "$pid" > "$pid_ok_file"
    wait_for_file "$port_ok"
)
pid_ok=$(cat "$pid_ok_file")
assert_dead "success case" "$pid_ok"
[[ ! -e "$port_ok" ]] || { echo "success case: port file left behind" >&2; exit 1; }

# 2. Failed exit preserves non-zero status and still cleans up.
port_fail="$work/fail.port"
pid_fail_file="$work/fail.pid"
set +e
(
    unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
    export POCKET_IC_BIN="$fake_bin"
    source scripts/pocket-ic-cleanup.sh
    pocket_ic_cleanup_enable
    pid=$(spawn_detached "$POCKET_IC_BIN" --port-file "$port_fail")
    printf '%s\n' "$pid" > "$pid_fail_file"
    wait_for_file "$port_fail"
    exit 7
)
fail_rc=$?
set -e
[[ "$fail_rc" -eq 7 ]] || { echo "failure case: expected exit 7, got $fail_rc" >&2; exit 1; }
pid_fail=$(cat "$pid_fail_file")
assert_dead "failure case" "$pid_fail"
[[ ! -e "$port_fail" ]] || { echo "failure case: port file left behind" >&2; exit 1; }

# 3a. SIGTERM sent only to the script PID interrupts the running workload and cleans up the server.
port_term="$work/term.port"
pid_term_file="$work/term.pid"
workload_pid_file="$work/workload.pid"
workload_bin="$work/workload.sh"
cat > "$workload_bin" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$$" > "$1"
exec sleep 30
EOF
chmod 0755 "$workload_bin"
(
    unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
    export POCKET_IC_BIN="$fake_bin"
    source scripts/pocket-ic-cleanup.sh
    pocket_ic_cleanup_enable
    pid=$(spawn_detached "$POCKET_IC_BIN" --port-file "$port_term")
    printf '%s\n' "$pid" > "$pid_term_file"
    wait_for_file "$port_term"
    pocket_ic_run "$workload_bin" "$workload_pid_file" </dev/null >/dev/null 2>&1
) &
runner_pid=$!
wait_for_file "$port_term"
wait_for_file "$pid_term_file"
wait_for_file "$workload_pid_file"
kill -TERM "$runner_pid"
set +e
wait "$runner_pid"
term_rc=$?
set -e
[[ "$term_rc" -ne 0 ]] || { echo "signal case: expected non-zero exit" >&2; exit 1; }
pid_term=$(cat "$pid_term_file")
workload_pid=$(cat "$workload_pid_file")
assert_dead "signal case server" "$pid_term"
assert_dead "signal case workload" "$workload_pid"

# 3b. SIGINT (Ctrl-C) stops a Python workload even though non-interactive background jobs
# inherit SIG_IGN for SIGINT, and still cleans up the detached server.
port_int="$work/int.port"
pid_int_file="$work/int.pid"
py_workload_pid_file="$work/py-workload.pid"
int_runner="$work/int-runner.sh"
cat > "$int_runner" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
export POCKET_IC_BIN="$1"
port_int="$2"
pid_int_file="$3"
py_workload_pid_file="$4"
source scripts/pocket-ic-cleanup.sh
pocket_ic_cleanup_enable
pid=$(python3 - "$POCKET_IC_BIN" "$port_int" <<'PY'
import subprocess, sys
proc = subprocess.Popen(
    [sys.argv[1], "--port-file", sys.argv[2]],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
print(proc.pid)
PY
)
printf '%s\n' "$pid" > "$pid_int_file"
i=0
while [[ ! -s "$port_int" && "$i" -lt 50 ]]; do
    sleep 0.05
    i=$((i + 1))
done
pocket_ic_run python3 -c '
import os, signal, sys, time
assert signal.getsignal(signal.SIGINT) == signal.SIG_IGN, "expected background child to inherit SIG_IGN for SIGINT"
with open(sys.argv[1], "w") as f:
    f.write(f"{os.getpid()}\n")
    f.flush()
time.sleep(30)
' "$py_workload_pid_file"
EOF
chmod 0755 "$int_runner"
int_rc=$(python3 - "$int_runner" "$fake_bin" "$port_int" "$pid_int_file" "$py_workload_pid_file" <<'PY'
import os, signal, subprocess, sys, time

def restore_sigint():
    signal.signal(signal.SIGINT, signal.SIG_DFL)

proc = subprocess.Popen(
    [sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]],
    preexec_fn=restore_sigint,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
)
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    if os.path.exists(sys.argv[5]) and os.path.getsize(sys.argv[5]) > 0:
        break
    if proc.poll() is not None:
        err = proc.stderr.read().decode("utf-8", "replace")
        sys.stderr.write(f"SIGINT case: runner exited early ({proc.returncode}): {err}\n")
        sys.exit(1)
    time.sleep(0.05)
else:
    proc.kill()
    sys.stderr.write("timed out waiting for python workload\n")
    sys.exit(1)

proc.send_signal(signal.SIGINT)
try:
    rc = proc.wait(timeout=10.0)
except subprocess.TimeoutExpired:
    proc.kill()
    sys.stderr.write("SIGINT case: runner hung instead of stopping python workload\n")
    sys.exit(1)
print(rc)
PY
)
[[ "$int_rc" -eq 130 ]] || { echo "SIGINT case: expected exit 130, got $int_rc" >&2; exit 1; }
pid_int=$(cat "$pid_int_file")
py_workload_pid=$(cat "$py_workload_pid_file")
assert_dead "SIGINT case server" "$pid_int"
assert_dead "SIGINT case python workload" "$py_workload_pid"
[[ ! -e "$port_int" ]] || { echo "SIGINT case: port file left behind" >&2; exit 1; }

# 3c. A workload ignoring both SIGINT and SIGTERM is SIGKILLed after the bounded wait,
# and cleanup still terminates the detached server.
port_stuck="$work/stuck.port"
pid_stuck_file="$work/stuck.pid"
stuck_workload_pid_file="$work/stuck-workload.pid"
stuck_workload_bin="$work/stuck-workload.sh"
cat > "$stuck_workload_bin" <<'EOF'
#!/usr/bin/env bash
trap '' TERM INT
printf '%s\n' "$$" > "$1"
while true; do
    sleep 1 &
    wait $! || true
done
EOF
chmod 0755 "$stuck_workload_bin"
(
    unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
    export POCKET_IC_BIN="$fake_bin"
    export TEEVM_POCKET_IC_CHILD_STOP_TIMEOUT_DECIS=5
    source scripts/pocket-ic-cleanup.sh
    pocket_ic_cleanup_enable
    pid=$(spawn_detached "$POCKET_IC_BIN" --port-file "$port_stuck")
    printf '%s\n' "$pid" > "$pid_stuck_file"
    wait_for_file "$port_stuck"
    pocket_ic_run "$stuck_workload_bin" "$stuck_workload_pid_file" </dev/null >/dev/null 2>&1
) &
stuck_runner_pid=$!
wait_for_file "$port_stuck"
wait_for_file "$pid_stuck_file"
wait_for_file "$stuck_workload_pid_file"
kill -TERM "$stuck_runner_pid"
set +e
wait "$stuck_runner_pid"
stuck_rc=$?
set -e
[[ "$stuck_rc" -eq 143 ]] || { echo "stuck workload case: expected exit 143, got $stuck_rc" >&2; exit 1; }
pid_stuck=$(cat "$pid_stuck_file")
stuck_workload_pid=$(cat "$stuck_workload_pid_file")
assert_dead "stuck workload case server" "$pid_stuck"
assert_dead "stuck workload case workload" "$stuck_workload_pid"
[[ ! -e "$port_stuck" ]] || { echo "stuck workload case: port file left behind" >&2; exit 1; }

# 4. SIGTERM-ignoring server + child in same process group gets SIGKILLed and port file removed.
port_stubborn="$work/stubborn.port"
pid_stubborn_file="$work/stubborn.pid"
child_stubborn_file="$work/stubborn.child.pid"
(
    unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
    export POCKET_IC_BIN="$stubborn_bin"
    export TEEVM_POCKET_IC_STOP_TIMEOUT_DECIS=5
    source scripts/pocket-ic-cleanup.sh
    pocket_ic_cleanup_enable
    pid=$(spawn_detached "$POCKET_IC_BIN" --port-file "$port_stubborn" --child-pid-file "$child_stubborn_file")
    printf '%s\n' "$pid" > "$pid_stubborn_file"
    wait_for_file "$port_stubborn"
    wait_for_file "$child_stubborn_file"
)
pid_stubborn=$(cat "$pid_stubborn_file")
child_stubborn=$(cat "$child_stubborn_file")
assert_dead "stubborn parent" "$pid_stubborn"
assert_dead "stubborn child" "$child_stubborn"
[[ ! -e "$port_stubborn" ]] || { echo "stubborn case: port file left behind" >&2; exit 1; }

# 5. Nested invocation (like scripts/test.sh -> scripts/test-wasi.sh) keeps outer cleanup working.
port_nested="$work/nested.port"
pid_nested_file="$work/nested.pid"
(
    unset TEEVM_POCKET_IC_PID_FILE TEEVM_POCKET_IC_REAL_BIN
    export POCKET_IC_BIN="$fake_bin"
    source scripts/pocket-ic-cleanup.sh
    pocket_ic_cleanup_enable
    bash -c '
        set -euo pipefail
        source scripts/pocket-ic-cleanup.sh
        pocket_ic_cleanup_enable
        python3 - "$POCKET_IC_BIN" "$1" "$2" <<'\''PY'\''
import subprocess, sys
proc = subprocess.Popen(
    [sys.argv[1], "--port-file", sys.argv[2]],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
with open(sys.argv[3], "w") as f:
    f.write(f"{proc.pid}\n")
PY
    ' _ "$port_nested" "$pid_nested_file"
    wait_for_file "$port_nested"
    # Outer script is still running, so the server spawned by the nested script stays alive until outer exits.
    pid_nested=$(cat "$pid_nested_file")
    kill -0 "$pid_nested" 2>/dev/null || { echo "nested case: server died before outer exited" >&2; exit 1; }
)
pid_nested=$(cat "$pid_nested_file")
assert_dead "nested case" "$pid_nested"

# 6. Unrelated pocket-ic process was never touched.
kill -0 "$unrelated_pid" 2>/dev/null || { echo "isolation case: unrelated pocket-ic was killed" >&2; exit 1; }
kill -TERM "$unrelated_pid" 2>/dev/null || true
wait "$unrelated_pid" 2>/dev/null || true
unrelated_pid=""

echo "pocket-ic cleanup ok"
