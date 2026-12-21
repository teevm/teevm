#!/usr/bin/env bash
# Tracks every `pocket-ic` server launched during a test script via a thin POCKET_IC_BIN
# wrapper and shuts those servers down on EXIT/INT/TERM. PocketIC's Rust client detaches
# each server into its own process group (`process_group(0)`), drops the Child handle, and
# relies on a 60s idle TTL, which otherwise leaves servers running after tests finish or fail.

_pocket_ic_abs_path() {
    local bin="$1"
    case "$bin" in
        /*) printf '%s\n' "$bin" ;;
        */*) printf '%s/%s\n' "$(cd "$(dirname "$bin")" && pwd)" "$(basename "$bin")" ;;
        *) command -v "$bin" ;;
    esac
}

_pocket_ic_resolve_real_bin() {
    local repo_root="$1"
    if [[ -n "${POCKET_IC_BIN:-}" ]]; then
        _pocket_ic_abs_path "$POCKET_IC_BIN"
        return 0
    fi

    local version
    version=$(sed -n 's/^pub const LATEST_SERVER_VERSION: &str = "\([^"]*\)";$/\1/p' \
        "$repo_root/third_party/pocket-ic/src/lib.rs" | head -n 1)
    : "${version:=16.1.0}"

    local tmp_base="${TMPDIR:-/tmp}"
    tmp_base="${tmp_base%/}"
    : "${tmp_base:=/}"

    local bin_dir="${tmp_base}/pocket-ic-server-${version}"
    local bin_path="${bin_dir}/pocket-ic"
    if [[ -x "$bin_path" ]] && "$bin_path" --version >/dev/null 2>&1; then
        printf '%s\n' "$bin_path"
        return 0
    fi

    local arch os
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64) arch=x86_64 os=linux ;;
        Linux-aarch64 | Linux-arm64) arch=arm64 os=linux ;;
        Darwin-x86_64) arch=x86_64 os=darwin ;;
        Darwin-arm64) arch=arm64 os=darwin ;;
        *)
            echo "unsupported platform for PocketIC server download: $(uname -s)-$(uname -m); set POCKET_IC_BIN" >&2
            return 1
            ;;
    esac

    mkdir -p "$bin_dir"
    local tmp_dir archive tmp_bin
    tmp_dir=$(mktemp -d "${bin_dir}/.download.XXXXXX")
    archive="${tmp_dir}/pocket-ic.gz"
    tmp_bin="${tmp_dir}/pocket-ic"
    if ! curl -fsSL "https://github.com/dfinity/pocketic/releases/download/${version}/pocket-ic-${arch}-${os}.gz" -o "$archive" \
        || ! gzip -dc "$archive" > "$tmp_bin" \
        || ! chmod 0755 "$tmp_bin" \
        || ! "$tmp_bin" --version >/dev/null 2>&1; then
        rm -rf "$tmp_dir"
        echo "failed to download PocketIC server ${version}" >&2
        return 1
    fi
    mv -f "$tmp_bin" "$bin_path"
    rm -rf "$tmp_dir"
    printf '%s\n' "$bin_path"
}

_pocket_ic_is_process_alive() {
    local pid="$1"
    kill -0 "$pid" 2>/dev/null || return 1
    local state
    state=$(ps -p "$pid" -o state= 2>/dev/null | tr -d '[:space:]' || true)
    case "$state" in
        ""|Z*) return 1 ;;
    esac
    return 0
}

_pocket_ic_is_tracked_pid() {
    local pid="$1"
    local port_file="$2"
    _pocket_ic_is_process_alive "$pid" || return 1
    local args
    args=$(ps -ww -p "$pid" -o args= 2>/dev/null || true)
    [[ -n "$args" ]] || return 1
    if [[ -n "$port_file" ]]; then
        case "$args" in
            *"--port-file"*"$port_file"*) return 0 ;;
            *) return 1 ;;
        esac
    fi
    case "$args" in
        *"${TEEVM_POCKET_IC_REAL_BIN:-}"*|*"${TEEVM_POCKET_IC_WRAPPER:-}"*) return 0 ;;
        *) return 1 ;;
    esac
}

pocket_ic_cleanup_init() {
    if [[ -n "${TEEVM_POCKET_IC_PID_FILE:-}" && -f "${TEEVM_POCKET_IC_PID_FILE}" ]]; then
        TEEVM_POCKET_IC_CLEANUP_OWNED=0
        return 0
    fi

    local repo_root
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

    local real_bin
    real_bin=$(_pocket_ic_resolve_real_bin "$repo_root")

    local tmp_base="${TMPDIR:-/tmp}"
    tmp_base="${tmp_base%/}"
    : "${tmp_base:=/}"

    local run_dir
    run_dir=$(mktemp -d "${tmp_base}/teevm-pocket-ic.XXXXXX")
    local pid_file="${run_dir}/pids"
    local wrapper="${run_dir}/pocket-ic"
    : > "$pid_file"

    local q_real_bin q_pid_file
    printf -v q_real_bin '%q' "$real_bin"
    printf -v q_pid_file '%q' "$pid_file"

    cat > "$wrapper" <<EOF
#!/usr/bin/env bash
set -euo pipefail
real_bin=${q_real_bin}
pid_file=${q_pid_file}
if [[ "\${1:-}" != "--version" ]]; then
    port_file=""
    prev=""
    for arg in "\$@"; do
        if [[ "\$prev" == "--port-file" ]]; then
            port_file="\$arg"
            break
        fi
        case "\$arg" in
            --port-file=*)
                port_file="\${arg#--port-file=}"
                break
                ;;
        esac
        prev="\$arg"
    done
    printf '%s\t%s\n' "\$\$" "\$port_file" >> "\$pid_file"
fi
exec "\$real_bin" "\$@"
EOF
    chmod 0755 "$wrapper"

    TEEVM_POCKET_IC_CLEANUP_OWNED=1
    TEEVM_POCKET_IC_RUN_DIR="$run_dir"
    TEEVM_POCKET_IC_WRAPPER="$wrapper"
    export TEEVM_POCKET_IC_REAL_BIN="$real_bin"
    export TEEVM_POCKET_IC_PID_FILE="$pid_file"
    export POCKET_IC_BIN="$wrapper"
}

pocket_ic_cleanup() {
    local status=$?
    if [[ "${TEEVM_POCKET_IC_CLEANUP_OWNED:-0}" -ne 1 ]]; then
        return "$status"
    fi
    TEEVM_POCKET_IC_CLEANUP_OWNED=0

    local pid_file="${TEEVM_POCKET_IC_PID_FILE:-}"
    local live_pids=()
    local live_ports=()

    if [[ -n "$pid_file" && -f "$pid_file" ]]; then
        local pid port_file
        while IFS=$'\t' read -r pid port_file; do
            [[ -n "$pid" ]] || continue
            if _pocket_ic_is_tracked_pid "$pid" "$port_file"; then
                kill -TERM "$pid" 2>/dev/null || true
                live_pids+=("$pid")
                live_ports+=("$port_file")
            fi
        done < "$pid_file"
    fi

    if [[ "${#live_pids[@]}" -gt 0 ]]; then
        local deadline="${TEEVM_POCKET_IC_STOP_TIMEOUT_DECIS:-50}"
        local tick=0
        while [[ "$tick" -lt "$deadline" ]]; do
            local any_alive=0
            local i=0
            while [[ "$i" -lt "${#live_pids[@]}" ]]; do
                if _pocket_ic_is_tracked_pid "${live_pids[$i]}" "${live_ports[$i]}"; then
                    any_alive=1
                    break
                fi
                i=$((i + 1))
            done
            [[ "$any_alive" -eq 0 ]] && break
            sleep 0.1
            tick=$((tick + 1))
        done

        local i=0
        while [[ "$i" -lt "${#live_pids[@]}" ]]; do
            local pid="${live_pids[$i]}"
            local port_file="${live_ports[$i]}"
            if _pocket_ic_is_tracked_pid "$pid" "$port_file"; then
                local pgid
                pgid=$(ps -p "$pid" -o pgid= 2>/dev/null | tr -d '[:space:]' || true)
                if [[ "$pgid" == "$pid" ]]; then
                    kill -KILL -- "-$pid" 2>/dev/null || true
                fi
                kill -KILL "$pid" 2>/dev/null || true
                if [[ -n "$port_file" ]]; then
                    rm -f "$port_file" 2>/dev/null || true
                fi
            fi
            i=$((i + 1))
        done
    fi

    if [[ -n "${TEEVM_POCKET_IC_RUN_DIR:-}" ]]; then
        rm -rf "$TEEVM_POCKET_IC_RUN_DIR" 2>/dev/null || true
    fi
    return "$status"
}

_pocket_ic_on_signal() {
    local code="$1"
    trap '' INT TERM
    local child="${TEEVM_POCKET_IC_ACTIVE_CHILD:-}"
    if [[ -n "$child" ]]; then
        TEEVM_POCKET_IC_ACTIVE_CHILD=""
        # Background jobs in non-interactive Bash inherit SIG_IGN for SIGINT (which
        # Python preserves), so always send SIGTERM and escalate to SIGKILL after a
        # bounded wait instead of blocking indefinitely in wait.
        kill -TERM "$child" 2>/dev/null || true
        local deadline="${TEEVM_POCKET_IC_CHILD_STOP_TIMEOUT_DECIS:-50}"
        local tick=0
        while [[ "$tick" -lt "$deadline" ]] && _pocket_ic_is_process_alive "$child"; do
            sleep 0.1
            tick=$((tick + 1))
        done
        if _pocket_ic_is_process_alive "$child"; then
            kill -KILL "$child" 2>/dev/null || true
            tick=0
            while [[ "$tick" -lt 20 ]] && _pocket_ic_is_process_alive "$child"; do
                sleep 0.05
                tick=$((tick + 1))
            done
        fi
        if ! _pocket_ic_is_process_alive "$child"; then
            wait "$child" 2>/dev/null || true
        fi
    fi
    exit "$code"
}

pocket_ic_run() {
    "$@" &
    TEEVM_POCKET_IC_ACTIVE_CHILD=$!
    local status=0
    wait "$TEEVM_POCKET_IC_ACTIVE_CHILD" || status=$?
    TEEVM_POCKET_IC_ACTIVE_CHILD=""
    return "$status"
}

pocket_ic_cleanup_enable() {
    pocket_ic_cleanup_init
    if [[ "${TEEVM_POCKET_IC_CLEANUP_OWNED:-0}" -eq 1 ]]; then
        trap pocket_ic_cleanup EXIT
    fi
    trap '_pocket_ic_on_signal 130' INT
    trap '_pocket_ic_on_signal 143' TERM
}
