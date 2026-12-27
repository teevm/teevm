#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

just_version=1.43.0
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        just_target=x86_64-unknown-linux-musl
        just_sha256=a1bc93654f31669fd964ea3011a5e5e9676b9b6f8adcd762606e5140632ea72d
        ;;
    Linux-aarch64 | Linux-arm64)
        just_target=aarch64-unknown-linux-musl
        just_sha256=4fcd8310081c32742eb984b1fdd0eee2e5d4d0f1be9629318012d42606ec9b3e
        ;;
    Darwin-x86_64)
        just_target=x86_64-apple-darwin
        just_sha256=687f66a6bd4d7d946ef5ff1e3efebb3d39dadad151a8c6b1de884cc93adc06a5
        ;;
    Darwin-arm64)
        just_target=aarch64-apple-darwin
        just_sha256=bb0d35f6ca04709b798a19217693c16f4086170c580cc3b5c2531ad2794d2e32
        ;;
    *) just_target="" ;;
esac

if ! command -v just >/dev/null 2>&1; then
    [[ -n "$just_target" ]] || { echo "no pinned just for this platform; install just" >&2; exit 1; }
    tools="target/tools/just-$just_version-$just_target"
    if [[ ! -x "$tools/just" ]]; then
        archive=$(mktemp "${TMPDIR:-/tmp}/teevm-just.XXXXXX")
        curl -fsSL "https://github.com/casey/just/releases/download/${just_version}/just-${just_version}-${just_target}.tar.gz" -o "$archive"
        if command -v sha256sum >/dev/null; then
            echo "$just_sha256  $archive" | sha256sum -c --quiet -
        else
            echo "$just_sha256  $archive" | shasum -a 256 -c --quiet -
        fi
        mkdir -p "$tools"
        tar -xzf "$archive" -C "$tools" just
        rm -f "$archive"
    fi
    export PATH="$PWD/$tools:$PATH"
fi

wasmtime_shim=
prefix=
prefix_env=
work=
other=
offline_dir=
cleanup() {
    rm -rf ${prefix:+"$prefix"} ${prefix_env:+"$prefix_env"} ${work:+"$work"} ${other:+"$other"} ${wasmtime_shim:+"$wasmtime_shim"} ${offline_dir:+"$offline_dir"}
}
trap cleanup EXIT

if [[ -n "${TEEVM_WASMTIME:-}" ]]; then
    wasmtime_src=$TEEVM_WASMTIME
    case "$wasmtime_src" in
        */*) ;;
        *) wasmtime_src=$(command -v "$wasmtime_src") || { echo "TEEVM_WASMTIME is not executable: $TEEVM_WASMTIME" >&2; exit 1; } ;;
    esac
    [[ -x "$wasmtime_src" ]] || { echo "TEEVM_WASMTIME is not executable: $TEEVM_WASMTIME" >&2; exit 1; }
    wasmtime_src=$(cd "$(dirname "$wasmtime_src")" && pwd)/$(basename "$wasmtime_src")
    wasmtime_shim=$(mktemp -d "${TMPDIR:-/tmp}/teevm-wasmtime-shim.XXXXXX")
    ln -sf "$wasmtime_src" "$wasmtime_shim/wasmtime"
    export PATH="$wasmtime_shim:$PATH"
fi
command -v wasmtime >/dev/null 2>&1 || { echo "wasmtime is required on PATH" >&2; exit 1; }
command -v just >/dev/null 2>&1 || { echo "just is required on PATH" >&2; exit 1; }

home_teevm="${HOME}/.local/bin/teevm"
home_tvm="${HOME}/.local/bin/tvm"
home_wasm="${HOME}/.local/share/teevm/teevm_cli.wasm"
home_teevm_existed=0
home_tvm_existed=0
home_wasm_existed=0
[[ -e "$home_teevm" || -L "$home_teevm" ]] && home_teevm_existed=1
[[ -e "$home_tvm" || -L "$home_tvm" ]] && home_tvm_existed=1
[[ -e "$home_wasm" ]] && home_wasm_existed=1

prefix=$(mktemp -d "${TMPDIR:-/tmp}/teevm-install.XXXXXX")
prefix_env=$(mktemp -d "${TMPDIR:-/tmp}/teevm-install-env.XXXXXX")
work=$(mktemp -d "${TMPDIR:-/tmp}/teevm-install-cwd.XXXXXX")
other=$(mktemp -d "${TMPDIR:-/tmp}/teevm-install-other.XXXXXX")

just install "$prefix"
PREFIX="$prefix_env" just install

[[ -L "$prefix/bin/tvm" ]] || { echo "tvm is not a symlink" >&2; exit 1; }
[[ "$(readlink "$prefix/bin/tvm")" == "teevm" ]] || { echo "tvm does not point at teevm" >&2; exit 1; }
[[ -x "$prefix/bin/teevm" ]] || { echo "teevm is not executable" >&2; exit 1; }
[[ -f "$prefix/share/teevm/teevm_cli.wasm" ]] || { echo "installed wasm is missing" >&2; exit 1; }
[[ -x "$prefix_env/bin/teevm" ]] || { echo "PREFIX= install did not write teevm" >&2; exit 1; }
[[ -L "$prefix_env/bin/tvm" ]] || { echo "PREFIX= install did not write tvm" >&2; exit 1; }

if (( !home_teevm_existed )) && [[ -e "$home_teevm" || -L "$home_teevm" ]]; then
    echo "just install wrote $home_teevm" >&2
    exit 1
fi
if (( !home_tvm_existed )) && [[ -e "$home_tvm" || -L "$home_tvm" ]]; then
    echo "just install wrote $home_tvm" >&2
    exit 1
fi
if (( !home_wasm_existed )) && [[ -e "$home_wasm" ]]; then
    echo "just install wrote $home_wasm" >&2
    exit 1
fi

export PATH="$prefix/bin:$PATH"

help_out=$("$prefix/bin/teevm" --help)
printf '%s\n' "$help_out" | grep -q -- '--identity' || { echo "help missing --identity" >&2; exit 1; }
if printf '%s\n' "$help_out" | grep -q -- '--url'; then
    echo "production help still requires --url" >&2
    exit 1
fi
"$prefix/bin/tvm" --help >/dev/null
teevm --help >/dev/null
tvm --help >/dev/null

expected_version="teevm $(awk '/^\[package\]/{p=1;next} /^\[/{p=0} p && /^version[[:space:]]*=/{gsub(/^version[[:space:]]*=[[:space:]]*"|".*$/,"");print;exit}' clients/cli/Cargo.toml)"
[[ "$("$prefix/bin/teevm" --version)" == "$expected_version" ]] || { echo "unexpected teevm --version output" >&2; exit 1; }
[[ "$("$prefix/bin/tvm" --version)" == "$expected_version" ]] || { echo "unexpected tvm --version output" >&2; exit 1; }
[[ "$(teevm --version)" == "$expected_version" ]] || { echo "unexpected PATH teevm --version output" >&2; exit 1; }
[[ "$(tvm --version)" == "$expected_version" ]] || { echo "unexpected PATH tvm --version output" >&2; exit 1; }

iddir="${HOME}/.local/share/icp-cli/identity"
mkdir -p "$iddir"
wrapper_src="$prefix/bin/teevm"
if ! grep -q 'icp-cli/identity' "$wrapper_src"; then
    echo "wrapper does not mention the icp identity directory" >&2
    exit 1
fi

icp_home=$(mktemp -d "${TMPDIR:-/tmp}/teevm-icp-home.XXXXXX")
mkdir -p "$icp_home/identity/keys"
printf '%s\n' '{"v":1,"default":"alice"}' > "$icp_home/identity/identity_defaults.json"
printf '%s\n' '{"v":1,"identities":{"alice":{"kind":"pem","format":"plaintext","algorithm":"secp256k1","principal":"aaaaa-aa"},"anonymous":{"kind":"anonymous"}}}' > "$icp_home/identity/identity_list.json"
set +e
missing_out=$(ICP_HOME="$icp_home" "$prefix/bin/teevm" --identity missing prices 2>&1)
missing_status=$?
default_out=$(ICP_HOME="$icp_home" "$prefix/bin/teevm" prices 2>&1)
default_status=$?
set -e
rm -rf "$icp_home"
if [[ "$missing_status" -eq 0 || "$missing_out" != *"missing"* ]]; then
    echo "expected missing identity to fail before the network:" >&2
    echo "$missing_out" >&2
    exit 1
fi
if [[ "$default_status" -eq 0 || "$default_out" != *"alice"* ]]; then
    echo "expected the default icp identity name to be loaded:" >&2
    echo "$default_out" >&2
    exit 1
fi
if [[ "$missing_out" == *"ic0.app"* || "$default_out" == *"ic0.app"* ]]; then
    echo "identity test reached mainnet" >&2
    exit 1
fi

icp_empty=$(mktemp -d "${TMPDIR:-/tmp}/teevm-icp-empty.XXXXXX")
icp_anon=$(mktemp -d "${TMPDIR:-/tmp}/teevm-icp-anon.XXXXXX")
mkdir -p "$icp_anon/identity"
printf '%s\n' '{"v":1,"default":"anonymous"}' > "$icp_anon/identity/identity_defaults.json"
sample_tx="0x$(printf '%064d' 1)"
check_auth_guidance() {
    local empty_id_out empty_id_status anon_id_out anon_id_status
    set +e
    empty_id_out=$(ICP_HOME="$icp_empty" "$prefix/bin/teevm" "$@" 2>&1)
    empty_id_status=$?
    anon_id_out=$(ICP_HOME="$icp_anon" "$prefix/bin/teevm" "$@" 2>&1)
    anon_id_status=$?
    set -e
    if [[ "$empty_id_status" -eq 0 || "$empty_id_out" != *"icp identity new <name> --storage plaintext && icp identity default <name>"* || "$empty_id_out" == *"ic0.app"* ]]; then
        echo "expected missing identity guidance for '$*':" >&2
        echo "$empty_id_out" >&2
        exit 1
    fi
    if [[ "$anon_id_status" -eq 0 || "$anon_id_out" != *"icp identity new <name> --storage plaintext && icp identity default <name>"* || "$anon_id_out" == *"ic0.app"* ]]; then
        echo "expected anonymous identity guidance for '$*':" >&2
        echo "$anon_id_out" >&2
        exit 1
    fi
}
check_auth_guidance balance
check_auth_guidance deposit-address
check_auth_guidance claim "$sample_tx"
rm -rf "$icp_empty" "$icp_anon"

icp_offline=$(mktemp -d "${TMPDIR:-/tmp}/teevm-icp-offline.XXXXXX")
icp_bin=$(mktemp -d "${TMPDIR:-/tmp}/teevm-icp-bin.XXXXXX")
export_tmp=$(mktemp -d "${TMPDIR:-/tmp}/teevm-export-tmp.XXXXXX")
mkdir -p "$icp_offline/identity/keys"
printf '%s\n' '{"v":1,"default":"keyring-id"}' > "$icp_offline/identity/identity_defaults.json"
printf '%s\n' '{"v":1,"identities":{"keyring-id":{"kind":"keyring","algorithm":"secp256k1","principal":"aaaaa-aa"}}}' > "$icp_offline/identity/identity_list.json"
cat > "$icp_bin/icp" <<'EOF'
#!/bin/sh
echo "icp export should not have been called" >&2
exit 42
EOF
chmod +x "$icp_bin/icp"

PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" --help >/dev/null
PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" --version >/dev/null
set +e
offline_verify=$(PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" verify run --committed 00 --signature ed25519:00 --public-key ed25519:00 2>&1)
set -e
if [[ "$offline_verify" == *"icp export should not have been called"* ]]; then
    echo "offline verify triggered icp identity export:" >&2
    echo "$offline_verify" >&2
    exit 1
fi

offline_dir=$(mktemp -d "${TMPDIR:-/tmp}/teevm-offline-cmds.XXXXXX")
(
    umask 000
    PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" keygen --out "$offline_dir/dev.json" >"$offline_dir/keygen.out"
)
if [[ "$(uname -s)" == "Darwin" ]]; then
    key_mode=$(stat -f '%Lp' "$offline_dir/dev.json")
else
    key_mode=$(stat -c '%a' "$offline_dir/dev.json")
fi
if [[ "$key_mode" != "600" ]]; then
    echo "expected keygen output mode 600, got $key_mode" >&2
    exit 1
fi
if PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" keygen --out "$offline_dir/dev.json" 2>/dev/null; then
    echo "keygen overwrote existing file" >&2
    exit 1
fi
ln -s "$offline_dir/dev.json" "$offline_dir/sym-existing.json"
if PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" keygen --out "$offline_dir/sym-existing.json" 2>/dev/null; then
    echo "keygen followed symlink to existing file" >&2
    exit 1
fi
ln -s "$offline_dir/missing-target.json" "$offline_dir/sym-dangling.json"
if PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" keygen --out "$offline_dir/sym-dangling.json" 2>/dev/null; then
    echo "keygen followed dangling symlink" >&2
    exit 1
fi
if [[ -e "$offline_dir/missing-target.json" ]]; then
    echo "keygen created dangling symlink target" >&2
    exit 1
fi

vk_from_keygen=$(awk '/^vk / { print $2 }' "$offline_dir/keygen.out")
vk_from_pubkey=$(PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" vk --pubkey "$offline_dir/dev.json")
if [[ -z "$vk_from_keygen" || "$vk_from_keygen" != "$vk_from_pubkey" ]]; then
    echo "vk --pubkey ($vk_from_pubkey) did not match keygen ($vk_from_keygen)" >&2
    exit 1
fi
printf '\000asm\001\000\000\000' > "$offline_dir/min.wasm"
vk_from_wasm=$(PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" vk --wasm "$offline_dir/min.wasm")
if [[ "${#vk_from_wasm}" -ne 64 ]]; then
    echo "unexpected vk --wasm output: $vk_from_wasm" >&2
    exit 1
fi
if PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" check --wasm "$offline_dir/min.wasm" 2>/dev/null; then
    echo "teevm check accepted a module missing _start and memory" >&2
    exit 1
fi
# Minimal valid WASI command module: () -> () exported as _start, 1-page exported memory.
printf '\000asm\001\000\000\000\001\004\001\140\000\000\003\002\001\000\005\003\001\000\001\007\023\002\006memory\002\000\006_start\000\000\012\004\001\002\000\013' > "$offline_dir/valid.wasm"
check_out=$(PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" check --wasm "$offline_dir/valid.wasm")
printf '%s\n' "$check_out" | grep -qx 'ok' || { echo "teevm check missing ok: $check_out" >&2; exit 1; }
printf '%s\n' "$check_out" | grep -q '^vk [0-9a-f]\{64\}$' || { echo "teevm check missing vk: $check_out" >&2; exit 1; }
printf '%s\n' "$check_out" | grep -q '^initial-pages 1$' || { echo "teevm check missing initial-pages: $check_out" >&2; exit 1; }
PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" sign --wasm "$offline_dir/min.wasm" >"$offline_dir/sign-imm.out"
[[ -s "$offline_dir/min.wasm.deploy.bin" ]] || { echo "missing default sign output" >&2; exit 1; }
PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" sign --wasm "$offline_dir/min.wasm" --key "$offline_dir/dev.json" --version 1 --out "$offline_dir/updatable-v1.deploy.bin" >"$offline_dir/sign-v1.out"
[[ -s "$offline_dir/updatable-v1.deploy.bin" ]] || { echo "missing explicit sign output" >&2; exit 1; }
# Re-running sign updates an existing regular output atomically, while refusing symlinks and input files.
PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" sign --wasm "$offline_dir/min.wasm" >"$offline_dir/sign-imm-2.out"
if PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" sign --wasm "$offline_dir/min.wasm" --key "$offline_dir/dev.json" --version 1 --out "$offline_dir/dev.json" 2>/dev/null; then
    echo "sign overwrote --key input file" >&2
    exit 1
fi
ln -s "$offline_dir/min.wasm.deploy.bin" "$offline_dir/out-sym.deploy.bin"
if PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" "$prefix/bin/teevm" sign --wasm "$offline_dir/min.wasm" --out "$offline_dir/out-sym.deploy.bin" 2>/dev/null; then
    echo "sign wrote through symlink" >&2
    exit 1
fi
rm -rf "$offline_dir"

cat > "$icp_bin/icp" <<'EOF'
#!/bin/sh
cat <<'PEM'
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIMjE/+EsQZBcWJL1P3h+q7VFdimC7UNK38OvJb4RgdLD
-----END PRIVATE KEY-----
PEM
EOF
chmod +x "$icp_bin/icp"
set +e
empty_arg_out=$(TMPDIR="$export_tmp" PATH="$icp_bin:$PATH" ICP_HOME="$icp_offline" \
    "$prefix/bin/teevm" --identity keyring-id run --vk zz --expected-stdout "" </dev/null 2>&1)
empty_arg_status=$?
set -e
if [[ "$empty_arg_status" -eq 0 || "$empty_arg_out" != *"invalid hex"* || "$empty_arg_out" == *"ic0.app"* ]]; then
    echo "expected empty --expected-stdout to survive identity rewrite and fail on --vk zz:" >&2
    echo "$empty_arg_out" >&2
    exit 1
fi
if [[ -n "$(ls -A "$export_tmp")" ]]; then
    echo "exported identity temp file was left behind:" >&2
    ls -la "$export_tmp" >&2
    exit 1
fi
rm -rf "$icp_offline" "$icp_bin" "$export_tmp"

mkdir -p "$other/dir with spaces" "$work/sub"
printf 'short-pem' > "$other/id.pem"
printf 'short-pem' > "$other/dir with spaces/id.pem"
printf 'short-pem' > "$work/id.pem"

assert_read_identity_path() {
    local label=$1
    shift
    local out status
    set +e
    out=$("$@" 2>&1)
    status=$?
    set -e
    if [[ "$out" != *"identity file is not a valid PEM"* ]]; then
        echo "$label: expected the CLI to read the identity file, got status $status:" >&2
        echo "$out" >&2
        exit 1
    fi
    if [[ "$out" == *"No such file"* || "$out" == *"Operation not permitted"* || "$out" == *"ic0.app"* ]]; then
        echo "$label: WASI could not open the identity file locally:" >&2
        echo "$out" >&2
        exit 1
    fi
}

(
    cd "$work"
    assert_read_identity_path "absolute identity from another directory" \
        tvm --identity "$other/id.pem" prices
    assert_read_identity_path "identity path with spaces" \
        teevm --identity "$other/dir with spaces/id.pem" prices
)
(
    cd "$work/sub"
    assert_read_identity_path "relative parent identity" \
        teevm --identity ../id.pem prices
)

echo "install wrapper ok"
