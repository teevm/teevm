#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 <tag> [out-dir]" >&2
    exit 2
fi

tag=$1
caller_dir=$PWD
out_dir=${2:-dist}
case "$out_dir" in
    /*) ;;
    *) out_dir="${caller_dir}/${out_dir}" ;;
esac

cd "$(dirname "$0")/.."

if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
    echo "error: invalid release tag '$tag'; expected vX.Y.Z or vX.Y.Z-prerelease" >&2
    exit 1
fi

cli_version=$(awk '
    /^\[package\]/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^version[[:space:]]*=/ {
        gsub(/^version[[:space:]]*=[[:space:]]*"|".*$/, "")
        print
        exit
    }
' clients/cli/Cargo.toml)

if [[ -z "$cli_version" ]]; then
    echo "error: could not read version from clients/cli/Cargo.toml" >&2
    exit 1
fi
if [[ "$cli_version" != "${tag#v}" ]]; then
    echo "error: clients/cli/Cargo.toml version (${cli_version}) does not match tag (${tag})" >&2
    exit 1
fi

if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    source_epoch=$SOURCE_DATE_EPOCH
else
    source_epoch=$(git log -1 --format=%ct HEAD)
fi
if [[ ! "$source_epoch" =~ ^[0-9]+$ ]]; then
    echo "error: invalid source timestamp '$source_epoch'" >&2
    exit 1
fi

wasm_src="target/wasm32-wasip3/release/teevm_cli.wasm"
wrapper_src="clients/cli/teevm"
license_src="LICENSE"

[[ -s "$wasm_src" ]] || { echo "error: missing release wasm at $wasm_src" >&2; exit 1; }
[[ -f "$wrapper_src" ]] || { echo "error: missing wrapper at $wrapper_src" >&2; exit 1; }
[[ -s "$license_src" ]] || { echo "error: missing license at $license_src" >&2; exit 1; }

command -v wasmtime >/dev/null 2>&1 || { echo "error: wasmtime >= 46 is required on PATH" >&2; exit 1; }
wasmtime_ver_line=$(wasmtime --version)
wasmtime_major=$(printf '%s\n' "$wasmtime_ver_line" | sed -nE 's/.* ([0-9]+)\.[0-9]+\.[0-9]+.*/\1/p' | head -n 1)
if [[ -z "$wasmtime_major" || "$wasmtime_major" -lt 46 ]]; then
    echo "error: wasmtime >= 46 is required, got: $wasmtime_ver_line" >&2
    exit 1
fi

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

build_archive() {
    local work_stage=$1
    local dest_tarball=$2
    local pkg_dir="${work_stage}/${pkg_name}"

    mkdir -p "${pkg_dir}/bin" "${pkg_dir}/share/teevm"
    chmod 0755 "$pkg_dir" "${pkg_dir}/bin" "${pkg_dir}/share" "${pkg_dir}/share/teevm"
    install -m 0755 "$wrapper_src" "${pkg_dir}/bin/teevm"
    ln -s teevm "${pkg_dir}/bin/tvm"
    install -m 0644 "$wasm_src" "${pkg_dir}/share/teevm/teevm_cli.wasm"
    install -m 0644 "$license_src" "${pkg_dir}/LICENSE"

    if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
        LC_ALL=C TZ=UTC tar \
            --format=gnu \
            --sort=name \
            --mtime="@${source_epoch}" \
            --owner=0 \
            --group=0 \
            --numeric-owner \
            -cf - -C "$work_stage" "$pkg_name" | gzip -n > "$dest_tarball"
    else
        python3 - "$work_stage" "$pkg_name" "$source_epoch" "$dest_tarball" <<'PY'
import gzip
import os
import sys
import tarfile

stage_dir, pkg_name, epoch_s, out_path = sys.argv[1:5]
epoch = int(epoch_s)
root = os.path.join(stage_dir, pkg_name)
paths = [root]
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    filenames.sort()
    for d in dirnames:
        paths.append(os.path.join(dirpath, d))
    for f in filenames:
        paths.append(os.path.join(dirpath, f))

with open(out_path, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for path in sorted(paths):
                rel = os.path.relpath(path, stage_dir)
                info = tf.gettarinfo(path, arcname=rel)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = epoch
                if info.isfile():
                    with open(path, "rb") as fh:
                        tf.addfile(info, fh)
                else:
                    tf.addfile(info)
PY
    fi
}

stage_dir=
repro_dir=
smoke_dir=
cleanup() {
    rm -rf ${stage_dir:+"$stage_dir"} ${repro_dir:+"$repro_dir"} ${smoke_dir:+"$smoke_dir"}
}
trap cleanup EXIT

stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/teevm-release-stage.XXXXXX")
repro_dir=$(mktemp -d "${TMPDIR:-/tmp}/teevm-release-repro.XXXXXX")
pkg_name="teevm-cli-${tag}"

mkdir -p "$out_dir"
tarball="${out_dir}/${pkg_name}.tar.gz"
checksum="${tarball}.sha256"

build_archive "$stage_dir" "$tarball"
sleep 1
repro_tarball="${repro_dir}/${pkg_name}.tar.gz"
build_archive "${repro_dir}/stage" "$repro_tarball"

tarball_sha=$(hash_file "$tarball")
repro_sha=$(hash_file "$repro_tarball")
if [[ "$tarball_sha" != "$repro_sha" ]]; then
    echo "error: tarball is not reproducible (${tarball_sha} != ${repro_sha})" >&2
    exit 1
fi

(
    cd "$out_dir"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${pkg_name}.tar.gz" > "${pkg_name}.tar.gz.sha256"
        sha256sum -c --quiet "${pkg_name}.tar.gz.sha256"
    else
        shasum -a 256 "${pkg_name}.tar.gz" > "${pkg_name}.tar.gz.sha256"
        shasum -a 256 -c --quiet "${pkg_name}.tar.gz.sha256"
    fi
)

expected_files=$(printf '%s\n' \
    "${pkg_name}/LICENSE" \
    "${pkg_name}/bin/teevm" \
    "${pkg_name}/bin/tvm" \
    "${pkg_name}/share/teevm/teevm_cli.wasm")
actual_files=$(tar -tzf "$tarball" | grep -v '/$' | LC_ALL=C sort)
if [[ "$actual_files" != "$expected_files" ]]; then
    echo "error: unexpected tarball entries:" >&2
    printf '%s\n' "$actual_files" >&2
    exit 1
fi

smoke_dir=$(mktemp -d "${TMPDIR:-/tmp}/teevm-release-smoke.XXXXXX")
cellar_dir="${smoke_dir}/Cellar/teevm/${tag}"
prefix_bin="${smoke_dir}/prefix/bin"
mkdir -p "$cellar_dir" "$prefix_bin"

tar -xzf "$tarball" -C "$cellar_dir" --strip-components=1

[[ -f "${cellar_dir}/bin/teevm" && ! -L "${cellar_dir}/bin/teevm" ]] || { echo "error: bin/teevm is not a regular file" >&2; exit 1; }
[[ -x "${cellar_dir}/bin/teevm" ]] || { echo "error: bin/teevm is not executable" >&2; exit 1; }
if [[ "$(uname -s)" == "Darwin" ]]; then
    teevm_mode=$(stat -f '%Lp' "${cellar_dir}/bin/teevm")
else
    teevm_mode=$(stat -c '%a' "${cellar_dir}/bin/teevm")
fi
[[ "$teevm_mode" == "755" ]] || { echo "error: expected bin/teevm mode 755, got $teevm_mode" >&2; exit 1; }
[[ -L "${cellar_dir}/bin/tvm" ]] || { echo "error: bin/tvm is not a symlink" >&2; exit 1; }
[[ "$(readlink "${cellar_dir}/bin/tvm")" == "teevm" ]] || { echo "error: bin/tvm does not point to relative teevm" >&2; exit 1; }
[[ -s "${cellar_dir}/share/teevm/teevm_cli.wasm" ]] || { echo "error: share/teevm/teevm_cli.wasm is missing" >&2; exit 1; }
[[ -s "${cellar_dir}/LICENSE" ]] || { echo "error: LICENSE is missing" >&2; exit 1; }

ln -s "../../Cellar/teevm/${tag}/bin/teevm" "${prefix_bin}/teevm"
ln -s "../../Cellar/teevm/${tag}/bin/tvm" "${prefix_bin}/tvm"

expected_version="teevm ${cli_version}"
(
    cd "$smoke_dir"
    teevm_direct=$("${prefix_bin}/teevm" --version)
    tvm_direct=$("${prefix_bin}/tvm" --version)
    teevm_path=$(PATH="${prefix_bin}:${PATH}" teevm --version)
    tvm_path=$(PATH="${prefix_bin}:${PATH}" tvm --version)

    [[ "$teevm_direct" == "$expected_version" ]] || { echo "error: prefix/bin/teevm --version returned '$teevm_direct', expected '$expected_version'" >&2; exit 1; }
    [[ "$tvm_direct" == "$expected_version" ]] || { echo "error: prefix/bin/tvm --version returned '$tvm_direct', expected '$expected_version'" >&2; exit 1; }
    [[ "$teevm_path" == "$expected_version" ]] || { echo "error: PATH teevm --version returned '$teevm_path', expected '$expected_version'" >&2; exit 1; }
    [[ "$tvm_path" == "$expected_version" ]] || { echo "error: PATH tvm --version returned '$tvm_path', expected '$expected_version'" >&2; exit 1; }
)

echo "packaged ${tarball}"
cat "$checksum"
echo "reproducibility ok (epoch=${source_epoch}, sha256=${tarball_sha})"
echo "cellar smoke ok (${expected_version}, ${wasmtime_ver_line})"
