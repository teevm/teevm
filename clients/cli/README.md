# teevm-cli

`teevm-cli` is a WASI 0.3 command component. Wasmtime runs it. The CLI owns argv and stdio. It uses the same `teevm-core` sealing and verification as the other clients, and the same IC HTTP transport as `clients/wasi-p3`.

A printed network result has already passed the matching offline check against the build-time pinned attestation key.

## Build

```bash
cargo build --release --locked -p teevm-cli --target wasm32-wasip3
```

The component is `target/wasm32-wasip3/release/teevm_cli.wasm`.

## Install

Install [just](https://github.com/casey/just) and Wasmtime 46 or later. From the repository root:

```bash
just install
```

That builds the release component, writes it to `$PREFIX/share/teevm/teevm_cli.wasm`, and installs the `teevm` wrapper plus a `tvm` symlink in `$PREFIX/bin`. `PREFIX` defaults to `$HOME/.local`. Override it with `just install /tmp/prefix` or `PREFIX=/tmp/prefix just install`.

Put `$PREFIX/bin` on `PATH`. Wasmtime 46 or later must also be on `PATH`.

```bash
teevm --help
tvm --help
```

The wrapper runs Wasmtime with HTTP enabled and preopens `.`. It also preopens the icp identity directory. `ICP_HOME` selects `$ICP_HOME/identity`. Otherwise the wrapper uses `~/.local/share/icp-cli/identity` on Linux, or `~/Library/Application Support/org.dfinity.icp-cli/identity` when that directory exists. It adds another `--dir` for an absolute `--wasm`, `--input`, `--root-key`, `--identity`, `--out`, `--pubkey`, `--key`, or `--previous-wasm` path, and for a relative path that walks above the current directory. For `keygen`, the wrapper sets `umask 077` before launching Wasmtime so the key file is created with mode `0600`.

## Run

To invoke the component with Wasmtime directly, enable HTTP, pass `HOME` and `ICP_HOME`, and preopen the identity directory.

```bash
wasmtime run -S http=y --env HOME --env ICP_HOME --dir . --dir "$HOME/.local/share/icp-cli/identity" \
  target/wasm32-wasip3/release/teevm_cli.wasm -- --help
```

WASI 0.3 `wasi:filesystem` does not expose a POSIX file mode parameter on `open-at`. When invoking `keygen` through `wasmtime run` directly instead of the `teevm` wrapper, set `umask 077` in the host shell so the key file is created with mode `0600`. Both the wrapper and direct Wasmtime invocations refuse to overwrite existing files, symlinks, and dangling symlinks via `symlink_metadata` and atomic `create_new` (`O_CREAT | O_EXCL`). On native Unix targets (used by `cargo test`), `OpenOptionsExt::mode(0o600)` sets `0600` directly at `open` time.

Network commands talk to mainnet. `--identity` is an icp identity name, a PEM path, or an identity directory. Omit it to use the active icp identity. The default identity on a fresh icp install is anonymous. Paid commands need a non-anonymous identity.

`--identity` accepts PKCS#8 PEM for secp256k1 and Ed25519. `icp identity new` writes secp256k1. Password-protected identities need `--identity-password-file`, or the wrapper can export a temporary PEM with `icp identity export`. Keyring identities have no PEM on disk. The wrapper exports those through `icp` when `icp` is on `PATH`.

## Commands

```bash
teevm --identity alice prices

teevm --identity alice ledger-balance

teevm --identity alice deploy --wasm guest.wasm

teevm --identity alice prepare --vk <hex> --nonce <hex>

teevm --identity alice run --vk <hex> --input input.bin

teevm verify public-keys --vk <hex> --signing-nonce <hex> \
  --attestation <hex> --key fn-dsa-1024-v0-4-0:<hex>

teevm keygen --out dev.json

teevm vk --pubkey dev.json
teevm vk --wasm guest.wasm

teevm sign-deploy --wasm guest.wasm
teevm sign-deploy --wasm guest.wasm --key dev.json --version 1
teevm sign-deploy --wasm guest-v2.wasm --key dev.json --version 2 --previous-wasm guest.wasm
```

`run` reads stdin when `--input` is omitted. It draws a prepare nonce unless `--nonce` is set. `--signing-nonce` defaults to 32 zero bytes. `--scheme` defaults to `falcon`, which is `fn-dsa-1024-v0-4-0`. It seals the input, runs the guest, and prints stdout, signatures, public keys, and the attestation only after verification against the build-time pinned attestation key. `--expected-stdout` is optional. ECDSA requires it. When the flag is set, stdout must equal those bytes.

`prepare` still requires `--nonce`. `public-key --vk` fetches and verifies scheme keys against the build-time pinned key. `verify public-keys` and `verify run` repeat those checks offline against the build-time pinned key (defaulting to the mainnet canister id when `--canister-id` is omitted).

`keygen`, `vk`, and `sign-deploy` run completely offline without touching the icp identity or network:

- `keygen --out <FILE>` generates a Falcon-1024 (`Fn_Dsa_1024_V0_4_0`) developer key pair, writes JSON (`scheme`, `public_key`, `secret_key`, `vk`) atomically without overwriting existing files or symlinks, and prints `vk <hex>`.
- `vk --pubkey <FILE>` reads a developer-key JSON file or raw hex Falcon-1024 public key file and prints its lowercase hex VK (`BLAKE3(scheme_id || pk)`). `vk --wasm <FILE>` reads a raw or gzip-compressed Wasm module, verifies the `\0asm` header and 10 MiB decompressed limit, and prints `BLAKE3(decompressed wasm)`.
- `sign-deploy --wasm <FILE> [--key <FILE> --version <N> [--previous-wasm <FILE> | --previous-hash <HEX>]] [--out <FILE>] [--allow-oversized]` writes a Candid-encoded `DeployRequest` (default `<wasm>.deploy.bin`) compatible with `icp canister call <canister> deploy --args-file <FILE> --args-format bin`. It gzip-compresses the wire payload only when strictly smaller than the decompressed module, verifies generated Falcon-1024 signatures before writing, enforces the 10 MiB decompressed Wasm limit, and enforces the 2 MiB ICP ingress limit unless `--allow-oversized` is set.

`teevm --help <command>` prints the flags for one command.

PocketIC tests and custom or hedge deployments build a separate CLI with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`. That build bakes the verified attestation key into the binary and adds `--url`, `--canister-id`, `--ledger-id`, and `--root-key`.
