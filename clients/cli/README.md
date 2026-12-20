# teevm-cli

`teevm-cli` is a WASI 0.3 command component. Wasmtime runs it. The CLI owns argv and stdio. It uses the same `teevm-core` sealing and verification as the other clients, and the same IC HTTP transport as `clients/wasi-p3`.

A printed network result has already passed the matching offline check.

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

The wrapper runs Wasmtime with HTTP enabled and preopens `.`. It also preopens the icp identity directory. `ICP_HOME` selects `$ICP_HOME/identity`. Otherwise the wrapper uses `~/.local/share/icp-cli/identity` on Linux, or `~/Library/Application Support/org.dfinity.icp-cli/identity` when that directory exists. It adds another `--dir` for an absolute `--wasm`, `--input`, `--root-key`, or `--identity` path, and for a relative path that walks above the current directory.

## Run

To invoke the component with Wasmtime directly, enable HTTP, pass `HOME` and `ICP_HOME`, and preopen the identity directory.

```bash
wasmtime run -S http=y --env HOME --env ICP_HOME --dir . --dir "$HOME/.local/share/icp-cli/identity" \
  target/wasm32-wasip3/release/teevm_cli.wasm -- --help
```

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
```

`run` reads stdin when `--input` is omitted. It draws a prepare nonce unless `--nonce` is set. `--signing-nonce` defaults to 32 zero bytes. `--scheme` defaults to `falcon`, which is `fn-dsa-1024-v0-4-0`. It seals the input, runs the guest, and prints stdout, signatures, public keys, and the attestation only after verification against the pinned attestation key. `--expected-stdout` is optional. ECDSA requires it. When the flag is set, stdout must equal those bytes. Pass `--attestation-key <hex-or-path>` (repeatable) to override or rotate the pinned key.

`prepare` still requires `--nonce`. `public-key --vk` fetches and verifies scheme keys against the pinned key. `verify public-keys` and `verify run` repeat those checks offline (defaulting to the pinned mainnet key and canister id when omitted). Offline `verify attestation-key` still takes `--canister-id` and `--root-key` because those are check inputs.

`teevm --help <command>` prints the flags for one command.

PocketIC tests build a second CLI with `--features test-overrides`. That build adds `--url`, `--canister-id`, `--ledger-id`, and `--root-key`, and requires `--attestation-key` pinned from test setup.
