# teevm-cli

`teevm-cli` is a WASI 0.3 command component. Wasmtime runs it. The CLI owns argv and stdio. It uses the same [`teevm-core`](../rust/teevm-core/README.md) sealing and verification as the other clients, and the same IC HTTP transport as [`clients/wasi-p3`](../wasi-p3/README.md).

A printed network result has already passed the matching offline check against the build-time pinned mainnet Falcon-1024 attestation key.

## Trust assumptions

Confidentiality of private inputs and signing keys rests on running teeVM on the ICP confidential subnet, plus verifying canister attestations against the build-time pinned mainnet Falcon-1024 attestation key for `tacke-5iaaa-aaaay-aae4q-cai`. `prices` is an uncertified query. Canister controllers can upgrade the canister and read canister memory. See [`DESIGN.md`](../../DESIGN.md#trust-model) for the full trust model.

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

The wrapper runs Wasmtime with HTTP enabled and preopens `.`. It also preopens the `icp` identity directory. `ICP_HOME` selects `$ICP_HOME/identity`. Otherwise the wrapper uses `~/.local/share/icp-cli/identity` on Linux, or `~/Library/Application Support/org.dfinity.icp-cli/identity` when that directory exists. It adds another `--dir` for an absolute `--wasm`, `--input`, `--root-key`, `--identity`, `--identity-password-file`, `--out`, `--pubkey`, `--key`, or `--previous-wasm` path, and for a relative path that walks above the current directory. For `keygen`, the wrapper sets `umask 077` before launching Wasmtime so the key file is created with mode `0600`.

## Run

To invoke the component with Wasmtime directly, enable HTTP, pass `HOME` and `ICP_HOME`, and preopen the identity directory.

```bash
wasmtime run -S http=y --env HOME --env ICP_HOME --dir . --dir "$HOME/.local/share/icp-cli/identity" \
  target/wasm32-wasip3/release/teevm_cli.wasm -- --help
```

WASI 0.3 `wasi:filesystem` does not expose a POSIX file mode parameter on `open-at`. When invoking `keygen` through `wasmtime run` directly instead of the `teevm` wrapper, set `umask 077` in the host shell so the key file is created with mode `0600`. Both the wrapper and direct Wasmtime invocations refuse to overwrite existing files, symlinks, and dangling symlinks via `symlink_metadata` and atomic `create_new` (`O_CREAT | O_EXCL`). On native Unix targets (used by `cargo test`), `OpenOptionsExt::mode(0o600)` sets `0600` directly at `open` time.

Network commands talk to mainnet (`https://ic0.app`, teeVM canister `tacke-5iaaa-aaaay-aae4q-cai`, ledger canister `thdmq-qqaaa-aaaay-aae4a-cai`, remote signer canister `7rqb7-fqaaa-aaaay-aafsa-cai`). `--identity` is an `icp` identity name, a PEM path, or an identity directory. Omit it to use the active `icp` identity. The default identity on a fresh `icp` install is anonymous. Paid commands need a non-anonymous identity with a credit account on the ledger.

To open and fund a new account self-serve on mainnet before running paid CLI commands:

```bash
icp identity new alice --storage plaintext && icp identity default alice
teevm --identity alice deposit-address
# Send USDC or USDT on Ethereum mainnet to that address and wait for finality (~15 min).
# Minimum claim is $10; for deploy + run in one claim, leave $10 available after deploy (e.g. $11 for a small guest).
teevm --identity alice claim 0x<tx-hash>
teevm --identity alice balance
```

See [Mainnet onboarding](../../README.md#mainnet-onboarding) for the full flow.

`--identity` accepts PKCS#8 PEM for secp256k1 and Ed25519 (and SEC1 `EC PRIVATE KEY` PEM for secp256k1). `icp identity new` defaults to `--storage keyring`, which has no PEM on disk. To create and select a PEM-backed identity, run `icp identity new <name> --storage plaintext && icp identity default <name>`, or create a password-protected PEM with `icp identity new <name> --storage password && icp identity default <name>` and pass `--identity-password-file`. For an existing keyring identity, run `icp identity export <name>` or let the `teevm` wrapper export a temporary PEM when `icp` is on `PATH`. Commands that require a non-anonymous caller (`balance`, `deposit-address`, `claim`, `public-key`, `deploy`, `prepare`, `run`, `signer`, and `sign --remote-signer`) fail up front with setup instructions when no non-anonymous identity is configured.

## Immutable programs

`teevm deploy` reads a raw, gzipped, or xz-compressed WASI preview 1 module, deploys it as an immutable program, and prints `vk <hex>`. Pass `--gzip` or `--xz` to compress the wire payload while keeping the same VK (`BLAKE3` of the uncompressed Wasm).

`teevm run` seals private input from `--input` (or `stdin` when `--input` is omitted), runs the guest, and prints four fields only after verifying against the build-time pinned mainnet attestation key: `committed <hex>`, `signature <scheme-id> <hex>`, `public-key <scheme-id> <hex>`, and `attestation <hex>`. `--nonce` draws a fresh prepare nonce when omitted. `--signing-nonce` defaults to 32 zero bytes (64 hex zeros). `--scheme` defaults to `falcon`, which is `fn-dsa-1024-v0-4-0`, and accepts a comma-separated list of scheme ids or `all`. `--expected-stdout` is optional, except ECDSA requires a 32-byte non-zero hex digest. When `--expected-stdout` is set, stdout must equal those bytes.

```bash
teevm --identity alice deploy --wasm guest.wasm

teevm --identity alice run --vk <vk-hex> --input input.bin
```

To verify the returned run proof offline with no network call and no `--identity`:

1. Compute `<expected-vk-hex>` locally as the 32-byte `BLAKE3` hash of the uncompressed `guest.wasm` bytes (64 hex characters, without a `0x` prefix) rather than trusting an unverified VK from a prover.
2. Run `teevm verify public-keys` to check the Falcon-1024 attestation against the build-time pinned mainnet attestation key, expected VK, signing nonce, and mainnet canister id (default when `--canister-id` is omitted).
3. Run `teevm verify run` to check the stdout signature over `<committed-hex>` under the attested scheme public key.
4. Check that `<committed-hex>` equals your expected output bytes and any public inputs the guest writes to stdout. Private `stdin` is never revealed or included in the proof.

```bash
teevm verify public-keys \
  --vk <expected-vk-hex> \
  --signing-nonce 0000000000000000000000000000000000000000000000000000000000000000 \
  --attestation <attestation-hex> \
  --key fn-dsa-1024-v0-4-0:<public-key-hex>

teevm verify run \
  --committed <committed-hex> \
  --public-key fn-dsa-1024-v0-4-0:<public-key-hex> \
  --signature fn-dsa-1024-v0-4-0:<signature-hex>
```

Repeat `--key`, `--public-key`, and `--signature` for each scheme when multiple schemes were requested. Both `verify` commands print `ok` on success and exit non-zero on failure.

## Updatable programs

On `main`, `teevm deploy` deploys immutable modules only and does not build or submit developer-signed updatable deploys or updates.

To deploy, update, run, and verify an updatable program:

1. Deploy version 1 and any later version updates using [`teevm-client`](../rust/teevm-client/README.md) or [`teevm-core`](../rust/teevm-core/README.md) (`updatable_first` and `updatable_replace` with `deploy_built`, or `SignerClient::sign_program`), or build a Falcon-1024 signed `DeployRequest` with `teevm sign` (offline `--key` or `--remote-signer`, see below) and submit it via `icp canister call <canister> deploy --args-file <FILE> --args-format bin`. Record the 32-byte updatable VK, which equals `BLAKE3(scheme_id || developer_public_key)`.
2. Run the updatable program with `teevm run`:

```bash
teevm --identity alice run --vk <updatable-vk-hex> --input input.bin
```

3. Verify the returned proof offline with `teevm verify public-keys` and `teevm verify run`, passing `<expected-updatable-vk-hex>` computed locally from the trusted developer's scheme id and verifying key (`BLAKE3(scheme_id || developer_public_key)`):

```bash
teevm verify public-keys \
  --vk <expected-updatable-vk-hex> \
  --signing-nonce 0000000000000000000000000000000000000000000000000000000000000000 \
  --attestation <attestation-hex> \
  --key fn-dsa-1024-v0-4-0:<public-key-hex>

teevm verify run \
  --committed <committed-hex> \
  --public-key fn-dsa-1024-v0-4-0:<public-key-hex> \
  --signature fn-dsa-1024-v0-4-0:<signature-hex>
```

4. Compare `<committed-hex>` against your expected output bytes and any public inputs the guest writes to stdout. `run` takes only the VK and stdout signatures do not include the Wasm hash, so a client cannot pin `run` to one build of an updatable module. Deploy an immutable program when the code must stay fixed.

## Other commands

```bash
teevm --identity alice prices

teevm --identity alice balance

teevm --identity alice deposit-address

teevm --identity alice claim <0x-tx-hash>...

teevm --identity alice public-key --vk <vk-hex>

teevm --identity alice prepare --vk <vk-hex> --nonce <nonce-hex>

teevm keygen --out dev.json

teevm vk --pubkey dev.json
teevm vk --wasm guest.wasm

teevm check --wasm guest.wasm

teevm sign --wasm guest.wasm
teevm sign --wasm guest.wasm --key dev.json --version 1
teevm sign --wasm guest-v2.wasm --key dev.json --version 2 --previous-wasm guest.wasm
teevm --identity alice sign --wasm guest.wasm --remote-signer my-app --version 1
teevm --identity alice sign --wasm guest-v2.wasm --remote-signer my-app --version 2 --previous-wasm guest.wasm

teevm --identity alice signer public-key --identifier my-app
teevm --identity alice signer sign --identifier my-app --digest <64-hex-digest>
```

`deposit-address` prints `deposit-address <0x...>` with the caller's EIP-55 checksummed Ethereum deposit address for USDC and USDT credits. `claim <0x-tx-hash>...` validates 1 to 20 distinct `0x`-prefixed 32-byte transaction hashes, claims finalized USDC and USDT transfers sent to that deposit address, and prints `credited <microcents>` and `balance <microcents>`. Uncredited finalized transfers in a claim must total at least $10 (`1000000000` microcents); if a claim adds no credit (including a below-minimum finalized transfer, repeated or unfinalized transactions, or a failed network read), the ledger keeps a $0.25 (`25000000` microcents) pointless-claim fee, so retrying errors can spend credits. `prepare` requires `--nonce` (64 hex characters). `public-key` fetches and verifies scheme keys against the build-time pinned attestation key. `--signing-nonce` defaults to 32 zero bytes and `--scheme` defaults to `falcon`.

## Remote signer

The remote signer canister (`7rqb7-fqaaa-aaaay-aafsa-cai`) derives Falcon-1024 keys per `(caller, identifier)` (identifier at most 128 bytes) and bills the caller's ledger credit account:

- `teevm [--identity ID] sign --wasm <FILE> (--remote-signer <TEXT> | --remote-signer-hex <HEX>) --version <N> [--previous-wasm <FILE> | --previous-hash <HEX>] [--out <FILE>] [--allow-oversized]` builds a signed `DeployRequest` using the remote signer in a single paid `sign` call (without calling `fn_dsa_public_key`) and writes it to `<out>` (default `<wasm>.deploy.bin`), printing `vk <hex>` and `out <path>`. Submit the output with `icp canister call <canister> deploy --args-file <FILE> --args-format bin`.
- `teevm [--identity ID] signer public-key (--identifier <TEXT> | --identifier-hex <HEX>)` fetches the 1793-byte Falcon-1024 verifying key and prints `public-key <hex>` and `vk <hex>`.
- `teevm [--identity ID] signer sign (--identifier <TEXT> | --identifier-hex <HEX>) --digest <HEX>` signs a 32-byte digest (`DOMAIN_NONE`, `HASH_ID_RAW`) and prints `public-key <hex>`, `signature <hex>`, and `vk <hex>` in one paid call.

## Offline developer and deploy commands

`check`, `keygen`, `vk`, and `sign` (without `--remote-signer` / `--remote-signer-hex`) run completely offline without touching the `icp` identity or network:

- `check --wasm <FILE>` reads a raw, gzip-compressed, or xz-compressed Wasm module, enforces the 10 MiB decompressed limit (and 16 MiB XZ decoder memory cap), and runs the exact deploy-time guest validation and program-canister transform offline (against dummy canister id `aaaaa-aa`). Prints `ok`, `vk`, `decompressed-bytes`, `transformed-bytes`, and `initial-pages` on success and exits non-zero on failure. See [`docs/guest-wasm.md`](../../docs/guest-wasm.md) for supported Wasm features, limits, and WASI imports.
- `keygen --out <FILE>` generates a Falcon-1024 (`Fn_Dsa_1024_V0_4_0`) developer key pair, writes JSON (`scheme`, `public_key`, `secret_key`, `vk`) atomically without overwriting existing files or symlinks, and prints `vk <hex>`.
- `vk --pubkey <FILE>` reads a developer-key JSON file or raw hex Falcon-1024 public key file and prints its lowercase hex VK (`BLAKE3(scheme_id || pk)`). `vk --wasm <FILE>` reads a raw, gzip-compressed, or xz-compressed Wasm module, verifies the `\0asm` header and 10 MiB decompressed limit, and prints `BLAKE3(decompressed wasm)`.
- `sign --wasm <FILE> [--key <FILE> --version <N> [--previous-wasm <FILE> | --previous-hash <HEX>]] [--out <FILE>] [--allow-oversized]` writes a Candid-encoded `DeployRequest` (default `<wasm>.deploy.bin`) compatible with `icp canister call <canister> deploy --args-file <FILE> --args-format bin`. It preserves smaller pre-compressed `.gz` or `.xz` wire payloads, gzip-compresses raw inputs when smaller, automatically upgrades to xz (`xz -6`) when gzip still exceeds the 2 MiB ICP ingress budget, verifies generated Falcon-1024 signatures before writing, enforces the 10 MiB decompressed Wasm limit, and enforces the 2 MiB ICP ingress limit unless `--allow-oversized` is set.

`teevm --help <command>` prints the flags for one command.

PocketIC tests and custom or hedge deployments build a separate CLI with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`. That build bakes the verified attestation key into the binary and adds `--url`, `--canister-id`, `--ledger-id`, `--signer-id`, and `--root-key`.
