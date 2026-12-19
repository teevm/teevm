# teevm-cli

`teevm-cli` is a WASI 0.3 command component. Wasmtime runs it. The CLI owns argv and stdio. It uses the same `teevm-core` sealing and verification as the other clients, and the same IC HTTP transport as `clients/wasi-p3`.

A printed network result has already passed the matching offline check.

## Build

```bash
cargo build --release --locked -p teevm-cli --target wasm32-wasip3
```

The component is `target/wasm32-wasip3/release/teevm_cli.wasm`.

## Run

Wasmtime 46 or later is required. HTTP must be enabled. Preopen a directory when a command reads a file.

```bash
wasmtime run -S http=y --dir . target/wasm32-wasip3/release/teevm_cli.wasm -- --help
```

Network commands need `--url`, `--canister-id`, `--identity`, and, for PocketIC, `--root-key`.

`--identity` is `anonymous`, `ed25519:<path>`, or `secp256k1:<path>`. The file holds 32 raw bytes, or 64 hex characters. Wasmtime must preopen the directory that contains the file. The secret stays out of the process arguments.

`--root-key` is the 133-byte DER root key as hex, or a path to those bytes. Omit it on mainnet to use the pinned root key.

## Commands

```bash
wasmtime run -S http=y teevm_cli.wasm -- \
  --url http://127.0.0.1:8000 --canister-id <id> --identity anonymous --root-key <hex> \
  attestation-key

wasmtime run -S http=y --dir . teevm_cli.wasm -- \
  --url http://127.0.0.1:8000 --canister-id <id> --identity ed25519:identity.bin --root-key <hex> \
  prices

wasmtime run -S http=y --dir . teevm_cli.wasm -- \
  --url http://127.0.0.1:8000 --canister-id <id> --identity ed25519:identity.bin --root-key <hex> \
  deploy --wasm guest.wasm

wasmtime run -S http=y --dir . teevm_cli.wasm -- \
  --url http://127.0.0.1:8000 --canister-id <id> --identity ed25519:identity.bin --root-key <hex> \
  prepare --vk <hex> --nonce <hex>

wasmtime run -S http=y --dir . teevm_cli.wasm -- \
  --url http://127.0.0.1:8000 --canister-id <id> --identity ed25519:identity.bin --root-key <hex> \
  run --vk <hex> --nonce <hex> --signing-nonce <hex> --scheme ed25519 --input input.bin

wasmtime run teevm_cli.wasm -- \
  verify attestation-key --public-key <hex> --certificate <hex> \
  --canister-id <id> --root-key <hex> --now-ns <n>
```

`run` reads stdin when `--input` is omitted. It seals that input, runs the guest, and prints stdout, signatures, public keys, and the attestation only after verification. `--expected-stdout` is optional. ECDSA requires it. When the flag is set, stdout must equal those bytes.

`public-key --vk --signing-nonce` fetches and verifies scheme keys. `verify public-keys` and `verify run` repeat those checks offline.

`teevm --help <command>` prints the flags for one command.
