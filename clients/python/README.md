# teevm Python client

`teevm` is the Python client for teeVM. It wraps [`teevm-client`](../rust/teevm-client/README.md) and [`teevm-core`](../rust/teevm-core/README.md) with PyO3. Network methods block until the replica replies.

## What this package is

Use this package from a Python program that talks to teeVM over HTTP. `TeevmClient.mainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, the mainnet IC root key, and the pinned mainnet Falcon-1024 attestation key (skipping the cold-start `attestation_key()` query and rejecting unexpected key swaps). Pass `attestation_key=...` or `attestation_keys=[...]` to override or rotate the pin, or `use_ic_certificate=True` to opt into IC-certificate fetching.

A verified result rests on three keys.

1. The IC root key. `TeevmClient.mainnet` pins `RootKey.mainnet()`.
2. The IC subnet certificate. `attestation_key` checks that certificate under the root key.
3. The teeVM attestation key. That key signs `public_keys` replies. `run` then checks stdout signatures under the attested scheme keys.

`prices` and `module_metadata` are uncertified queries. Confidentiality of the private input also needs a confidential ICP subnet.

## Build and install

Install Rust, Python 3.10 or later, and a C toolchain. From this directory:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install maturin
maturin develop
```

`maturin develop` builds the native module and installs `teevm` into the active environment. Use `maturin develop --release` for an optimized build.

## Identities

Paid calls need a non-anonymous principal. Load a PKCS#8 PEM, an Ed25519 seed, or a secp256k1 secret.

```python
from teevm import TeevmClient, identity_ed25519, identity_from_pem, identity_secp256k1

from_pem = identity_from_pem(open("identity.pem", "rb").read())
from_seed = identity_ed25519(ed25519_seed)
from_secp = identity_secp256k1(secp256k1_secret)

client = TeevmClient.mainnet(from_pem)
```

## Deploy

`TeevmClient.deploy` takes uncompressed Wasm and deploys an immutable module.

```python
wasm = open("guest.wasm", "rb").read()
vk = client.deploy(wasm)
```

Pass `gzip=True` to gzip the wire payload. Use `deploy_built` with `updatable_first` or `updatable_replace` for an updatable module.

The caller needs a credit account on the ledger. `ledger_balance` returns that balance in microcents. `prices` returns the current rates.

## Sealed run

`run` draws OS randomness, loads attested keys, prepares, seals the plaintext to the caller, runs the guest, and checks each signature over the guest stdout. Methods accept `Vk`, `Nonce`, and `SigningNonce`, or 32 bytes, or 64 hex characters.

The default scheme is Falcon-1024. The default signing nonce is 32 zero bytes. `nonce`, `signing_nonce`, `schemes`, and `expected_stdout` are optional keyword arguments.

`expected_stdout` matches `RunRequest.committed`. Pass it when you requested ECDSA secp256k1. When `expected_stdout` is present, stdout must equal those bytes.

```python
ran = client.run(vk, private_input)
```

Seal to the principal of this client's identity. That principal is the immediate caller of `run`.

## Offline verification

`attestation_key`, `public_keys`, and `run` already verify their replies. You can repeat all three checks in one call with `verify_proof`, or run `verify_attestation_key`, `verify_public_keys`, and `verify_stdout` separately with no network.

To build a pinned verify-only extension without `teevm-client`, `ic-agent`, `tokio`, sealing, or IC certificate / BLS12-381 / CBOR dependencies, disable default features:

```bash
maturin develop --no-default-features
```

That build exposes the ids, `AttestationKey`, `MAINNET_ATTESTATION_KEY`, `PINNED_ATTESTATION_KEY`, `SignatureScheme`, `verify_public_keys`, `verify_stdout`, and `verify_pinned_proof`, and omits `TeevmClient`, identities, deploy builders, and IC-certificate checks. Add `--features ic-cert` to include `RootKey`, `verify_attestation_key`, and `verify_proof`.

```python
from teevm import verify_pinned_proof

checked = verify_pinned_proof(
    vk,
    signing_nonce,
    ran.public_keys(),
    ran.attestation(),
    ran.committed(),
    ran.signatures(),
    # Defaults to MAINNET_TEEVM and PINNED_ATTESTATION_KEY.
    # Pass attestation_key=... or attestation_keys=[new_key, old_key] for overrides/rotation.
)
assert checked.committed() == ran.committed()
```

```python
from teevm import verify_attestation_key, verify_proof, verify_public_keys, verify_stdout

checked = verify_proof(
    attestation.public_key(),
    attestation.certificate(),
    teevm_id,
    now_ns,
    vk,
    signing_nonce,
    ran.public_keys(),
    ran.attestation(),
    ran.committed(),
    ran.signatures(),
    root_key=root_key,  # omit or pass None for mainnet
)
assert checked.committed() == ran.committed()

verified = verify_attestation_key(
    attestation.public_key(),
    attestation.certificate(),
    teevm_id,
    root_key,
    now_ns,
)
assert verify_public_keys(
    verified.public_key(),
    vk,
    signing_nonce,
    teevm_id,
    keys.keys(),
    keys.attestation(),
)
assert verify_stdout(
    SignatureScheme.ED25519,
    ran.public_keys()[SignatureScheme.ED25519],
    ran.committed(),
    ran.signatures()[SignatureScheme.ED25519],
)
```

## Tests

Unit tests need only the installed package. The PocketIC test also needs the canister Wasm files, the example guest, and the fixture binary. `clients/python/scripts/test.sh` builds the native module with `test-overrides` so PocketIC tests can call `TeevmClient.custom`.

```bash
cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo build --manifest-path clients/python/Cargo.toml -p teevm-python-pocket
pytest clients/python/tests
```

Run those `cargo build` commands from the repository root.
