# teevm Python client

`teevm` is the Python client for teeVM. It wraps [`teevm-client`](../rust/teevm-client/README.md) and [`teevm-core`](../rust/teevm-core/README.md) with PyO3. Network methods block until the replica replies.

## What this package is

Use this package from a Python program that talks to teeVM over HTTP. `TeevmClient.mainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, the mainnet IC root key, and the build-time pinned mainnet Falcon-1024 attestation key (`PINNED_ATTESTATION_KEY`). `public_keys` and `run` verify directly against that constant without calling `attestation_key()` at runtime, rejecting unexpected key swaps.

`ic-agent` verifies IC update and `read_state` response certificates under `RootKey.mainnet()`. `public_keys` and `run` verify canister attestations against the build-time constant `PINNED_ATTESTATION_KEY`, then stdout signatures under the attested scheme keys. If a different key is needed (a custom canister, a different hedge secret, or PocketIC), build a separate wheel with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`.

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

`public_keys` and `run` already verify their replies against `PINNED_ATTESTATION_KEY`. Repeat those checks offline with `verify_pinned_proof`, `verify_public_keys`, and `verify_stdout` with no network, no IC certificate, no IC root key, and no wall clock.

To build a pinned verify-only extension without `teevm-client`, `ic-agent`, `tokio`, sealing, or IC certificate / BLS12-381 / CBOR dependencies, disable default features:

```bash
maturin develop --no-default-features
```

That build exposes the ids, `MAINNET_ATTESTATION_KEY`, `PINNED_ATTESTATION_KEY`, `SignatureScheme`, `verify_public_keys`, `verify_stdout`, and `verify_pinned_proof`, and omits `TeevmClient`, identities, deploy builders, and IC-certificate checks.

```python
from teevm import SignatureScheme, verify_pinned_proof, verify_public_keys, verify_stdout

checked = verify_pinned_proof(
    vk,
    signing_nonce,
    ran.public_keys(),
    ran.attestation(),
    ran.committed(),
    ran.signatures(),
    # Defaults to canister_id=MAINNET_TEEVM; always verifies against PINNED_ATTESTATION_KEY.
)
assert checked.committed() == ran.committed()

assert verify_public_keys(
    vk,
    signing_nonce,
    keys.keys(),
    keys.attestation(),
    # Defaults to canister_id=MAINNET_TEEVM; always verifies against PINNED_ATTESTATION_KEY.
)
assert verify_stdout(
    SignatureScheme.ED25519,
    ran.public_keys()[SignatureScheme.ED25519],
    ran.committed(),
    ran.signatures()[SignatureScheme.ED25519],
)
```

## Tests

Unit tests need only the installed package. The PocketIC test also needs the canister Wasm files, the example guest, and the fixture binary. `clients/python/scripts/test.sh` tests the mainnet verify-only build, a test-vector verify-only build (`TEEVM_ATTESTATION_KEY` + `--features test-overrides`), and the PocketIC suite (which verifies PocketIC's IC certificate once during setup and builds a separate wheel with `TEEVM_ATTESTATION_KEY` + `--features test-overrides` for `TeevmClient.custom`).

```bash
bash clients/python/scripts/test.sh
```

Run that command from the repository root.
