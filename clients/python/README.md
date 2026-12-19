# teevm Python client

`teevm` is the Python client for teeVM. It wraps [`teevm-client`](../rust/teevm-client/README.md) and [`teevm-core`](../rust/teevm-core/README.md) with PyO3. Network methods block until the replica replies.

## What this package is

Use this package from a Python program that talks to teeVM over HTTP. `TeevmClient.mainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, and the mainnet IC root key. `TeevmClient.custom` takes a URL, canister ids, and a `RootKey` for PocketIC or another network.

A verified result rests on three keys.

1. The IC root key. `TeevmClient.mainnet` pins `RootKey.mainnet()`. `TeevmClient.custom` takes the root key you pass.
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

Paid calls need a non-anonymous principal. Load a `dfx` PEM, an Ed25519 seed, or a secp256k1 secret.

```python
from teevm import TeevmClient, identity_ed25519, identity_from_pem, identity_secp256k1

from_pem = identity_from_pem(open("identity.pem", "rb").read())
from_seed = identity_ed25519(ed25519_seed)
from_secp = identity_secp256k1(secp256k1_secret)

client = TeevmClient.mainnet(from_pem)
```

## Deploy

Build a deploy with `immutable`, `updatable_first`, or `updatable_replace`, then call `TeevmClient.deploy`.

```python
from teevm import immutable

wasm = open("guest.wasm", "rb").read()
built = immutable(wasm)
vk = client.deploy(built)
```

The caller needs a credit account on the ledger. `balance` returns that balance in microcents. `prices` returns the current rates.

## Sealed run

`prepare` returns the HPKE encryption key for a VK and nonce. `public_keys` (also named `public_key`) loads attested scheme keys. `run` draws OS randomness, loads those keys, prepares, seals the plaintext to the caller, runs the guest, and checks each signature over the guest stdout.

`expected_stdout` is optional and matches `RunRequest.committed`. Pass `None` unless you requested ECDSA secp256k1. When `expected_stdout` is `None`, `run` skips the committed equality check and still verifies signatures over the returned stdout. When `expected_stdout` is present, stdout must equal those bytes.

```python
from teevm import Nonce, SignatureScheme, SigningNonce

ran = client.run(
    vk,
    Nonce.parse(prepare_nonce),
    SigningNonce.parse(signing_nonce),
    private_input,
    [SignatureScheme.ED25519],
)
```

Seal to the principal of this client's identity. That principal is the immediate caller of `run`.

## Offline verification

`attestation_key`, `public_keys`, and `run` already verify their replies. You can repeat the checks later with no network.

```python
from teevm import verify_attestation_key, verify_public_keys, verify_stdout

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

## PocketIC

Pass the live PocketIC URL, the installed canister ids, and the PocketIC root key.

```python
from teevm import RootKey, TeevmClient

root = RootKey.from_der(pic_root_key)
client = TeevmClient.custom(url, teevm, ledger, root, identity)
```

## Tests

Unit tests need only the installed package. The PocketIC test also needs the canister Wasm files, the example guest, and the fixture binary.

```bash
cargo build --release --locked -p teevm --target wasm32-unknown-unknown
cargo build --release --locked -p teevm-ledger --target wasm32-unknown-unknown
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
cargo build --manifest-path clients/python/Cargo.toml -p teevm-python-pocket
pytest clients/python/tests
```

Run those `cargo build` commands from the repository root.
