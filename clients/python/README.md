# teevm Python client

`teevm` is the Python client for teeVM. It wraps [`teevm-client`](../rust/teevm-client/README.md) and [`teevm-core`](../rust/teevm-core/README.md) with PyO3. Network methods block until the replica replies.

## What this package is

Use this package from a Python program that talks to teeVM over HTTP. `TeevmClient.mainnet` talks to `https://ic0.app` with the mainnet teeVM canister (`tacke-5iaaa-aaaay-aae4q-cai`), the mainnet ledger (`thdmq-qqaaa-aaaay-aae4a-cai`), the mainnet IC root key, and the build-time pinned mainnet Falcon-1024 attestation key (`PINNED_ATTESTATION_KEY`). `public_keys` and `run` verify directly against that constant without calling `attestation_key()` at runtime, rejecting unexpected key swaps.

`ic-agent` verifies IC update and `read_state` response certificates under `RootKey.mainnet()`. `public_keys` and `run` verify canister attestations against the build-time constant `PINNED_ATTESTATION_KEY`, then stdout signatures under the attested scheme keys. If a different key is needed (a custom canister, a different hedge secret, or PocketIC), build a separate wheel with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`.

`prices` and `module_metadata` are uncertified queries. Confidentiality of private inputs and signing keys rests on running teeVM inside an emulated TEE on the ICP confidential subnet, plus the build-time pinned mainnet attestation key. See [`DESIGN.md`](../../DESIGN.md#trust-model) for the full trust model.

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

Paid calls need a non-anonymous principal with a credit account on the ledger. `ledger_balance` returns that balance in microcents, and `prices` returns the current rates. Load a PKCS#8 PEM, an Ed25519 seed, or a secp256k1 secret.

```python
from teevm import TeevmClient, identity_ed25519, identity_from_pem, identity_secp256k1

from_pem = identity_from_pem(open("identity.pem", "rb").read())
from_seed = identity_ed25519(ed25519_seed)
from_secp = identity_secp256k1(secp256k1_secret)

client = TeevmClient.mainnet(from_pem)
```

## Immutable programs

`TeevmClient.deploy` takes uncompressed Wasm and deploys an immutable module whose VK is `BLAKE3` of those bytes. Pass `gzip=True` to gzip the wire payload while keeping the same VK.

`TeevmClient.run` draws OS randomness for the prepare nonce, loads attested keys, prepares, seals the plaintext to the caller principal (`client.caller()`), runs the guest, and checks each signature over the guest stdout. Methods accept `Vk`, `Nonce`, and `SigningNonce`, or 32 bytes, or 64 hex characters.

The default scheme is `SignatureScheme.FN_DSA_1024_V0_4_0` (Falcon-1024). The default signing nonce is 32 zero bytes (`bytes(32)`). `nonce`, `signing_nonce`, `schemes`, and `expected_stdout` are optional keyword arguments. `expected_stdout` matches `RunRequest.committed`. Pass it when you request `SignatureScheme.ECDSA_SECP256K1`. When `expected_stdout` is present, stdout must equal those bytes.

To verify the returned run proof offline against the pinned mainnet attestation key, compute `expected_vk` locally with `module_hash(wasm)` rather than trusting an unverified VK, pass it with `bytes(32)` to `verify_pinned_proof` (omitting `canister_id` defaults to `MAINNET_TEEVM`), and check `checked.committed()` against your expected output. Private `stdin` is never revealed or included in the proof, so any public inputs a verifier needs to check must be committed to stdout by the guest and verified in `checked.committed()`.

```python
from teevm import module_hash, verify_pinned_proof

wasm = open("guest.wasm", "rb").read()
vk = client.deploy(wasm)
ran = client.run(vk, private_input)

expected_vk = module_hash(wasm)
checked = verify_pinned_proof(
    expected_vk,
    bytes(32),
    ran.public_keys(),
    ran.attestation(),
    ran.committed(),
    ran.signatures(),
)
assert checked.committed() == expected_output
```

## Updatable programs

An updatable module binds its VK to `BLAKE3(scheme_id || developer_public_key)`. Build version 1 with `updatable_first` over `signed_message(1, hash_v1)` and deploy with `deploy_built`. Build a newer version with `updatable_replace` over `signed_message(2, hash_v2, hash_v1)`, where `hash_v1` is `module_hash(wasm_v1)` of the stored Wasm, and deploy with `deploy_built`. Pass `gzip=True` to either builder to gzip the wire payload.

Version `0` is rejected, a version lower than the stored version is rejected, an equal version replaces the Wasm, and version `0xffffffff` freezes the module. An exact repeat of the stored signed deploy is accepted, including after a freeze.

Run the updatable VK with `client.run`, then verify the returned proof offline with `verify_pinned_proof` using `expected_vk` computed from the trusted developer verifying key via `updatable_vk`, and check `checked.committed()` against expected outputs and any guest-committed public inputs.

```python
from teevm import (
    SignatureScheme,
    module_hash,
    signed_message,
    updatable_first,
    updatable_replace,
    updatable_vk,
    verify_pinned_proof,
)

wasm_v1 = open("guest-v1.wasm", "rb").read()
hash_v1 = module_hash(wasm_v1)
first_sig = developer_sign(signed_message(1, hash_v1))
first = updatable_first(
    wasm_v1,
    1,
    SignatureScheme.ED25519,
    developer_public_key,
    first_sig,
)
vk = client.deploy_built(first)

wasm_v2 = open("guest-v2.wasm", "rb").read()
hash_v2 = module_hash(wasm_v2)
replace_sig = developer_sign(signed_message(2, hash_v2, hash_v1))
replace = updatable_replace(
    wasm_v2,
    2,
    SignatureScheme.ED25519,
    developer_public_key,
    replace_sig,
    hash_v1,
)
vk = client.deploy_built(replace)

ran = client.run(vk, private_input)

expected_vk = updatable_vk(SignatureScheme.ED25519, developer_public_key)
checked = verify_pinned_proof(
    expected_vk,
    bytes(32),
    ran.public_keys(),
    ran.attestation(),
    ran.committed(),
    ran.signatures(),
)
assert checked.committed() == expected_output
```

`run` takes only the VK, and stdout signatures do not include the Wasm hash. A client cannot pin `run` to one build of an updatable module, and `module_metadata` is an uncertified query. Deploy an immutable program when the code must stay fixed.

## Offline verification

`public_keys` and `run` already verify their replies against `PINNED_ATTESTATION_KEY`. Repeat those checks offline with `verify_pinned_proof`, `verify_public_keys`, and `verify_stdout` with no network, no IC certificate, no IC root key, and no wall clock.

To build a pinned verify-only extension without `teevm-client`, `ic-agent`, `tokio`, sealing, or IC certificate, BLS12-381, and CBOR dependencies, disable default features:

```bash
maturin develop --no-default-features
```

That build exposes `Vk`, `Nonce`, `SigningNonce`, `SignatureScheme`, `VerifiedPublicKeys`, `VerifiedRun`, `MAINNET_TEEVM`, `MAINNET_ATTESTATION_KEY`, `PINNED_ATTESTATION_KEY`, `ATTESTATION_KEY_LEN`, `module_hash`, `updatable_vk`, `signed_message`, `verify_public_keys`, `verify_stdout`, and `verify_pinned_proof`, and omits `TeevmClient`, identities, deploy builders, and IC certificate checks.

Omitting `canister_id` on `verify_pinned_proof` and `verify_public_keys` defaults to `MAINNET_TEEVM` and verifies against `PINNED_ATTESTATION_KEY`:

```python
from teevm import SignatureScheme, verify_public_keys, verify_stdout

assert verify_public_keys(
    expected_vk,
    signing_nonce,
    keys.keys(),
    keys.attestation(),
)
assert verify_stdout(
    SignatureScheme.FN_DSA_1024_V0_4_0,
    ran.public_keys()[SignatureScheme.FN_DSA_1024_V0_4_0],
    ran.committed(),
    ran.signatures()[SignatureScheme.FN_DSA_1024_V0_4_0],
)
```

## Tests

Unit tests need only the installed package. The PocketIC test also needs the canister Wasm files, the example guest, and the fixture binary. `clients/python/scripts/test.sh` tests the mainnet verify-only build, a test-vector verify-only build (`TEEVM_ATTESTATION_KEY` with `--features test-overrides`), and the PocketIC suite (which verifies PocketIC's IC certificate once during setup and builds a separate wheel with `TEEVM_ATTESTATION_KEY` and `--features test-overrides` for `TeevmClient.custom`).

```bash
bash clients/python/scripts/test.sh
```

Run that command from the repository root.
