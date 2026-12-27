# teevm-wasi-p3

`teevm-wasi-p3` is a WASI 0.3 component that calls a teeVM canister. It builds on [`teevm-core`](../rust/teevm-core/README.md) for sealing and offline verification. The component owns the WIT interface and the `wasi:http/client` transport. A call result is returned only after the matching offline check passes.

JS and TS bindings are generated with `jco` and `@bytecodealliance/preview3-shim`. The supported hosts for the full client are the browser and Node 26 or later (WebAssembly JSPI is required). Bun is not supported for the full client. The verify-only component needs no JSPI or WASI shim and runs in any browser, Node, Bun, or Worker.

## Trust assumptions

Confidentiality of private inputs and signing keys rests on running teeVM on the ICP confidential subnet, plus verifying attestations against the build-time pinned mainnet Falcon-1024 attestation key (`api.pinnedAttestationKey()` or `verify.pinnedAttestationKey()`).

`open` connects to `https://ic0.app` with the mainnet teeVM canister (`tacke-5iaaa-aaaay-aae4q-cai`), the mainnet ledger (`thdmq-qqaaa-aaaay-aae4a-cai`), and the mainnet IC root key. `publicKeys` and `run` verify canister attestations directly against `pinnedAttestationKey()` without calling `attestation_key()` at runtime, rejecting unexpected key swaps. `prices` is an uncertified query. Canister controllers can upgrade the canister and read canister memory. See [`DESIGN.md`](../../DESIGN.md#trust-model) for the full trust model.

## Build

From the repository root, with the `wasm32-wasip3` target installed:

```bash
cargo build --release --locked -p teevm-wasi-p3 --target wasm32-wasip3
```

The component is `target/wasm32-wasip3/release/teevm_wasi_p3.wasm`.

Transpile it for JavaScript:

```bash
cd clients/wasi-p3
npm install
npx jco transpile ../../target/wasm32-wasip3/release/teevm_wasi_p3.wasm -o dist --name teevm
```

Node 26 or later is required because the bindings use WebAssembly JSPI.

## Immutable programs

Open a mainnet session with an identity: `{ tag: "anonymous" }`, `{ tag: "ed25519", val }` (32-byte seed), or `{ tag: "secp256k1", val }` (32-byte secret). Paid methods reject the anonymous principal. `ledgerBalance` returns the caller's ledger balance in microcents, `depositAddress` returns the caller's Ethereum deposit address, `claimDeposits` claims finalized USDC and USDT transfers by `0x`-prefixed transaction hash ($10 minimum per claim; the ledger keeps a $0.25 fee whenever a claim adds no credit, including below-minimum transfers, repeated or unfinalized transactions, and failed network reads), and `prices` reads the uncertified prices query.

`api.deploy(wasm, gzip)` deploys raw, gzipped, or xz-compressed Wasm as an immutable module and returns its 32-byte VK (`BLAKE3` of the uncompressed Wasm). Pass `true` for `gzip` to gzip-compress the wire payload, or use `api.deployXz(wasm)` to xz-compress it.

`api.run(vk, plaintext, options?)` draws a fresh prepare nonce, fetches attested public keys, seals `plaintext` to the caller with hybrid HPKE (`MLKEM1024-P384`), executes the guest, verifies the IC update certificate, and verifies every requested stdout signature. The default scheme is `"fn-dsa-1024-v0-4-0"` (Falcon-1024), and the default `signingNonce` is 32 zero bytes (`new Uint8Array(32)`). `expectedStdout` is optional on `options`, except `"ecdsa-secp256k1"` requires a 32-byte non-zero `expectedStdout`. When `expectedStdout` is set, stdout must equal those bytes.

To verify the returned proof offline against the pinned mainnet attestation key, compute `expectedVk` locally as the 32-byte `BLAKE3` hash of the uncompressed `wasm` bytes rather than trusting an unverified VK, call `api.verifyPinnedProof` (omitting `canisterId` selects mainnet `tacke-5iaaa-aaaay-aae4q-cai`), and compare `ran.committed` against `expectedOutput`. Private `stdin` is never revealed or included in the proof, so any public inputs a verifier needs to check must be committed to stdout by the guest and checked in `ran.committed`.

```js
import { api } from "./dist/teevm.js";

const caller = api.open({ tag: "ed25519", val: seed });

const prices = await api.prices();
const pinnedKey = api.pinnedAttestationKey();

const vk = await api.deploy(wasm, false);
const ran = await api.run(vk, plaintext);

api.verifyPinnedProof({
  vk: expectedVk,
  signingNonce: new Uint8Array(32),
  publicKeys: ran.publicKeys,
  attestation: ran.attestation,
  committed: ran.committed,
  signatures: ran.signatures,
});

const matches =
  ran.committed.length === expectedOutput.length &&
  ran.committed.every((byte, index) => byte === expectedOutput[index]);
if (!matches) {
  throw new Error("unexpected committed output");
}
```

Offline checks (`verifyPublicKeys`, `verifyRun`, `verifyPinnedProof`, and `checkGuest`) do not require an open session and throw an error when verification or guest validation fails. See [`docs/guest-wasm.md`](../../docs/guest-wasm.md) for the supported guest Wasm features and limits.

The exported TypeScript names and their meaning are in [`js/client.d.ts`](js/client.d.ts). The WIT contract is [`wit/world.wit`](wit/world.wit).

## Updatable programs

On `main`, `api.deploy` (and Rust `Session::deploy`) deploys immutable modules only. `teevm-wasi-p3` does not build or submit developer-signed updatable deploys or updates.

To deploy, update, run, and verify an updatable program:

1. Deploy version 1 and any later version updates with [`teevm-client`](../rust/teevm-client/README.md) or [`teevm-core`](../rust/teevm-core/README.md) (`updatable_first` and `updatable_replace` with `deploy_built`).
2. Record the 32-byte updatable VK from that deploy, and derive `expectedUpdatableVk` independently as `BLAKE3(scheme_id || developer_public_key)` from the trusted developer verifying key and scheme id (for example UTF-8 `"ed25519"` concatenated with the 32-byte Ed25519 verifying key).
3. Run that updatable VK from `teevm-wasi-p3` and verify the returned proof offline against `expectedUpdatableVk`, `new Uint8Array(32)`, the pinned mainnet attestation key, and `expectedOutput`:

```js
const ran = await api.run(updatableVk, plaintext);

api.verifyPinnedProof({
  vk: expectedUpdatableVk,
  signingNonce: new Uint8Array(32),
  publicKeys: ran.publicKeys,
  attestation: ran.attestation,
  committed: ran.committed,
  signatures: ran.signatures,
});

const matches =
  ran.committed.length === expectedOutput.length &&
  ran.committed.every((byte, index) => byte === expectedOutput[index]);
if (!matches) {
  throw new Error("unexpected committed output");
}
```

`run` takes only the VK, and stdout signatures do not include the Wasm hash. A client cannot pin `run` to one build of an updatable module. Deploy an immutable program when the code must stay fixed.

## Verify-only component

If you only verify proofs, build without the `prove` feature for `wasm32-unknown-unknown`. That build drops `Session`, `wasip3`, `ic-transport-types`, `http`, `getrandom`, `candid`, `ciborium`, IC certificate verification (`ic-certificate-verification`, `ic-cbor`, BLS12-381), wall clocks, and async WIT exports. The wrapped component imports nothing from the host, is synchronous, and needs no JSPI or WASI shim, so it runs in any browser, Node, Bun, or Worker with no network permissions.

```bash
cargo build --release --locked -p teevm-wasi-p3 --no-default-features --features component \
  --target wasm32-unknown-unknown --target-dir target/wasi-verify
cd clients/wasi-p3
npm install
npx jco new ../../target/wasi-verify/wasm32-unknown-unknown/release/teevm_wasi_p3.wasm \
  -o ../../target/wasi-verify/teevm_verify.wasm
npx jco transpile ../../target/wasi-verify/teevm_verify.wasm -o dist-verify --name teevm-verify
```

```js
import { verify } from "./dist-verify/teevm-verify.js";

verify.verifyPinnedProof({
  vk: expectedVk,
  signingNonce,
  publicKeys,
  attestation,
  committed,
  signatures,
});

const matches =
  committed.length === expectedOutput.length &&
  committed.every((byte, index) => byte === expectedOutput[index]);
if (!matches) {
  throw new Error("unexpected committed output");
}
```

Pass `expectedVk` computed locally as `BLAKE3(wasm)` for an immutable program, or `BLAKE3(scheme_id || developer_public_key)` for an updatable program. Omitting `canisterId` selects `tacke-5iaaa-aaaay-aae4q-cai`. Verification always uses the build-time constant `verify.pinnedAttestationKey()`. To run the two checks separately, call `verify.verifyPublicKeys` (passing `canisterId: ""` for mainnet) and `verify.verifyRun`. If a different attestation key is needed (a custom canister, a different hedge secret, or PocketIC), compile a separate component with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`. The verify-only WIT contract is [`wit-verify/world.wit`](wit-verify/world.wit) and its TypeScript declarations are in [`js/verify.d.ts`](js/verify.d.ts).

## Use from the browser

Bundle the transpiled module for the browser. The preview3 shim sends HTTP with `fetch`. The page must be allowed to call the IC HTTP boundary.

```bash
npx esbuild dist/teevm.js --bundle --format=esm --platform=browser --outfile=dist/teevm.browser.js
```

The same `api` functions are available after the bundle loads. Node 26 JSPI is the Node requirement. A browser needs JSPI as well for the full client.

## Rust

The crate also exports `Session`, `SignerSession`, `Identity`, `PinnedProofRequest`, `GuestInfo`, `check_guest`, `pinned_attestation_key`, `verify_pinned_proof`, `verify_keys`, and `verify_output` for other WASI 0.3 components. `Session::mainnet` opens a mainnet teeVM session, `Session::deploy` deploys immutable modules only, and `SignerSession::mainnet` calls the mainnet remote signer (`7rqb7-fqaaa-aaaay-aafsa-cai`) with `fn_dsa_public_key`, `sign_fn_dsa`, and `sign_program`. `cargo doc --no-deps -p teevm-wasi-p3` documents those items.

PocketIC tests and custom or hedge deployments build a separate component with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`. That build bakes the verified key into `PINNED_ATTESTATION_KEY` and restores `open(config)` (and Rust `Session::open(Config)` / `SignerSession::open(SignerConfig)`) with custom URL, canister ids, and root key.
