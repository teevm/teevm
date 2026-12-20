# teevm-wasi-p3

`teevm-wasi-p3` is a WASI 0.3 component that calls a teeVM canister. It builds on `teevm-core` for sealing and offline verification. The component owns the WIT interface and the `wasi:http/client` transport. A call result is returned only after the matching offline check passes.

JS and TS bindings are generated with jco and `@bytecodealliance/preview3-shim`. The supported hosts are the browser and Node. Bun is not supported.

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

## Use from Node

```js
import { api } from "./dist/teevm.js";

const caller = api.open({ tag: "ed25519", val: seed });

const prices = await api.prices();
const attestation = await api.attestationKey();
api.verifyAttestationKey({
  publicKey: attestation.publicKey,
  certificate: attestation.certificate,
  canisterId: "tacke-5iaaa-aaaay-aae4q-cai",
  rootKey: new Uint8Array(),
  nowNs: BigInt(Date.now()) * 1000000n,
});
```

`open` talks to mainnet and pins the mainnet Falcon-1024 attestation key by default (skipping the cold-start `attestation_key` query and rejecting unexpected key swaps). Call `setPinnedAttestationKeys(keys)` to override or rotate the pin, or `useIcCertificateAttestation()` to opt into IC-certificate fetching. `identity` is `{ tag: "anonymous" }`, `{ tag: "ed25519", val }`, or `{ tag: "secp256k1", val }`. Paid methods reject the anonymous principal.

```js
const vk = await api.deploy(wasm, false);
const ran = await api.run(vk, plaintext);
```

`run` seals the private input with the X-Wing HPKE suite from `prepare`, then checks the IC certificate path used by the update and the requested stdout signatures. The default scheme is Falcon-1024. `expectedStdout` is optional. ECDSA requires it. When it is set, stdout must equal those bytes.

`ledgerBalance` returns the caller's ledger balance in microcents.

Offline checks do not need an open session: `verifyAttestationKey`, `verifyPublicKeys`, `verifyRun`, and `verifyProof`.

The exported TypeScript names and their meaning are in [`js/client.d.ts`](js/client.d.ts). The WIT contract is [`wit/world.wit`](wit/world.wit).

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
  vk,
  signingNonce,
  publicKeys,
  attestation,
  committed,
  signatures,
});
```

Omitting `canisterId` selects `tacke-5iaaa-aaaay-aae4q-cai`, and omitting `attestationKeys` selects the pinned mainnet Falcon-1024 attestation key (`verify.pinnedAttestationKey()`). Pass `attestationKeys: [newKey, oldKey]` for runtime override or key rotation. Full IC-certificate verification (`verifyProof`, `verifyAttestationKey`) stays available in the full `teevm:client` component and in Rust builds with `--features ic-cert`. The verify-only WIT contract is [`wit-verify/world.wit`](wit-verify/world.wit) and its TypeScript declarations are in [`js/verify.d.ts`](js/verify.d.ts).

## Use from the browser

Bundle the transpiled module for the browser. The preview3 shim sends HTTP with `fetch`. The page must be allowed to call the IC HTTP boundary.

```bash
npx esbuild dist/teevm.js --bundle --format=esm --platform=browser --outfile=dist/teevm.browser.js
```

The same `api` functions are available after the bundle loads. Node 26 JSPI is the Node requirement. A browser needs JSPI as well.

## Rust

The crate also exports `Session`, `Identity`, and the offline verify functions for other WASI 0.3 components. `Session::mainnet` opens a mainnet session. `cargo doc --no-deps -p teevm-wasi-p3` documents those items.

PocketIC tests build a second component with `--features test-overrides`. That build restores `open(config)` with URL, canister id, ledger id, and root key.
