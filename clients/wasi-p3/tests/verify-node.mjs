import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const dir = process.env.TEEVM_VERIFY_JCO_DIR;
if (!dir) {
  throw new Error("TEEVM_VERIFY_JCO_DIR must name the jco output of the verify-only component");
}
const { verify } = await import(pathToFileURL(`${dir}/teevm-verify.js`).href);
const vector = JSON.parse(readFileSync(new URL("./proof-vector.json", import.meta.url), "utf8"));

function bytes(hex) {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function schemes(list) {
  return list.map((item) => ({ scheme: item.scheme, bytes: bytes(item.bytes) }));
}

function flip(array, at) {
  array[at < 0 ? array.length + at : at] ^= 1;
}

function byScheme(list, scheme) {
  return list.find((item) => item.scheme === scheme).bytes;
}

/** Fresh copy of the vector run, safe to tamper with. */
function pinnedProof() {
  return {
    canisterId: vector.canisterId,
    vk: bytes(vector.vk),
    signingNonce: bytes(vector.signingNonce),
    publicKeys: schemes(vector.publicKeys),
    attestation: bytes(vector.attestation),
    committed: bytes(vector.committed),
    signatures: schemes(vector.signatures),
  };
}

function rejects(call, payload, name) {
  assert.throws(call, (error) => error.payload === payload, `${name}: expected "${payload}"`);
}

assert.equal(typeof verify.verifyAttestationKey, "undefined");
assert.equal(typeof verify.verifyProof, "undefined");
const pinnedKey = verify.pinnedAttestationKey();
assert.equal(pinnedKey.length, 1793);
const pinnedHex = Buffer.from(pinnedKey).toString("hex");

const valid = pinnedProof();
verify.verifyRun({
  committed: valid.committed,
  signatures: valid.signatures,
  publicKeys: valid.publicKeys,
});

const jspi = typeof WebAssembly.Suspending === "function" ? "present" : "absent";

if (pinnedHex !== vector.attestationKey) {
  // Production mainnet verify-only build: must match mainnet_attestation_key.hex and reject test key.
  const expectedPinHex = readFileSync(
    new URL("../../rust/teevm-core/src/mainnet_attestation_key.hex", import.meta.url),
    "utf8",
  ).trim();
  assert.equal(pinnedHex, expectedPinHex);
  rejects(
    () => verify.verifyPinnedProof(valid),
    "public_keys attestation did not verify",
    "mainnet pin rejects test vector",
  );
  rejects(
    () =>
      verify.verifyPublicKeys({
        vk: valid.vk,
        signingNonce: valid.signingNonce,
        canisterId: valid.canisterId,
        keys: valid.publicKeys,
        attestation: valid.attestation,
      }),
    "public_keys attestation did not verify",
    "verifyPublicKeys mainnet pin rejects test vector",
  );
  console.log(`verify node ok (mainnet pin): test vector rejected, JSPI ${jspi}`);
  process.exit(0);
}

// Build with proof-vector attestation key baked into PINNED_ATTESTATION_KEY.
verify.verifyPublicKeys({
  vk: valid.vk,
  signingNonce: valid.signingNonce,
  canisterId: valid.canisterId,
  keys: valid.publicKeys,
  attestation: valid.attestation,
});
assert.equal(verify.verifyPinnedProof(valid), undefined);

const cases = [
  ["default mainnet canister id rejects test canister", (p) => { delete p.canisterId; }, "public_keys attestation did not verify"],
  ["other canister", (p) => { p.canisterId = "aaaaa-aa"; }, "public_keys attestation did not verify"],
  ["attestation", (p) => flip(p.attestation, 10), "public_keys attestation did not verify"],
  ["public key", (p) => flip(byScheme(p.publicKeys, "ed25519"), 0), "public_keys attestation did not verify"],
  ["vk", (p) => flip(p.vk, 0), "public_keys attestation did not verify"],
  ["signing nonce", (p) => flip(p.signingNonce, 0), "public_keys attestation did not verify"],
  ["falcon signature", (p) => flip(byScheme(p.signatures, "fn-dsa-1024-v0-4-0"), 5), "fn-dsa-1024-v0-4-0 signature did not verify"],
  ["ed25519 signature", (p) => flip(byScheme(p.signatures, "ed25519"), 0), "ed25519 signature did not verify"],
  ["missing signature", (p) => { p.signatures = p.signatures.filter((s) => s.scheme !== "schnorr-secp256k1"); }, "schnorr-secp256k1 signature did not verify"],
  ["stdout", (p) => flip(p.committed, 0), "ecdsa-secp256k1 signature did not verify"],
  ["duplicate scheme", (p) => p.signatures.push(p.signatures[0]), "duplicate scheme"],
  ["short vk", (p) => { p.vk = p.vk.subarray(1); }, "vk must be 32 bytes, got 31"],
];
for (const [name, tamper, payload] of cases) {
  const tampered = pinnedProof();
  tamper(tampered);
  rejects(() => verify.verifyPinnedProof(tampered), payload, name);
}

const tampered = pinnedProof();
flip(tampered.attestation, 10);
flip(tampered.committed, 0);
rejects(
  () =>
    verify.verifyPublicKeys({
      vk: tampered.vk,
      signingNonce: tampered.signingNonce,
      canisterId: "",
      keys: tampered.publicKeys,
      attestation: tampered.attestation,
    }),
  "public_keys attestation did not verify",
  "verifyPublicKeys default mainnet",
);
rejects(
  () =>
    verify.verifyRun({
      committed: tampered.committed,
      signatures: tampered.signatures,
      publicKeys: tampered.publicKeys,
    }),
  "ecdsa-secp256k1 signature did not verify",
  "verifyRun",
);

console.log(`verify node ok (test pin): ${cases.length} tampered pinned proofs rejected, JSPI ${jspi}`);
