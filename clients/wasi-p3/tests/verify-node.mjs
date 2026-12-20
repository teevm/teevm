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

/** Fresh copy of the valid pinned run, safe to tamper with. */
function pinnedProof() {
  return {
    canisterId: vector.canisterId,
    attestationKeys: [bytes(vector.attestationKey)],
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

// Verify pinned mainnet key matches the single source of truth in teevm-core.
const expectedPinHex = readFileSync(
  new URL("../../rust/teevm-core/src/mainnet_attestation_key.hex", import.meta.url),
  "utf8",
).trim();
const mainnetKey = verify.pinnedAttestationKey();
assert.equal(mainnetKey.length, 1793);
assert.equal(Buffer.from(mainnetKey).toString("hex"), expectedPinHex);
assert.equal(typeof verify.verifyAttestationKey, "undefined");
assert.equal(typeof verify.verifyProof, "undefined");

const valid = pinnedProof();
verify.verifyPublicKeys({
  attestationKey: bytes(vector.attestationKey),
  vk: valid.vk,
  signingNonce: valid.signingNonce,
  canisterId: valid.canisterId,
  keys: valid.publicKeys,
  attestation: valid.attestation,
});
verify.verifyRun({
  committed: valid.committed,
  signatures: valid.signatures,
  publicKeys: valid.publicKeys,
});
assert.equal(verify.verifyPinnedProof(valid), undefined);

// Key rotation list: accepts when signing key is alongside the pinned mainnet key.
const rotated = pinnedProof();
rotated.attestationKeys = [mainnetKey, bytes(vector.attestationKey)];
assert.equal(verify.verifyPinnedProof(rotated), undefined);

const cases = [
  ["default mainnet pin rejects test key", (p) => { delete p.attestationKeys; }, "public_keys attestation did not verify"],
  ["empty attestationKeys fails closed", (p) => { p.attestationKeys = []; }, "public_keys attestation did not verify"],
  ["default mainnet canister id rejects test canister", (p) => { delete p.canisterId; }, "public_keys attestation did not verify"],
  ["other canister", (p) => { p.canisterId = "aaaaa-aa"; }, "public_keys attestation did not verify"],
  ["wrong attestation key", (p) => flip(p.attestationKeys[0], 100), "public_keys attestation did not verify"],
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
      attestationKey: new Uint8Array(),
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

const jspi = typeof WebAssembly.Suspending === "function" ? "present" : "absent";
console.log(`verify node ok: ${cases.length} tampered pinned proofs rejected, JSPI ${jspi}`);
