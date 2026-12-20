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

/** Fresh copy of the valid run, safe to tamper with. */
function proof() {
  return {
    attestationKey: bytes(vector.attestationKey),
    certificate: bytes(vector.certificate),
    canisterId: vector.canisterId,
    rootKey: bytes(vector.rootKey),
    nowNs: BigInt(vector.nowNs),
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

const valid = proof();
const key = verify.verifyAttestationKey({
  publicKey: valid.attestationKey,
  certificate: valid.certificate,
  canisterId: valid.canisterId,
  rootKey: valid.rootKey,
  nowNs: valid.nowNs,
});
assert.deepEqual(key, valid.attestationKey);
verify.verifyPublicKeys({
  attestationKey: key,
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
assert.equal(verify.verifyProof(valid), undefined);

const stale = BigInt(vector.nowNs) + 5n * 60n * 1_000_000_000n + 1n;
const cases = [
  ["certificate", (p) => flip(p.certificate, -1), "IC certificate did not verify"],
  ["uncovered canister range", (p) => (p.certificate = bytes(vector.uncoveredCertificate)), "IC certificate did not verify"],
  ["mainnet root key", (p) => (p.rootKey = new Uint8Array()), "IC certificate did not verify"],
  ["other canister", (p) => (p.canisterId = "aaaaa-aa"), "IC certificate did not verify"],
  ["stale certificate", (p) => (p.nowNs = stale), "IC certificate did not verify"],
  ["attestation key", (p) => flip(p.attestationKey, 100), "certified data does not bind the attestation key"],
  ["attestation", (p) => flip(p.attestation, 10), "public_keys attestation did not verify"],
  ["public key", (p) => flip(byScheme(p.publicKeys, "ed25519"), 0), "public_keys attestation did not verify"],
  ["vk", (p) => flip(p.vk, 0), "public_keys attestation did not verify"],
  ["signing nonce", (p) => flip(p.signingNonce, 0), "public_keys attestation did not verify"],
  ["falcon signature", (p) => flip(byScheme(p.signatures, "fn-dsa-1024-v0-4-0"), 5), "fn-dsa-1024-v0-4-0 signature did not verify"],
  ["ed25519 signature", (p) => flip(byScheme(p.signatures, "ed25519"), 0), "ed25519 signature did not verify"],
  ["missing signature", (p) => (p.signatures = p.signatures.filter((s) => s.scheme !== "schnorr-secp256k1")), "schnorr-secp256k1 signature did not verify"],
  ["stdout", (p) => flip(p.committed, 0), "ecdsa-secp256k1 signature did not verify"],
  ["duplicate scheme", (p) => p.signatures.push(p.signatures[0]), "duplicate scheme"],
  ["short vk", (p) => (p.vk = p.vk.subarray(1)), "vk must be 32 bytes, got 31"],
];
for (const [name, tamper, payload] of cases) {
  const tampered = proof();
  tamper(tampered);
  rejects(() => verify.verifyProof(tampered), payload, name);
}

const tampered = proof();
flip(tampered.certificate, -1);
flip(tampered.attestation, 10);
flip(tampered.committed, 0);
rejects(
  () =>
    verify.verifyAttestationKey({
      publicKey: tampered.attestationKey,
      certificate: tampered.certificate,
      canisterId: tampered.canisterId,
      rootKey: tampered.rootKey,
      nowNs: tampered.nowNs,
    }),
  "IC certificate did not verify",
  "verifyAttestationKey",
);
rejects(
  () =>
    verify.verifyPublicKeys({
      attestationKey: tampered.attestationKey,
      vk: tampered.vk,
      signingNonce: tampered.signingNonce,
      canisterId: tampered.canisterId,
      keys: tampered.publicKeys,
      attestation: tampered.attestation,
    }),
  "public_keys attestation did not verify",
  "verifyPublicKeys",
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
console.log(`verify node ok: ${cases.length} tampered proofs rejected, JSPI ${jspi}`);
