import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const dir = process.env.TEEVM_JCO_DIR;
const component = await import(pathToFileURL(`${dir}/teevm.js`).href);
const api = component.api;

function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function bytes(hexText) {
  return Uint8Array.from(Buffer.from(hexText, "hex"));
}

const schemes = ["ecdsa-secp256k1", "schnorr-secp256k1", "ed25519", "fn-dsa-1024-v0-4-0"];
const caller = api.open({
  url: process.env.TEEVM_URL,
  canisterId: process.env.TEEVM_CANISTER,
  ledgerId: process.env.TEEVM_LEDGER,
  identity: { tag: "ed25519", val: bytes("51".repeat(32)) },
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
});
if (!caller) {
  throw new Error("open returned an empty caller");
}

const prices = await api.prices();
if (prices.deployBase !== 70000000n) {
  throw new Error(`unexpected deploy base ${prices.deployBase}`);
}

const guest = readFileSync(process.env.TEEVM_GUEST);
const vk = await api.deploy(guest, false);

const attestation = await api.attestationKey();
const verified = await api.verifyAttestationKey({
  publicKey: attestation.publicKey,
  certificate: attestation.certificate,
  canisterId: process.env.TEEVM_CANISTER,
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
  nowNs: BigInt(Date.now()) * 1000000n,
});
if (hex(verified) !== hex(attestation.publicKey)) {
  throw new Error("offline attestation check changed the key");
}

const signingNonce = bytes("51".repeat(32));
const keys = await api.publicKeys(vk, signingNonce, schemes);
await api.verifyPublicKeys({
  attestationKey: attestation.publicKey,
  vk,
  signingNonce,
  canisterId: process.env.TEEVM_CANISTER,
  keys: keys.keys,
  attestation: keys.attestation,
});

const nonce = bytes("09".repeat(32));
const encryptionKey = await api.prepare(vk, nonce);
if (encryptionKey.length !== 1665) {
  throw new Error(`prepare key length ${encryptionKey.length}`);
}

const plaintext = Buffer.from("hello teevm");
const expected = createHash("sha256").update(plaintext).digest();
const ran = await api.run(vk, plaintext, {
  nonce,
  signingNonce,
  schemes,
  expectedStdout: expected,
});
if (hex(ran.committed) !== hex(expected)) {
  throw new Error("run stdout mismatch");
}
await api.verifyRun({
  committed: ran.committed,
  signatures: ran.signatures,
  publicKeys: ran.publicKeys,
});

const proof = {
  attestationKey: attestation.publicKey,
  certificate: attestation.certificate,
  canisterId: process.env.TEEVM_CANISTER,
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
  nowNs: BigInt(Date.now()) * 1000000n,
  vk,
  signingNonce,
  publicKeys: ran.publicKeys,
  attestation: ran.attestation,
  committed: ran.committed,
  signatures: ran.signatures,
};
await api.verifyProof(proof);
await api.verifyPinnedProof({
  canisterId: process.env.TEEVM_CANISTER,
  attestationKeys: [attestation.publicKey],
  vk,
  signingNonce,
  publicKeys: ran.publicKeys,
  attestation: ran.attestation,
  committed: ran.committed,
  signatures: ran.signatures,
});

// Online pinned session skips attestation_key() and rejects unexpected key swaps.
api.setPinnedAttestationKeys([attestation.publicKey]);
await api.publicKeys(vk, signingNonce, schemes);
api.setPinnedAttestationKeys([api.pinnedAttestationKey()]);
let swapRejected = false;
try {
  await api.publicKeys(vk, signingNonce, schemes);
} catch (error) {
  swapRejected = /attestation did not verify/.test(error?.payload ?? error?.message ?? String(error));
}
if (!swapRejected) {
  throw new Error("pinned session accepted unexpected attestation key");
}
api.useIcCertificateAttestation();

const tampered = Uint8Array.from(ran.committed);
tampered[0] ^= 1;
let rejected = false;
try {
  await api.verifyProof({ ...proof, committed: tampered });
} catch (error) {
  rejected = /signature did not verify/.test(error?.payload ?? error?.message ?? String(error));
}
if (!rejected) {
  throw new Error("verifyProof accepted tampered stdout");
}

component._util.stop();
console.log("node e2e ok");
