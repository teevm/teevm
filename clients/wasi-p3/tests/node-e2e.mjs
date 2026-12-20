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

const attestationKey = bytes(process.env.TEEVM_ATTESTATION_KEY);
const attestationCert = bytes(process.env.TEEVM_ATTESTATION_CERT);
const attestationTimeNs = BigInt(process.env.TEEVM_ATTESTATION_TIME_NS);

const schemes = ["ecdsa-secp256k1", "schnorr-secp256k1", "ed25519", "fn-dsa-1024-v0-4-0"];
const caller = await api.open({
  url: process.env.TEEVM_URL,
  canisterId: process.env.TEEVM_CANISTER,
  ledgerId: process.env.TEEVM_LEDGER,
  identity: { tag: "ed25519", val: bytes("51".repeat(32)) },
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
  attestationKey,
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

// Offline attestation check against the key+certificate verified during setup.
const verified = await api.verifyAttestationKey({
  publicKey: attestationKey,
  certificate: attestationCert,
  canisterId: process.env.TEEVM_CANISTER,
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
  nowNs: attestationTimeNs,
});
if (hex(verified) !== hex(attestationKey)) {
  throw new Error("offline attestation check changed the key");
}

const signingNonce = bytes("51".repeat(32));
const keys = await api.publicKeys(vk, signingNonce, schemes);
await api.verifyPublicKeys({
  attestationKey,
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
  attestationKey,
  certificate: attestationCert,
  canisterId: process.env.TEEVM_CANISTER,
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
  nowNs: attestationTimeNs,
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
  attestationKeys: [attestationKey],
  vk,
  signingNonce,
  publicKeys: ran.publicKeys,
  attestation: ran.attestation,
  committed: ran.committed,
  signatures: ran.signatures,
});

// Unexpected key swap is rejected when pinned to a different key.
const mainnetPin = await api.pinnedAttestationKey();
if (mainnetPin.length !== 1793) {
  throw new Error(`unexpected pinned attestation key length ${mainnetPin.length}`);
}
await api.setPinnedAttestationKeys([mainnetPin]);
let swapRejected = false;
try {
  await api.publicKeys(vk, signingNonce, schemes);
} catch (error) {
  swapRejected = /attestation did not verify/.test(error?.payload ?? error?.message ?? String(error));
}
if (!swapRejected) {
  throw new Error("pinned session accepted unexpected attestation key");
}
await api.setPinnedAttestationKeys([attestationKey]);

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
