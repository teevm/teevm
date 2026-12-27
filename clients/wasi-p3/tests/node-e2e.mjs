import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const dir = process.env.TEEVM_JCO_DIR;
const component = await import(pathToFileURL(`${dir}/teevm.js`).href);
const api = component.api;

function bytes(hexText) {
  return Uint8Array.from(Buffer.from(hexText, "hex"));
}

function hex(buf) {
  return Buffer.from(buf).toString("hex");
}

const expectedAttestationKey = process.env.TEEVM_ATTESTATION_KEY;
const pinnedKey = await api.pinnedAttestationKey();
if (hex(pinnedKey) !== expectedAttestationKey) {
  throw new Error("built component does not embed PocketIC's verified attestation key");
}

const guest = readFileSync(process.env.TEEVM_GUEST);
const guestInfo = await api.checkGuest(guest);
if (!(guestInfo.vk instanceof Uint8Array) || guestInfo.vk.length !== 32) {
  throw new Error(`unexpected checkGuest vk length ${guestInfo.vk?.length}`);
}
if (typeof guestInfo.decompressedBytes !== "bigint" || guestInfo.decompressedBytes !== BigInt(guest.length)) {
  throw new Error(`unexpected checkGuest decompressedBytes ${guestInfo.decompressedBytes}`);
}
if (typeof guestInfo.transformedBytes !== "bigint" || guestInfo.transformedBytes <= guestInfo.decompressedBytes) {
  throw new Error(`unexpected checkGuest transformedBytes ${guestInfo.transformedBytes}`);
}
if (typeof guestInfo.initialPages !== "number" || guestInfo.initialPages < 1) {
  throw new Error(`unexpected checkGuest initialPages ${guestInfo.initialPages}`);
}
let invalidGuestRejected = false;
try {
  await api.checkGuest(new Uint8Array([1, 2, 3]));
} catch (error) {
  invalidGuestRejected = /invalid Wasm magic/.test(error?.payload ?? error?.message ?? String(error));
}
if (!invalidGuestRejected) {
  throw new Error("checkGuest accepted invalid Wasm bytes");
}

const schemes = ["ecdsa-secp256k1", "schnorr-secp256k1", "ed25519", "fn-dsa-1024-v0-4-0"];
const caller = await api.open({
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
if (prices.prepare !== 0n) {
  throw new Error(`unexpected prepare price ${prices.prepare}`);
}
if (prices.runIncludedInstructions !== 400000000n) {
  throw new Error(`unexpected run included instructions ${prices.runIncludedInstructions}`);
}
if (prices.runReservation !== 100000000n) {
  throw new Error(`unexpected run reservation ${prices.runReservation}`);
}

const depositAddress = await api.depositAddress();
if (!/^0x[0-9a-fA-F]{40}$/.test(depositAddress)) {
  throw new Error(`unexpected depositAddress ${depositAddress}`);
}
const depositAddressAgain = await api.depositAddress();
if (depositAddressAgain !== depositAddress) {
  throw new Error(`depositAddress not stable: ${depositAddress} vs ${depositAddressAgain}`);
}
const balanceBeforeBadClaim = await api.ledgerBalance();
let badClaimRejected = false;
try {
  await api.claimDeposits(["0x12"]);
} catch (error) {
  badClaimRejected = /0x followed by 64 hex/.test(error?.payload ?? error?.message ?? String(error));
}
if (!badClaimRejected) {
  throw new Error("claimDeposits accepted invalid tx hash");
}
if ((await api.ledgerBalance()) !== balanceBeforeBadClaim) {
  throw new Error("invalid local claimDeposits changed ledger balance");
}

const vk = await api.deploy(guest, false);
if (hex(vk) !== hex(guestInfo.vk)) {
  throw new Error(`deploy vk ${hex(vk)} did not match checkGuest vk ${hex(guestInfo.vk)}`);
}
const vkXz = await api.deployXz(guest);
if (hex(vkXz) !== hex(vk)) {
  throw new Error(`deployXz vk ${hex(vkXz)} did not match deploy vk ${hex(vk)}`);
}

const signingNonce = bytes("51".repeat(32));
const keys = await api.publicKeys(vk, signingNonce, schemes);
await api.verifyPublicKeys({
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

const pinnedProof = {
  canisterId: process.env.TEEVM_CANISTER,
  vk,
  signingNonce,
  publicKeys: ran.publicKeys,
  attestation: ran.attestation,
  committed: ran.committed,
  signatures: ran.signatures,
};
await api.verifyPinnedProof(pinnedProof);

const tampered = Uint8Array.from(ran.committed);
tampered[0] ^= 1;
let rejected = false;
try {
  await api.verifyPinnedProof({ ...pinnedProof, committed: tampered });
} catch (error) {
  rejected = /signature did not verify/.test(error?.payload ?? error?.message ?? String(error));
}
if (!rejected) {
  throw new Error("verifyPinnedProof accepted tampered stdout");
}

await api.open({
  url: process.env.TEEVM_URL,
  canisterId: process.env.TEEVM_CANISTER,
  ledgerId: process.env.TEEVM_UNCONFIGURED_LEDGER,
  identity: { tag: "ed25519", val: bytes("51".repeat(32)) },
  rootKey: bytes(process.env.TEEVM_ROOT_KEY),
});
let notAcceptedRejected = false;
try {
  await api.claimDeposits([`0x${"ab".repeat(32)}`]);
} catch (error) {
  notAcceptedRejected = /Ethereum payments are not configured/.test(error?.payload ?? error?.message ?? String(error));
}
if (!notAcceptedRejected) {
  throw new Error("claimDeposits on unconfigured ledger did not return NotAccepted");
}

component._util.stop();
console.log("node e2e ok");
