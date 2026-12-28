import { Principal } from "@icp-sdk/core/principal";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

const TEXT_ENCODER = new TextEncoder();

export const DERIVATION_TAG = TEXT_ENCODER.encode("eth-deposit");

const CURVE_ORDER = secp256k1.Point.Fn.ORDER;

export function hexToBytes(hex: string, expectedLength?: number): Uint8Array {
  const trimmed = hex.trim();
  const body = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (body.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(body)) {
    throw new Error("invalid hex string");
  }
  const byteLength = body.length / 2;
  if (expectedLength !== undefined && byteLength !== expectedLength) {
    throw new Error(`expected ${expectedLength} bytes, got ${byteLength}`);
  }
  const bytes = new Uint8Array(byteLength);
  for (let i = 0; i < byteLength; i += 1) {
    bytes[i] = Number.parseInt(body.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

function concatBytes(left: Uint8Array, right: Uint8Array): Uint8Array {
  const out = new Uint8Array(left.length + right.length);
  out.set(left, 0);
  out.set(right, left.length);
  return out;
}

function ckd(index: Uint8Array, input: Uint8Array, chainCode: Uint8Array): { nextChainCode: Uint8Array; offset: bigint } {
  let currentInput = input;
  for (;;) {
    const digest = hmac(sha512, chainCode, concatBytes(currentInput, index));
    const offset = bytesToBigInt(digest.subarray(0, 32));
    const nextChainCode = digest.slice(32, 64);
    if (offset < CURVE_ORDER) {
      return { nextChainCode, offset };
    }
    const retryInput = new Uint8Array(33);
    retryInput[0] = 0x01;
    retryInput.set(nextChainCode, 1);
    currentInput = retryInput;
  }
}

export function derivePublicKey(
  rootPublicKey: Uint8Array,
  rootChainCode: Uint8Array,
  path: readonly Uint8Array[],
): Uint8Array {
  if (rootPublicKey.length !== 33) {
    throw new Error(`expected 33-byte compressed secp256k1 public key, got ${rootPublicKey.length}`);
  }
  if (rootChainCode.length !== 32) {
    throw new Error(`expected 32-byte chain code, got ${rootChainCode.length}`);
  }

  let point = secp256k1.Point.fromBytes(rootPublicKey);
  let chainCode: Uint8Array = rootChainCode.slice();

  for (const segment of path) {
    let ckdInput: Uint8Array = point.toBytes(true);
    for (;;) {
      const { nextChainCode, offset } = ckd(segment, ckdInput, chainCode);
      const nextPoint = offset === 0n ? point : point.add(secp256k1.Point.BASE.multiply(offset));
      if (!nextPoint.equals(secp256k1.Point.ZERO)) {
        point = nextPoint;
        chainCode = nextChainCode;
        break;
      }
      const retryInput = new Uint8Array(33);
      retryInput[0] = 0x01;
      retryInput.set(nextChainCode, 1);
      ckdInput = retryInput;
    }
  }

  return point.toBytes(true);
}

export function eip55Checksum(addressBytes: Uint8Array): string {
  if (addressBytes.length !== 20) {
    throw new Error(`expected 20-byte address, got ${addressBytes.length}`);
  }
  const lower = bytesToHex(addressBytes);
  const hash = bytesToHex(keccak_256(TEXT_ENCODER.encode(lower)));
  let checksummed = "0x";
  for (let i = 0; i < lower.length; i += 1) {
    const ch = lower.charAt(i);
    const nibble = Number.parseInt(hash.charAt(i), 16);
    checksummed += ch >= "a" && ch <= "f" && nibble >= 8 ? ch.toUpperCase() : ch;
  }
  return checksummed;
}

export function publicKeyToEvmAddress(sec1PublicKey: Uint8Array): string {
  const uncompressed = secp256k1.Point.fromBytes(sec1PublicKey).toBytes(false);
  const digest = keccak_256(uncompressed.subarray(1));
  return eip55Checksum(digest.subarray(12, 32));
}

export function deriveDepositAddress(
  rootPublicKeyHex: string,
  rootChainCodeHex: string,
  principalBytes: Uint8Array,
): string {
  const rootPublicKey = hexToBytes(rootPublicKeyHex, 33);
  const rootChainCode = hexToBytes(rootChainCodeHex, 32);
  const derivedKey = derivePublicKey(rootPublicKey, rootChainCode, [DERIVATION_TAG, principalBytes]);
  return publicKeyToEvmAddress(derivedKey);
}

export function parseWatchPrincipal(text: string): { canonical: string; bytes: Uint8Array } {
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    throw new Error("principal is required");
  }
  let parsed: Principal;
  try {
    parsed = Principal.fromText(trimmed);
  } catch {
    throw new Error("invalid principal");
  }
  if (parsed.isAnonymous()) {
    throw new Error("anonymous principal cannot have a deposit address");
  }
  return {
    canonical: parsed.toText(),
    bytes: parsed.toUint8Array(),
  };
}
