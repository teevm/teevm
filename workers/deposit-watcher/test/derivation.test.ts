import { Principal } from "@icp-sdk/core/principal";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import {
  bytesToHex,
  DERIVATION_TAG,
  deriveDepositAddress,
  derivePublicKey,
  hexToBytes,
  parseWatchPrincipal,
  publicKeyToEvmAddress,
} from "../src/derivation";

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

describe("offline deposit address derivation", () => {
  it("matches private-key extended BIP-32 secp256k1 derivation", () => {
    const rootSecret = 0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefn;
    const order = secp256k1.Point.Fn.ORDER;
    const rootPoint = secp256k1.Point.BASE.multiply(rootSecret);
    const rootPub = rootPoint.toBytes(true);
    const rootChainCode = hexToBytes("22".repeat(32), 32);

    const principals = [
      Principal.fromText("thdmq-qqaaa-aaaay-aae4a-cai"),
      Principal.fromUint8Array(new Uint8Array([0x01])),
      Principal.fromUint8Array(new Uint8Array(29).fill(0xab)),
    ];

    for (const principal of principals) {
      const path = [DERIVATION_TAG, principal.toUint8Array()];
      let sk = rootSecret;
      let pt = rootPoint;
      let cc = rootChainCode;
      for (const seg of path) {
        const input = new Uint8Array(33 + seg.length);
        input.set(pt.toBytes(true), 0);
        input.set(seg, 33);
        const digest = hmac(sha512, cc, input);
        const offset = bytesToBigInt(digest.subarray(0, 32));
        expect(offset < order).toBe(true);
        sk = (sk + offset) % order;
        pt = secp256k1.Point.BASE.multiply(sk);
        cc = digest.slice(32, 64);
      }

      const derived = derivePublicKey(rootPub, rootChainCode, path);
      expect(bytesToHex(derived)).toBe(bytesToHex(pt.toBytes(true)));

      const address = deriveDepositAddress(
        bytesToHex(rootPub),
        bytesToHex(rootChainCode),
        principal.toUint8Array(),
      );
      expect(address).toBe(publicKeyToEvmAddress(pt.toBytes(true)));
      expect(address).toMatch(/^0x[0-9a-fA-F]{40}$/);
    }
  });

  it("validates and canonicalizes principals while rejecting anonymous", () => {
    const parsed = parseWatchPrincipal("  thdmq-qqaaa-aaaay-aae4a-cai ");
    expect(parsed.canonical).toBe("thdmq-qqaaa-aaaay-aae4a-cai");
    expect(parsed.bytes.length).toBe(10);

    expect(() => parseWatchPrincipal("")).toThrow("principal is required");
    expect(() => parseWatchPrincipal("not-a-principal")).toThrow("invalid principal");
    expect(() => parseWatchPrincipal("2vxsx-fae")).toThrow("anonymous principal");
  });
});
