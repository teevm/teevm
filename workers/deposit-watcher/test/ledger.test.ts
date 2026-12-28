import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
import { Secp256k1KeyIdentity } from "@icp-sdk/core/identity/secp256k1";
import { describe, expect, it } from "vitest";

import { classifyLedgerResult, parseClaimerIdentity } from "../src/ledger";

const TEST_ED25519_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MC4CAQAwBQYDK2VwBCIEIFFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR",
  "-----END PRIVATE KEY-----",
].join("\n");

const TEST_SECP256K1_SECRET = new Uint8Array(32).fill(0x11);

function buildSecp256k1Sec1Pem(secret: Uint8Array): string {
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x01, 0x04, 0x20,
  ]);
  const suffix = new Uint8Array([
    0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a,
  ]);
  const der = new Uint8Array(prefix.length + secret.length + suffix.length);
  der.set(prefix, 0);
  der.set(secret, prefix.length);
  der.set(suffix, prefix.length + secret.length);
  let binary = "";
  for (const byte of der) {
    binary += String.fromCharCode(byte);
  }
  return `-----BEGIN EC PRIVATE KEY-----\n${btoa(binary)}\n-----END EC PRIVATE KEY-----\n`;
}

describe("claimer identity and ledger result classification", () => {
  it("loads Ed25519 PKCS#8 PEM matching raw 32-byte seed", () => {
    const identity = parseClaimerIdentity(TEST_ED25519_PEM);
    const expected = Ed25519KeyIdentity.fromSecretKey(new Uint8Array(32).fill(0x51));
    expect(identity.getPrincipal().toText()).toBe(expected.getPrincipal().toText());
  });

  it("loads secp256k1 SEC1 PEM matching raw 32-byte secret key", () => {
    const pem = buildSecp256k1Sec1Pem(TEST_SECP256K1_SECRET);
    const identity = parseClaimerIdentity(pem);
    const expected = Secp256k1KeyIdentity.fromSecretKey(TEST_SECP256K1_SECRET);
    expect(identity.getPrincipal().toText()).toBe(expected.getPrincipal().toText());
  });

  it("rejects empty or invalid PEM without leaking secret material", () => {
    expect(() => parseClaimerIdentity("")).toThrow("not configured");
    const bogus = "-----BEGIN PRIVATE KEY-----\nSECRET_MATERIAL_DO_NOT_ECHO\n-----END PRIVATE KEY-----";
    try {
      parseClaimerIdentity(bogus);
      expect.unreachable("expected invalid PEM to throw");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      expect(message).not.toContain("SECRET_MATERIAL_DO_NOT_ECHO");
    }
    expect(() => parseClaimerIdentity("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----")).toThrow();
  });

  it("classifies every DelegatedPurchaseResult variant", () => {
    expect(classifyLedgerResult({ Ok: { credited: 1_000_000_000n } })).toEqual({
      kind: "credited",
      credited: "1000000000",
    });
    expect(classifyLedgerResult({ Err: { NothingToClaim: null } })).toEqual({
      kind: "nothing_to_claim",
    });
    expect(classifyLedgerResult({ Err: { PurchaseTooSmall: 500_000_000n } })).toEqual({
      kind: "below_minimum",
      amount: "500000000",
    });
    expect(classifyLedgerResult({ Err: { PaymentFailed: "rpc timeout" } })).toEqual({
      kind: "retryable_error",
      message: "rpc timeout",
    });
    expect(
      classifyLedgerResult({ Err: { PaymentFailed: "too many delegated claims; try again later" } }),
    ).toEqual({
      kind: "rate_limited",
      message: "too many delegated claims; try again later",
    });
    expect(
      classifyLedgerResult({ Err: { PaymentFailed: "too many delegated claims for account; try again later" } }),
    ).toEqual({
      kind: "rate_limited",
      message: "too many delegated claims for account; try again later",
    });
    expect(classifyLedgerResult({ Err: { Unauthorized: "not claimer" } })).toEqual({
      kind: "permanent_error",
      message: "unauthorized: not claimer",
    });
    expect(classifyLedgerResult({ Err: { InvalidArgument: "bad hash" } })).toEqual({
      kind: "permanent_error",
      message: "invalid argument: bad hash",
    });
    expect(classifyLedgerResult({ Err: { NotAccepted: "disabled" } })).toEqual({
      kind: "permanent_error",
      message: "not accepted: disabled",
    });
    expect(classifyLedgerResult({ Err: { NoAccount: null } })).toEqual({
      kind: "permanent_error",
      message: "no account",
    });
  });
});
