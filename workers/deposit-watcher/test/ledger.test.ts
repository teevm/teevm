import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
import { Secp256k1KeyIdentity } from "@icp-sdk/core/identity/secp256k1";
import { describe, expect, it } from "vitest";

import { classifyLedgerResult, parseClaimerIdentity } from "../src/ledger";

const TEST_ED25519_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MC4CAQAwBQYDK2VwBCIEIFFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR",
  "-----END PRIVATE KEY-----",
].join("\n");

const TEST_ICP_EXPORT_SECP256K1_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgQF10uYy/0e6lyqFOcOB1",
  "0u4IcWmhdTT7dIJ5Bs96VFGhRANCAAQY83FL9FcJhNqUWavvwwf0PSgndUoFypQ5",
  "rUJymdzA9D7IUNeWZaXtc2c1+9ok/VF3v2zaC67k2jNS/ZnWILJH",
  "-----END PRIVATE KEY-----",
].join("\n");

const TEST_ICP_EXPORT_SECP256K1_PRINCIPAL =
  "hwv67-vpnng-m5rsk-h52h2-j5sld-xhk24-2cmbz-qcbyk-aijmo-7mubr-yqe";

const TEST_SECP256K1_SECRET = new Uint8Array(32).fill(0x11);
const SECP256K1_OID = new Uint8Array([0x2b, 0x81, 0x04, 0x00, 0x0a]);
const P256_OID = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
const EC_PUBLIC_KEY_OID = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);

function encodeDerLength(length: number): Uint8Array {
  if (length < 0x80) {
    return new Uint8Array([length]);
  }
  const octets: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    octets.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return new Uint8Array([0x80 | octets.length, ...octets]);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function derTlv(tag: number, value: Uint8Array): Uint8Array {
  return concatBytes([new Uint8Array([tag]), encodeDerLength(value.length), value]);
}

function encodePem(label: string, der: Uint8Array): string {
  let binary = "";
  for (const byte of der) {
    binary += String.fromCharCode(byte);
  }
  return `-----BEGIN ${label}-----\n${btoa(binary)}\n-----END ${label}-----\n`;
}

function buildEcSec1Der(
  secret: Uint8Array,
  options?: { curveOid?: Uint8Array; uncompressedPublicKey?: Uint8Array },
): Uint8Array {
  const parts: Uint8Array[] = [
    derTlv(0x02, new Uint8Array([1])),
    derTlv(0x04, secret),
  ];
  if (options?.curveOid) {
    parts.push(derTlv(0xa0, derTlv(0x06, options.curveOid)));
  }
  if (options?.uncompressedPublicKey) {
    const bitString = concatBytes([new Uint8Array([0]), options.uncompressedPublicKey]);
    parts.push(derTlv(0xa1, derTlv(0x03, bitString)));
  }
  return derTlv(0x30, concatBytes(parts));
}

function buildSecp256k1Sec1Pem(secret: Uint8Array): string {
  return encodePem("EC PRIVATE KEY", buildEcSec1Der(secret, { curveOid: SECP256K1_OID }));
}

function buildEcPkcs8Pem(
  secret: Uint8Array,
  outerCurveOid: Uint8Array,
  innerOptions?: { curveOid?: Uint8Array; uncompressedPublicKey?: Uint8Array },
): string {
  const algId = derTlv(0x30, concatBytes([derTlv(0x06, EC_PUBLIC_KEY_OID), derTlv(0x06, outerCurveOid)]));
  const innerSec1 = buildEcSec1Der(secret, innerOptions);
  const pkcs8 = derTlv(
    0x30,
    concatBytes([derTlv(0x02, new Uint8Array([0])), algId, derTlv(0x04, innerSec1)]),
  );
  return encodePem("PRIVATE KEY", pkcs8);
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

  it("loads fixed icp identity export secp256k1 PKCS#8 PEM matching its known principal", () => {
    const identity = parseClaimerIdentity(TEST_ICP_EXPORT_SECP256K1_PEM);
    expect(identity.getPrincipal().toText()).toBe(TEST_ICP_EXPORT_SECP256K1_PRINCIPAL);
  });

  it("loads secp256k1 PKCS#8 PEM matching raw 32-byte secret key", () => {
    const expected = Secp256k1KeyIdentity.fromSecretKey(TEST_SECP256K1_SECRET);
    const pubRaw = new Uint8Array(expected.getPublicKey().toRaw());

    const minimalPkcs8 = buildEcPkcs8Pem(TEST_SECP256K1_SECRET, SECP256K1_OID);
    expect(parseClaimerIdentity(minimalPkcs8).getPrincipal().toText()).toBe(expected.getPrincipal().toText());

    const icpExportPkcs8 = buildEcPkcs8Pem(TEST_SECP256K1_SECRET, SECP256K1_OID, {
      uncompressedPublicKey: pubRaw,
    });
    expect(parseClaimerIdentity(icpExportPkcs8).getPrincipal().toText()).toBe(expected.getPrincipal().toText());

    const withInnerCurvePkcs8 = buildEcPkcs8Pem(TEST_SECP256K1_SECRET, SECP256K1_OID, {
      curveOid: SECP256K1_OID,
      uncompressedPublicKey: pubRaw,
    });
    expect(parseClaimerIdentity(withInnerCurvePkcs8).getPrincipal().toText()).toBe(expected.getPrincipal().toText());

    const shortSecret = new Uint8Array(31).fill(0x22);
    const paddedSecret = new Uint8Array(32);
    paddedSecret.set(shortSecret, 1);
    const shortPkcs8 = buildEcPkcs8Pem(shortSecret, SECP256K1_OID);
    expect(parseClaimerIdentity(shortPkcs8).getPrincipal().toText()).toBe(
      Secp256k1KeyIdentity.fromSecretKey(paddedSecret).getPrincipal().toText(),
    );
  });

  it("rejects non-secp256k1 curves and malformed PKCS#8 or SEC1 PEMs", () => {
    const p256Pkcs8 = buildEcPkcs8Pem(TEST_SECP256K1_SECRET, P256_OID);
    expect(() => parseClaimerIdentity(p256Pkcs8)).toThrow("not a valid Ed25519 or secp256k1 PEM key");

    const mismatchedInnerCurve = buildEcPkcs8Pem(TEST_SECP256K1_SECRET, SECP256K1_OID, {
      curveOid: P256_OID,
    });
    expect(() => parseClaimerIdentity(mismatchedInnerCurve)).toThrow(
      "not a valid Ed25519 or secp256k1 PEM key",
    );

    const p256Sec1 = encodePem("EC PRIVATE KEY", buildEcSec1Der(TEST_SECP256K1_SECRET, { curveOid: P256_OID }));
    expect(() => parseClaimerIdentity(p256Sec1)).toThrow("not a valid Ed25519 or secp256k1 PEM key");

    const zeroKeyPkcs8 = buildEcPkcs8Pem(new Uint8Array(32), SECP256K1_OID);
    expect(() => parseClaimerIdentity(zeroKeyPkcs8)).toThrow("not a valid Ed25519 or secp256k1 PEM key");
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
