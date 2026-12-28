import { Actor, HttpAgent, type SignIdentity } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
import { Secp256k1KeyIdentity } from "@icp-sdk/core/identity/secp256k1";
import { Principal } from "@icp-sdk/core/principal";

import type { ChainName } from "./alchemy.ts";
import { hexToBytes } from "./derivation.ts";

export type DelegatedClaimOutcome =
  | { kind: "credited"; credited: string }
  | { kind: "nothing_to_claim" }
  | { kind: "below_minimum"; amount: string }
  | { kind: "rate_limited"; message: string }
  | { kind: "retryable_error"; message: string }
  | { kind: "permanent_error"; message: string };

const ED25519_OID = new Uint8Array([0x2b, 0x65, 0x70]);
const EC_PUBLIC_KEY_OID = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
const SECP256K1_OID = new Uint8Array([0x2b, 0x81, 0x04, 0x00, 0x0a]);

interface DerElement {
  tag: number;
  value: Uint8Array;
  nextOffset: number;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

function readDerElement(bytes: Uint8Array, offset: number): DerElement | null {
  if (offset + 2 > bytes.length) {
    return null;
  }
  const tag = bytes[offset]!;
  const firstLen = bytes[offset + 1]!;
  let length = 0;
  let valueStart = offset + 2;
  if ((firstLen & 0x80) === 0) {
    length = firstLen;
  } else {
    const numOctets = firstLen & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > bytes.length) {
      return null;
    }
    if (bytes[offset + 2] === 0) {
      return null;
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = length * 256 + bytes[offset + 2 + i]!;
    }
    if (length < 0x80) {
      return null;
    }
    valueStart = offset + 2 + numOctets;
  }
  if (valueStart + length > bytes.length) {
    return null;
  }
  return {
    tag,
    value: bytes.subarray(valueStart, valueStart + length),
    nextOffset: valueStart + length,
  };
}

function decodePem(pem: string): { label: string; der: Uint8Array } | null {
  const match = pem.match(/^-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END ([A-Z0-9 ]+)-----$/);
  if (!match || !match[1] || !match[2] || match[1] !== match[3]) {
    return null;
  }
  const base64 = match[2].replace(/\s+/g, "");
  if (base64.length === 0) {
    return null;
  }
  let binary: string;
  try {
    binary = atob(base64);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return { label: match[1], der: bytes };
}

function extractSecp256k1SecretFromSec1Der(der: Uint8Array, requireCurve: boolean): Uint8Array | null {
  const seq = readDerElement(der, 0);
  if (!seq || seq.tag !== 0x30 || seq.nextOffset !== der.length) {
    return null;
  }
  const version = readDerElement(seq.value, 0);
  if (!version || version.tag !== 0x02 || version.value.length !== 1 || version.value[0] !== 1) {
    return null;
  }
  const privateKey = readDerElement(seq.value, version.nextOffset);
  if (!privateKey || privateKey.tag !== 0x04 || privateKey.value.length === 0 || privateKey.value.length > 32) {
    return null;
  }
  let offset = privateKey.nextOffset;
  let seenCurve = false;
  let seenPublicKey = false;
  while (offset < seq.value.length) {
    const field = readDerElement(seq.value, offset);
    if (!field) {
      return null;
    }
    if (field.tag === 0xa0) {
      if (seenCurve || seenPublicKey) {
        return null;
      }
      const curveOid = readDerElement(field.value, 0);
      if (
        !curveOid ||
        curveOid.tag !== 0x06 ||
        curveOid.nextOffset !== field.value.length ||
        !bytesEqual(curveOid.value, SECP256K1_OID)
      ) {
        return null;
      }
      seenCurve = true;
    } else if (field.tag === 0xa1) {
      if (seenPublicKey) {
        return null;
      }
      const publicKey = readDerElement(field.value, 0);
      if (!publicKey || publicKey.tag !== 0x03 || publicKey.nextOffset !== field.value.length) {
        return null;
      }
      seenPublicKey = true;
    } else {
      return null;
    }
    offset = field.nextOffset;
  }
  if (requireCurve && !seenCurve) {
    return null;
  }
  const secret = new Uint8Array(32);
  secret.set(privateKey.value, 32 - privateKey.value.length);
  return secret;
}

function parsePkcs8Der(der: Uint8Array): SignIdentity | null {
  const seq = readDerElement(der, 0);
  if (!seq || seq.tag !== 0x30 || seq.nextOffset !== der.length) {
    return null;
  }
  const version = readDerElement(seq.value, 0);
  if (
    !version ||
    version.tag !== 0x02 ||
    version.value.length !== 1 ||
    (version.value[0] !== 0 && version.value[0] !== 1)
  ) {
    return null;
  }
  const algorithm = readDerElement(seq.value, version.nextOffset);
  if (!algorithm || algorithm.tag !== 0x30) {
    return null;
  }
  const algOid = readDerElement(algorithm.value, 0);
  if (!algOid || algOid.tag !== 0x06) {
    return null;
  }
  let algParams: DerElement | null = null;
  if (algOid.nextOffset < algorithm.value.length) {
    algParams = readDerElement(algorithm.value, algOid.nextOffset);
    if (!algParams || algParams.nextOffset !== algorithm.value.length) {
      return null;
    }
  }
  const privateKey = readDerElement(seq.value, algorithm.nextOffset);
  if (!privateKey || privateKey.tag !== 0x04) {
    return null;
  }
  let offset = privateKey.nextOffset;
  let seenAttributes = false;
  let seenPublicKey = false;
  while (offset < seq.value.length) {
    const trailing = readDerElement(seq.value, offset);
    if (!trailing) {
      return null;
    }
    if (trailing.tag === 0xa0) {
      if (seenAttributes || seenPublicKey) {
        return null;
      }
      seenAttributes = true;
    } else if (trailing.tag === 0x81 || trailing.tag === 0xa1) {
      if (seenPublicKey) {
        return null;
      }
      seenPublicKey = true;
    } else {
      return null;
    }
    offset = trailing.nextOffset;
  }

  if (bytesEqual(algOid.value, ED25519_OID)) {
    if (algParams !== null) {
      return null;
    }
    const innerSeed = readDerElement(privateKey.value, 0);
    if (
      !innerSeed ||
      innerSeed.tag !== 0x04 ||
      innerSeed.nextOffset !== privateKey.value.length ||
      innerSeed.value.length !== 32
    ) {
      return null;
    }
    return Ed25519KeyIdentity.fromSecretKey(innerSeed.value.slice());
  }

  if (bytesEqual(algOid.value, EC_PUBLIC_KEY_OID)) {
    if (!algParams || algParams.tag !== 0x06 || !bytesEqual(algParams.value, SECP256K1_OID)) {
      return null;
    }
    const secret = extractSecp256k1SecretFromSec1Der(privateKey.value, false);
    if (!secret) {
      return null;
    }
    return Secp256k1KeyIdentity.fromSecretKey(secret);
  }

  return null;
}

export function parseClaimerIdentity(pem: string): SignIdentity {
  const trimmed = pem.trim();
  if (trimmed.length === 0) {
    throw new Error("claimer identity secret is not configured");
  }
  try {
    const decoded = decodePem(trimmed);
    if (decoded) {
      if (decoded.label === "PRIVATE KEY") {
        const identity = parsePkcs8Der(decoded.der);
        if (identity) {
          return identity;
        }
      } else if (decoded.label === "EC PRIVATE KEY") {
        const secret = extractSecp256k1SecretFromSec1Der(decoded.der, true);
        if (secret) {
          return Secp256k1KeyIdentity.fromSecretKey(secret);
        }
      }
    }
  } catch {
    throw new Error("claimer identity secret is not a valid Ed25519 or secp256k1 PEM key");
  }
  throw new Error("claimer identity secret is not a valid Ed25519 or secp256k1 PEM key");
}

type CandidPaymentChain = { Ethereum: null } | { Base: null };

interface CandidClaimDepositsForRequest {
  account: Principal;
  chain: CandidPaymentChain;
  tx_hashes: string[];
}

type CandidLedgerError =
  | { Unauthorized: string }
  | { InvalidArgument: string }
  | { NoAccount: null }
  | { NotAccepted: string }
  | { PaymentFailed: string }
  | { NothingToClaim: null }
  | { PurchaseTooSmall: bigint };

type CandidDelegatedPurchaseResult =
  | { Ok: { credited: bigint } }
  | { Err: CandidLedgerError };

type CandidCreditedDepositsResult =
  | { Ok: string[] }
  | { Err: CandidLedgerError };

interface LedgerActor {
  claim_deposits_for_on: (request: CandidClaimDepositsForRequest) => Promise<CandidDelegatedPurchaseResult>;
  credited_deposits_for: (request: CandidClaimDepositsForRequest) => Promise<CandidCreditedDepositsResult>;
}

const ledgerIdlFactory: IDL.InterfaceFactory = ({ IDL: idl }) => {
  const PaymentChain = idl.Variant({
    Ethereum: idl.Null,
    Base: idl.Null,
  });
  const ClaimDepositsForRequest = idl.Record({
    account: idl.Principal,
    chain: PaymentChain,
    tx_hashes: idl.Vec(idl.Text),
  });
  const DelegatedPurchase = idl.Record({
    credited: idl.Nat,
  });
  const LedgerError = idl.Variant({
    Unauthorized: idl.Text,
    InvalidArgument: idl.Text,
    NoAccount: idl.Null,
    NotAccepted: idl.Text,
    PaymentFailed: idl.Text,
    NothingToClaim: idl.Null,
    PurchaseTooSmall: idl.Nat,
  });
  const DelegatedPurchaseResult = idl.Variant({
    Ok: DelegatedPurchase,
    Err: LedgerError,
  });
  const CreditedDepositsResult = idl.Variant({
    Ok: idl.Vec(idl.Text),
    Err: LedgerError,
  });
  return idl.Service({
    claim_deposits_for_on: idl.Func([ClaimDepositsForRequest], [DelegatedPurchaseResult], []),
    credited_deposits_for: idl.Func([ClaimDepositsForRequest], [CreditedDepositsResult], ["query"]),
  });
};

export function classifyLedgerResult(result: CandidDelegatedPurchaseResult): DelegatedClaimOutcome {
  if ("Ok" in result) {
    return {
      kind: "credited",
      credited: result.Ok.credited.toString(),
    };
  }
  const err = result.Err;
  if ("NothingToClaim" in err) {
    return { kind: "nothing_to_claim" };
  }
  if ("PurchaseTooSmall" in err) {
    return { kind: "below_minimum", amount: err.PurchaseTooSmall.toString() };
  }
  if ("PaymentFailed" in err) {
    if (err.PaymentFailed.toLowerCase().includes("too many delegated claims")) {
      return { kind: "rate_limited", message: err.PaymentFailed };
    }
    return { kind: "retryable_error", message: err.PaymentFailed };
  }
  if ("Unauthorized" in err) {
    return { kind: "permanent_error", message: `unauthorized: ${err.Unauthorized}` };
  }
  if ("InvalidArgument" in err) {
    return { kind: "permanent_error", message: `invalid argument: ${err.InvalidArgument}` };
  }
  if ("NotAccepted" in err) {
    return { kind: "permanent_error", message: `not accepted: ${err.NotAccepted}` };
  }
  if ("NoAccount" in err) {
    return { kind: "permanent_error", message: "no account" };
  }
  const exhaustive: never = err;
  throw new Error(`unexpected ledger error variant: ${String(exhaustive)}`);
}

function createLedgerActor(params: {
  host: string;
  rootKeyHex: string;
  ledgerCanisterId: string;
  claimerPem: string;
}): LedgerActor {
  const identity = parseClaimerIdentity(params.claimerPem);
  const rootKey = params.rootKeyHex.trim() ? hexToBytes(params.rootKeyHex) : undefined;
  const agent = HttpAgent.createSync({
    host: params.host,
    identity,
    ...(rootKey ? { rootKey } : {}),
  });
  return Actor.createActor<LedgerActor>(ledgerIdlFactory, {
    agent,
    canisterId: params.ledgerCanisterId,
  });
}

export async function claimDepositsForOn(params: {
  host: string;
  rootKeyHex: string;
  ledgerCanisterId: string;
  claimerPem: string;
  account: string;
  chain: ChainName;
  txHashes: string[];
}): Promise<DelegatedClaimOutcome> {
  const actor = createLedgerActor(params);
  const chainVariant: CandidPaymentChain =
    params.chain === "Ethereum" ? { Ethereum: null } : { Base: null };
  const result = await actor.claim_deposits_for_on({
    account: Principal.fromText(params.account),
    chain: chainVariant,
    tx_hashes: params.txHashes,
  });
  return classifyLedgerResult(result);
}

export async function creditedDepositsFor(params: {
  host: string;
  rootKeyHex: string;
  ledgerCanisterId: string;
  claimerPem: string;
  account: string;
  chain: ChainName;
  txHashes: string[];
}): Promise<string[]> {
  const actor = createLedgerActor(params);
  const chainVariant: CandidPaymentChain =
    params.chain === "Ethereum" ? { Ethereum: null } : { Base: null };
  const result = await actor.credited_deposits_for({
    account: Principal.fromText(params.account),
    chain: chainVariant,
    tx_hashes: params.txHashes,
  });
  if ("Ok" in result) {
    return result.Ok.map((hash) => hash.trim().toLowerCase());
  }
  const err = result.Err;
  if ("Unauthorized" in err) {
    throw new Error(`unauthorized: ${err.Unauthorized}`);
  }
  if ("InvalidArgument" in err) {
    throw new Error(`invalid argument: ${err.InvalidArgument}`);
  }
  if ("NotAccepted" in err) {
    throw new Error(`not accepted: ${err.NotAccepted}`);
  }
  if ("PaymentFailed" in err) {
    throw new Error(err.PaymentFailed);
  }
  throw new Error(`unexpected credited_deposits_for error: ${JSON.stringify(err)}`);
}
