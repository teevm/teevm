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

const ED25519_PKCS8_OID_AND_KEY_PREFIX = new Uint8Array([
  0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function decodePemBody(pem: string): Uint8Array | null {
  const match = pem.match(/-----BEGIN [A-Z0-9 ]+-----([\s\S]+?)-----END [A-Z0-9 ]+-----/);
  if (!match || !match[1]) {
    return null;
  }
  const base64 = match[1].replace(/\s+/g, "");
  if (base64.length === 0) {
    return null;
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function tryExtractEd25519Seed(der: Uint8Array): Uint8Array | null {
  const needle = ED25519_PKCS8_OID_AND_KEY_PREFIX;
  for (let offset = 0; offset + needle.length + 32 <= der.length; offset += 1) {
    let matches = true;
    for (let i = 0; i < needle.length; i += 1) {
      if (der[offset + i] !== needle[i]) {
        matches = false;
        break;
      }
    }
    if (matches) {
      return der.slice(offset + needle.length, offset + needle.length + 32);
    }
  }
  return null;
}

export function parseClaimerIdentity(pem: string): SignIdentity {
  const trimmed = pem.trim();
  if (trimmed.length === 0) {
    throw new Error("claimer identity secret is not configured");
  }
  const der = decodePemBody(trimmed);
  if (der) {
    const ed25519Seed = tryExtractEd25519Seed(der);
    if (ed25519Seed) {
      return Ed25519KeyIdentity.fromSecretKey(ed25519Seed);
    }
  }
  try {
    return Secp256k1KeyIdentity.fromPem(trimmed);
  } catch {
    throw new Error("claimer identity secret is not a valid Ed25519 or secp256k1 PEM key");
  }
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
