import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";

import type { ChainName } from "./alchemy";
import { bytesToHex, parseWatchPrincipal } from "./derivation";
import { claimDepositsForOn, type DelegatedClaimOutcome } from "./ledger";

const TEXT_ENCODER = new TextEncoder();
const TX_HASH_PATTERN = /^0x[0-9a-f]{64}$/;
export const MAX_CLAIM_TRANSACTIONS = 20;
const DEFAULT_FINALITY_DELAY_SECONDS = 900;
const DEFAULT_LATE_FINALITY_RETRY_SECONDS = 300;
const DEFAULT_RATE_LIMIT_RETRY_DELAY_SECONDS = 60;
const DEFAULT_RATE_LIMIT_MAX_RETRIES = 28;
const MAX_RATE_LIMIT_BACKOFF_SECONDS = 3600;

export interface PendingTransferEntry {
  txHash: string;
  amountBaseUnits: string | null;
}

interface PendingTransferRecord {
  entries: PendingTransferEntry[];
}

export interface DepositClaimParams {
  chain: ChainName;
  principal: string;
  txHashes: string[];
}

export type DepositClaimWorkflowResult =
  | { status: "credited"; credited: string }
  | { status: "below_minimum"; amount: string }
  | { status: "nothing_to_claim" };

type ClaimStepResult =
  | DepositClaimWorkflowResult
  | { status: "rate_limited"; message: string };

export function pendingTransfersKey(chain: ChainName, principal: string): string {
  return `pending:${chain}:${principal}`;
}

export async function loadPendingTransfers(
  kv: KVNamespace,
  chain: ChainName,
  principal: string,
): Promise<PendingTransferEntry[]> {
  const record = await kv.get<PendingTransferRecord>(pendingTransfersKey(chain, principal), "json");
  if (!record || !Array.isArray(record.entries)) {
    return [];
  }
  const valid: PendingTransferEntry[] = [];
  const seen = new Set<string>();
  for (const item of record.entries) {
    if (typeof item !== "object" || item === null || typeof item.txHash !== "string") {
      continue;
    }
    const txHash = item.txHash.trim().toLowerCase();
    if (!TX_HASH_PATTERN.test(txHash) || seen.has(txHash)) {
      continue;
    }
    seen.add(txHash);
    const amountBaseUnits =
      typeof item.amountBaseUnits === "string" && /^\d+$/.test(item.amountBaseUnits)
        ? item.amountBaseUnits
        : null;
    valid.push({ txHash, amountBaseUnits });
  }
  return valid.slice(-MAX_CLAIM_TRANSACTIONS);
}

export function mergePendingTransfers(
  existing: readonly PendingTransferEntry[],
  incoming: readonly PendingTransferEntry[],
): PendingTransferEntry[] {
  const byHash = new Map<string, PendingTransferEntry>();
  for (const entry of existing) {
    const txHash = entry.txHash.trim().toLowerCase();
    if (TX_HASH_PATTERN.test(txHash)) {
      byHash.set(txHash, { txHash, amountBaseUnits: entry.amountBaseUnits });
    }
  }
  for (const entry of incoming) {
    const txHash = entry.txHash.trim().toLowerCase();
    if (!TX_HASH_PATTERN.test(txHash)) {
      continue;
    }
    const prev = byHash.get(txHash);
    const amountBaseUnits = entry.amountBaseUnits ?? prev?.amountBaseUnits ?? null;
    byHash.delete(txHash);
    byHash.set(txHash, { txHash, amountBaseUnits });
  }
  return [...byHash.values()].slice(-MAX_CLAIM_TRANSACTIONS);
}

export async function savePendingTransfers(
  kv: KVNamespace,
  chain: ChainName,
  principal: string,
  entries: readonly PendingTransferEntry[],
): Promise<void> {
  const key = pendingTransfersKey(chain, principal);
  if (entries.length === 0) {
    await kv.delete(key);
    return;
  }
  await kv.put(key, JSON.stringify({ entries: entries.slice(-MAX_CLAIM_TRANSACTIONS) }));
}

export async function removePendingTransfers(
  kv: KVNamespace,
  chain: ChainName,
  principal: string,
  claimedHashes: readonly string[],
): Promise<void> {
  const existing = await loadPendingTransfers(kv, chain, principal);
  if (existing.length === 0) {
    return;
  }
  const toRemove = new Set(claimedHashes.map((h) => h.trim().toLowerCase()));
  const remaining = existing.filter((entry) => !toRemove.has(entry.txHash));
  await savePendingTransfers(kv, chain, principal, remaining);
}

export function normalizeClaimTxHashes(txHashes: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const raw of txHashes) {
    const normalized = raw.trim().toLowerCase();
    if (!TX_HASH_PATTERN.test(normalized)) {
      throw new NonRetryableError("invalid transaction hash");
    }
    unique.add(normalized);
  }
  const sorted = [...unique].sort();
  if (sorted.length === 0 || sorted.length > MAX_CLAIM_TRANSACTIONS) {
    throw new NonRetryableError("invalid transaction hash batch size");
  }
  return sorted;
}

export async function workflowInstanceId(
  chain: ChainName,
  txHashes: readonly string[],
  principal: string,
): Promise<string> {
  const sorted = normalizeClaimTxHashes(txHashes);
  const canonical = `${chain}:${sorted.join(",")}:${principal}`;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(canonical)));
  return `claim-${chain.toLowerCase()}-${bytesToHex(digest).slice(0, 48)}`;
}

function parseNonNegativeSeconds(raw: string | undefined, fallback: number): number {
  if (!raw || raw.trim().length === 0) {
    return fallback;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallback;
  }
  return parsed;
}

function finalityDelaySeconds(env: Env, chain: ChainName): number {
  switch (chain) {
    case "Ethereum":
      return parseNonNegativeSeconds(env.ETH_FINALITY_DELAY_SECONDS, DEFAULT_FINALITY_DELAY_SECONDS);
    case "Base":
      return parseNonNegativeSeconds(env.BASE_FINALITY_DELAY_SECONDS, DEFAULT_FINALITY_DELAY_SECONDS);
    default: {
      const exhaustive: never = chain;
      throw new NonRetryableError(`unsupported chain: ${String(exhaustive)}`);
    }
  }
}

function assertValidParams(params: DepositClaimParams): { chain: ChainName; principal: string; txHashes: string[] } {
  if (params.chain !== "Ethereum" && params.chain !== "Base") {
    throw new NonRetryableError("invalid chain");
  }
  let parsedPrincipal: { canonical: string; bytes: Uint8Array };
  try {
    parsedPrincipal = parseWatchPrincipal(params.principal);
  } catch (error) {
    throw new NonRetryableError(error instanceof Error ? error.message : "invalid principal");
  }
  if (!Array.isArray(params.txHashes)) {
    throw new NonRetryableError("invalid transaction hashes");
  }
  const txHashes = normalizeClaimTxHashes(params.txHashes);
  return {
    chain: params.chain,
    principal: parsedPrincipal.canonical,
    txHashes,
  };
}

function handleClaimOutcome(outcome: DelegatedClaimOutcome): ClaimStepResult {
  switch (outcome.kind) {
    case "credited":
      return { status: "credited", credited: outcome.credited };
    case "below_minimum":
      return { status: "below_minimum", amount: outcome.amount };
    case "nothing_to_claim":
      return { status: "nothing_to_claim" };
    case "rate_limited":
      return { status: "rate_limited", message: outcome.message };
    case "retryable_error":
      throw new Error(outcome.message);
    case "permanent_error":
      throw new NonRetryableError(outcome.message);
    default: {
      const exhaustive: never = outcome;
      throw new NonRetryableError(`unexpected claim outcome: ${String(exhaustive)}`);
    }
  }
}

function rateLimitBackoffSeconds(baseSeconds: number, attempt: number): number {
  const scaled = baseSeconds * 2 ** Math.min(attempt, 10);
  return Math.min(scaled, MAX_RATE_LIMIT_BACKOFF_SECONDS);
}

export class DepositClaimWorkflow extends WorkflowEntrypoint<Env, DepositClaimParams> {
  async run(
    event: WorkflowEvent<DepositClaimParams>,
    step: WorkflowStep,
  ): Promise<DepositClaimWorkflowResult> {
    const params = assertValidParams(event.payload);
    const delaySeconds = finalityDelaySeconds(this.env, params.chain);
    if (delaySeconds > 0) {
      await step.sleep("wait-for-finality", `${delaySeconds} seconds`);
    }

    const executeClaim = async (): Promise<ClaimStepResult> => {
      const outcome = await claimDepositsForOn({
        host: this.env.IC_HOST || "https://ic0.app",
        rootKeyHex: this.env.IC_ROOT_KEY || "",
        ledgerCanisterId: this.env.LEDGER_CANISTER_ID,
        claimerPem: this.env.CLAIMER_IDENTITY_PEM,
        account: params.principal,
        chain: params.chain,
        txHashes: params.txHashes,
      });
      return handleClaimOutcome(outcome);
    };

    const stepConfig = {
      retries: {
        limit: 6,
        delay: "60 seconds" as const,
        backoff: "exponential" as const,
      },
      timeout: "2 minutes" as const,
    };

    const lateRetrySeconds = parseNonNegativeSeconds(
      this.env.LATE_FINALITY_RETRY_DELAY_SECONDS,
      DEFAULT_LATE_FINALITY_RETRY_SECONDS,
    );
    const rateLimitBaseSeconds = parseNonNegativeSeconds(
      this.env.RATE_LIMIT_RETRY_DELAY_SECONDS,
      DEFAULT_RATE_LIMIT_RETRY_DELAY_SECONDS,
    );
    const maxRateLimitRetries = parseNonNegativeSeconds(
      this.env.RATE_LIMIT_MAX_RETRIES,
      DEFAULT_RATE_LIMIT_MAX_RETRIES,
    );

    let lateFinalityRetried = false;
    let rateLimitAttempts = 0;

    for (let attempt = 0; ; attempt += 1) {
      const stepName = attempt === 0 ? "claim-deposits-for-on" : `claim-deposits-for-on-${attempt}`;
      const result = await step.do(stepName, stepConfig, executeClaim);

      switch (result.status) {
        case "credited":
          await step.do("clear-pending-transfers", async () => {
            await removePendingTransfers(this.env.WATCHED_ADDRESSES, params.chain, params.principal, params.txHashes);
          });
          return result;
        case "below_minimum":
          await step.do("record-pending-transfers", async () => {
            const existing = await loadPendingTransfers(this.env.WATCHED_ADDRESSES, params.chain, params.principal);
            const incoming = params.txHashes.map((txHash) => ({ txHash, amountBaseUnits: null }));
            const merged = mergePendingTransfers(existing, incoming);
            await savePendingTransfers(this.env.WATCHED_ADDRESSES, params.chain, params.principal, merged);
          });
          return result;
        case "nothing_to_claim":
          if (lateFinalityRetried || lateRetrySeconds <= 0) {
            await step.do("clear-pending-transfers", async () => {
              await removePendingTransfers(this.env.WATCHED_ADDRESSES, params.chain, params.principal, params.txHashes);
            });
            return result;
          }
          lateFinalityRetried = true;
          await step.sleep("wait-for-late-finality", `${lateRetrySeconds} seconds`);
          break;
        case "rate_limited": {
          if (rateLimitAttempts >= maxRateLimitRetries) {
            throw new Error(result.message);
          }
          const sleepSeconds = rateLimitBackoffSeconds(rateLimitBaseSeconds, rateLimitAttempts);
          rateLimitAttempts += 1;
          if (sleepSeconds > 0) {
            await step.sleep(`wait-for-rate-limit-${rateLimitAttempts}`, `${sleepSeconds} seconds`);
          }
          break;
        }
        default: {
          const exhaustive: never = result;
          throw new NonRetryableError(`unexpected claim step status: ${String(exhaustive)}`);
        }
      }
    }
  }
}
