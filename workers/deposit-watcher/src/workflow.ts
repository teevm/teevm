import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";

import type { ChainName } from "./alchemy";
import { parseWatchPrincipal } from "./derivation";
import { claimDepositsForOn, type DelegatedClaimOutcome } from "./ledger";
import {
  computeWorkflowInstanceId,
  MAX_CLAIM_TRANSACTIONS,
  normalizeClaimTxHashes,
  type PendingTransferEntry,
  type ReadyClaimBatch,
} from "./state";

const TX_HASH_PATTERN = /^0x[0-9a-f]{64}$/;
const MICROCENTS_PER_BASE_UNIT = 100n;
const DEFAULT_FINALITY_DELAY_SECONDS = 900;
const DEFAULT_LATE_FINALITY_RETRY_SECONDS = 300;
const DEFAULT_RATE_LIMIT_RETRY_DELAY_SECONDS = 60;
const DEFAULT_RATE_LIMIT_MAX_RETRIES = 28;
const MAX_RATE_LIMIT_BACKOFF_SECONDS = 3600;
const DEFAULT_MIN_DEPOSIT_BASE_UNITS = 10_000_000n;

export interface DepositClaimParams {
  chain: ChainName;
  principal: string;
  entries: PendingTransferEntry[];
}

export type DepositClaimWorkflowResult =
  | { status: "credited"; credited: string }
  | { status: "below_minimum"; amount: string }
  | { status: "nothing_to_claim" };

type ClaimStepResult =
  | DepositClaimWorkflowResult
  | { status: "rate_limited"; message: string };

export function workflowInstanceId(
  chain: ChainName,
  txHashes: readonly string[],
  principal: string,
): string {
  return computeWorkflowInstanceId(chain, txHashes, principal);
}

export function pendingDepositsStub(
  env: Pick<Env, "PENDING_DEPOSITS">,
  chain: ChainName,
  principal: string,
) {
  return env.PENDING_DEPOSITS.get(env.PENDING_DEPOSITS.idFromName(`${chain}:${principal}`));
}

export function isDuplicateWorkflowError(error: unknown): boolean {
  if (!(error instanceof Error)) {
    return false;
  }
  const message = error.message.toLowerCase();
  return (
    message.includes("already_exists") ||
    message.includes("already exists") ||
    message.includes("duplicate")
  );
}

function parseNonNegativeSeconds(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallback;
  }
  return parsed;
}

function parseNonNegativeBigInt(raw: string | undefined, fallback: bigint): bigint {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  if (!/^\d+$/.test(raw.trim())) {
    return fallback;
  }
  return BigInt(raw.trim());
}

function assertValidParams(params: DepositClaimParams): {
  chain: ChainName;
  principal: string;
  entries: PendingTransferEntry[];
  txHashes: string[];
} {
  if (params.chain !== "Ethereum" && params.chain !== "Base") {
    throw new NonRetryableError("invalid chain");
  }
  let parsedPrincipal: { canonical: string; bytes: Uint8Array };
  try {
    parsedPrincipal = parseWatchPrincipal(params.principal);
  } catch (error) {
    throw new NonRetryableError(error instanceof Error ? error.message : "invalid principal");
  }
  if (!Array.isArray(params.entries) || params.entries.length === 0 || params.entries.length > MAX_CLAIM_TRANSACTIONS) {
    throw new NonRetryableError("invalid transaction entries");
  }

  const byHash = new Map<string, PendingTransferEntry>();
  for (const item of params.entries) {
    if (typeof item !== "object" || item === null || typeof item.txHash !== "string") {
      throw new NonRetryableError("invalid transaction entry");
    }
    const txHash = item.txHash.trim().toLowerCase();
    if (!TX_HASH_PATTERN.test(txHash)) {
      throw new NonRetryableError("invalid transaction hash");
    }
    const amountBaseUnits =
      item.amountBaseUnits !== null && /^\d+$/.test(item.amountBaseUnits)
        ? item.amountBaseUnits
        : null;
    if (!byHash.has(txHash)) {
      byHash.set(txHash, { txHash, amountBaseUnits });
    }
  }

  let txHashes: string[];
  try {
    txHashes = normalizeClaimTxHashes([...byHash.keys()]);
  } catch (error) {
    throw new NonRetryableError(error instanceof Error ? error.message : "invalid transaction hashes");
  }
  const entries = txHashes.map((hash) => byHash.get(hash)!);
  return {
    chain: params.chain,
    principal: parsedPrincipal.canonical,
    entries,
    txHashes,
  };
}

function computeExpectedMicrocents(entries: readonly PendingTransferEntry[]): bigint | null {
  let totalBaseUnits = 0n;
  for (const entry of entries) {
    if (entry.amountBaseUnits === null) {
      return null;
    }
    totalBaseUnits += BigInt(entry.amountBaseUnits);
  }
  return totalBaseUnits * MICROCENTS_PER_BASE_UNIT;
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
    case "permanent_error":
      throw new NonRetryableError(outcome.message);
    case "retryable_error":
      throw new Error(outcome.message);
    default: {
      const exhaustive: never = outcome;
      throw new NonRetryableError(`unexpected claim outcome: ${JSON.stringify(exhaustive)}`);
    }
  }
}

export async function scheduleReadyBatches(
  env: Pick<Env, "DEPOSIT_CLAIM_WORKFLOW" | "PENDING_DEPOSITS">,
  chain: ChainName,
  principal: string,
  batches: readonly ReadyClaimBatch[],
): Promise<{ scheduled: number; deduplicated: number }> {
  let scheduled = 0;
  let deduplicated = 0;
  const stub = pendingDepositsStub(env, chain, principal);

  for (let i = 0; i < batches.length; i += 1) {
    const batch = batches[i]!;
    try {
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: batch.batchId,
        params: {
          chain,
          principal,
          entries: batch.entries,
        },
      });
      scheduled += 1;
    } catch (error) {
      if (isDuplicateWorkflowError(error)) {
        deduplicated += 1;
      } else {
        for (let j = i; j < batches.length; j += 1) {
          await stub.releaseBatch(batches[j]!.batchId);
        }
        throw error;
      }
    }
  }

  return { scheduled, deduplicated };
}

export class DepositClaimWorkflow extends WorkflowEntrypoint<Env, DepositClaimParams> {
  async run(
    event: WorkflowEvent<DepositClaimParams>,
    step: WorkflowStep,
  ): Promise<DepositClaimWorkflowResult> {
    const params = assertValidParams(event.payload);
    const finalityDelaySeconds = parseNonNegativeSeconds(
      params.chain === "Ethereum"
        ? this.env.ETH_FINALITY_DELAY_SECONDS
        : this.env.BASE_FINALITY_DELAY_SECONDS,
      DEFAULT_FINALITY_DELAY_SECONDS,
    );

    if (finalityDelaySeconds > 0) {
      await step.sleep("wait-for-finality", `${finalityDelaySeconds} seconds`);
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
    const minDepositBaseUnits = parseNonNegativeBigInt(
      this.env.MIN_DEPOSIT_BASE_UNITS,
      DEFAULT_MIN_DEPOSIT_BASE_UNITS,
    );

    const expectedMicrocents = computeExpectedMicrocents(params.entries);
    const stub = pendingDepositsStub(this.env, params.chain, params.principal);

    const markComplete = async () => {
      await step.do("complete-pending-batch", async () => {
        await stub.completeBatchCredited(params.txHashes);
      });
    };

    const requeuePending = async (remainingBaseUnits: string | null) => {
      await step.do("requeue-pending-batch", async () => {
        const nextBatches = await stub.requeueBatchBelowMinimum(
          params.chain,
          params.principal,
          params.txHashes,
          remainingBaseUnits,
          minDepositBaseUnits.toString(),
        );
        if (nextBatches.length > 0) {
          await scheduleReadyBatches(this.env, params.chain, params.principal, nextBatches);
        }
      });
    };

    let totalCredited = 0n;
    let lateFinalityRetried = false;
    let rateLimitAttempts = 0;

    for (let attempt = 0; ; attempt += 1) {
      const stepName = attempt === 0 ? "claim-deposits-for-on" : `claim-deposits-for-on-${attempt}`;
      const result = await step.do(stepName, stepConfig, executeClaim);

      switch (result.status) {
        case "credited": {
          totalCredited += BigInt(result.credited);
          const fullyCredited =
            (expectedMicrocents !== null && totalCredited >= expectedMicrocents) ||
            (expectedMicrocents === null && params.entries.length === 1);
          if (fullyCredited) {
            await markComplete();
            return { status: "credited", credited: totalCredited.toString() };
          }
          if (!lateFinalityRetried && lateRetrySeconds > 0) {
            lateFinalityRetried = true;
            await step.sleep("wait-for-late-finality", `${lateRetrySeconds} seconds`);
            break;
          }
          if (expectedMicrocents !== null && totalCredited < expectedMicrocents) {
            const remainingBaseUnits = ((expectedMicrocents - totalCredited) / MICROCENTS_PER_BASE_UNIT).toString();
            await requeuePending(remainingBaseUnits);
          } else {
            await markComplete();
          }
          return { status: "credited", credited: totalCredited.toString() };
        }
        case "below_minimum": {
          const observedMicrocents = totalCredited + BigInt(result.amount);
          const possiblyUnfinalized =
            expectedMicrocents === null || observedMicrocents < expectedMicrocents;
          if (!lateFinalityRetried && lateRetrySeconds > 0 && possiblyUnfinalized) {
            lateFinalityRetried = true;
            await step.sleep("wait-for-late-finality", `${lateRetrySeconds} seconds`);
            break;
          }
          const remainingBaseUnits = (BigInt(result.amount) / MICROCENTS_PER_BASE_UNIT).toString();
          await requeuePending(remainingBaseUnits);
          if (totalCredited > 0n) {
            return { status: "credited", credited: totalCredited.toString() };
          }
          return result;
        }
        case "nothing_to_claim":
          if (!lateFinalityRetried && lateRetrySeconds > 0) {
            lateFinalityRetried = true;
            await step.sleep("wait-for-late-finality", `${lateRetrySeconds} seconds`);
            break;
          }
          await markComplete();
          if (totalCredited > 0n) {
            return { status: "credited", credited: totalCredited.toString() };
          }
          return result;
        case "rate_limited": {
          if (rateLimitAttempts >= maxRateLimitRetries || rateLimitBaseSeconds <= 0) {
            throw new Error(result.message);
          }
          const backoffSeconds = Math.min(
            MAX_RATE_LIMIT_BACKOFF_SECONDS,
            rateLimitBaseSeconds * 2 ** Math.min(rateLimitAttempts, 10),
          );
          rateLimitAttempts += 1;
          await step.sleep(`wait-for-rate-limit-${rateLimitAttempts}`, `${backoffSeconds} seconds`);
          break;
        }
        default: {
          const exhaustive: never = result;
          throw new NonRetryableError(`unexpected claim step result: ${JSON.stringify(exhaustive)}`);
        }
      }
    }
  }
}
