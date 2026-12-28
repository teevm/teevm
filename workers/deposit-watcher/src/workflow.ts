import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";

import type { ChainName } from "./alchemy";
import { parseWatchPrincipal } from "./derivation";
import {
  claimDepositsForOn,
  creditedDepositsFor,
  type DelegatedClaimOutcome,
} from "./ledger";
import {
  computeRunnerWorkflowId,
  type NextBatchDecision,
  type PendingTransferEntry,
} from "./state";

const MICROCENTS_PER_BASE_UNIT = 100n;
const DEFAULT_FINALITY_DELAY_SECONDS = 900;
const DEFAULT_LATE_FINALITY_RETRY_SECONDS = 300;
const DEFAULT_UNFINALIZED_MAX_RETRIES = 12;
const DEFAULT_RATE_LIMIT_RETRY_DELAY_SECONDS = 60;
const DEFAULT_RATE_LIMIT_MAX_RETRIES = 28;
const MAX_RATE_LIMIT_BACKOFF_SECONDS = 3600;
const DEFAULT_MIN_DEPOSIT_BASE_UNITS = 10_000_000n;
const MAX_BATCHES_PER_WORKFLOW = 25;

export interface DepositClaimParams {
  chain: ChainName;
  principal: string;
  workflowId: string;
}

export type DepositClaimWorkflowResult =
  | { status: "credited"; credited: string }
  | { status: "below_minimum"; amount: string }
  | { status: "nothing_to_claim" };

type ClaimStepResult =
  | DepositClaimWorkflowResult
  | { status: "rate_limited"; message: string };

export function workflowRunnerId(
  chain: ChainName,
  principal: string,
  generation = 1,
): string {
  return computeRunnerWorkflowId(chain, principal, generation);
}

export function pendingDepositsStub(
  env: Pick<Env, "PENDING_DEPOSITS">,
  chain: ChainName,
  principal: string,
) {
  return env.PENDING_DEPOSITS.get(env.PENDING_DEPOSITS.idFromName(`${chain}:${principal}`));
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
  workflowId: string;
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
  if (typeof params.workflowId !== "string" || params.workflowId.trim() === "") {
    throw new NonRetryableError("invalid workflowId");
  }
  return {
    chain: params.chain,
    principal: parsedPrincipal.canonical,
    workflowId: params.workflowId.trim(),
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
    const lateRetrySeconds = parseNonNegativeSeconds(
      this.env.LATE_FINALITY_RETRY_DELAY_SECONDS,
      DEFAULT_LATE_FINALITY_RETRY_SECONDS,
    );
    const maxUnfinalizedRetries = Math.max(
      1,
      parseNonNegativeSeconds(this.env.UNFINALIZED_MAX_RETRIES, DEFAULT_UNFINALIZED_MAX_RETRIES),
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

    const stepConfig = {
      retries: {
        limit: 6,
        delay: "60 seconds" as const,
        backoff: "exponential" as const,
      },
      timeout: "2 minutes" as const,
    };

    const stub = pendingDepositsStub(this.env, params.chain, params.principal);

    const runClaimStep = async (
      stepPrefix: string,
      txHashes: string[],
    ): Promise<DepositClaimWorkflowResult> => {
      let rateLimitAttempts = 0;
      for (let attempt = 0; ; attempt += 1) {
        const name = attempt === 0 ? stepPrefix : `${stepPrefix}-rl-${attempt}`;
        const result = await step.do(name, stepConfig, async (): Promise<ClaimStepResult> => {
          const outcome = await claimDepositsForOn({
            host: this.env.IC_HOST || "https://ic0.app",
            rootKeyHex: this.env.IC_ROOT_KEY || "",
            ledgerCanisterId: this.env.LEDGER_CANISTER_ID,
            claimerPem: this.env.CLAIMER_IDENTITY_PEM,
            account: params.principal,
            chain: params.chain,
            txHashes,
          });
          return handleClaimOutcome(outcome);
        });

        if (result.status !== "rate_limited") {
          return result;
        }
        if (rateLimitAttempts >= maxRateLimitRetries || rateLimitBaseSeconds <= 0) {
          throw new Error(result.message);
        }
        const backoffSeconds = Math.min(
          MAX_RATE_LIMIT_BACKOFF_SECONDS,
          rateLimitBaseSeconds * 2 ** Math.min(rateLimitAttempts, 10),
        );
        rateLimitAttempts += 1;
        await step.sleep(`${stepPrefix}-rate-limit-${rateLimitAttempts}`, `${backoffSeconds} seconds`);
      }
    };

    const queryCreditedHashes = async (stepName: string, txHashes: string[]): Promise<string[]> => {
      return step.do(stepName, stepConfig, async (): Promise<string[]> => {
        return creditedDepositsFor({
          host: this.env.IC_HOST || "https://ic0.app",
          rootKeyHex: this.env.IC_ROOT_KEY || "",
          ledgerCanisterId: this.env.LEDGER_CANISTER_ID,
          claimerPem: this.env.CLAIMER_IDENTITY_PEM,
          account: params.principal,
          chain: params.chain,
          txHashes,
        });
      });
    };

    let grandTotalCredited = 0n;
    let lastBelowMinimum: string | null = null;
    let sleepCount = 0;
    let batchIndex = 0;

    while (batchIndex < MAX_BATCHES_PER_WORKFLOW) {
      const decision = await step.do(`next-batch-${batchIndex}-${sleepCount}`, async (): Promise<NextBatchDecision> => {
        const raw = await stub.nextBatch(params.workflowId, finalityDelaySeconds, minDepositBaseUnits.toString());
        if (raw.action === "claim") {
          return {
            action: "claim",
            entries: raw.entries.map((entry) => ({
              txHash: entry.txHash,
              amountBaseUnits: entry.amountBaseUnits,
            })),
          };
        }
        if (raw.action === "sleep") {
          return { action: "sleep", sleepSeconds: raw.sleepSeconds };
        }
        return { action: "done" };
      });

      if (decision.action === "done") {
        if (grandTotalCredited > 0n) {
          return { status: "credited", credited: grandTotalCredited.toString() };
        }
        if (lastBelowMinimum !== null) {
          return { status: "below_minimum", amount: lastBelowMinimum };
        }
        return { status: "nothing_to_claim" };
      }

      if (decision.action === "sleep") {
        sleepCount += 1;
        await step.sleep(`wait-for-finality-${batchIndex}-${sleepCount}`, `${decision.sleepSeconds} seconds`);
        continue;
      }

      const entries = decision.entries;
      const txHashes = entries.map((entry) => entry.txHash);
      const expectedMicrocents = computeExpectedMicrocents(entries);
      const baseStepName = batchIndex === 0 ? "claim-deposits-for-on" : `claim-deposits-for-on-batch-${batchIndex}`;

      let batchCredited = 0n;
      let lateFinalityRetried = false;
      let batchResolved = false;

      for (let retry = 0; !batchResolved; retry += 1) {
        const stepName = retry === 0 ? baseStepName : `${baseStepName}-${retry}`;
        const result = await runClaimStep(stepName, txHashes);

        switch (result.status) {
          case "credited": {
            batchCredited += BigInt(result.credited);
            grandTotalCredited += BigInt(result.credited);
            const fullyCredited =
              (expectedMicrocents !== null && batchCredited >= expectedMicrocents) ||
              (expectedMicrocents === null && entries.length === 1);
            if (fullyCredited) {
              await step.do(`reconcile-batch-${batchIndex}`, async () => {
                await stub.reconcileBatch(params.workflowId, { creditedHashes: txHashes });
              });
              batchResolved = true;
              break;
            }
            if (!lateFinalityRetried && lateRetrySeconds > 0) {
              lateFinalityRetried = true;
              await step.sleep(`wait-for-late-finality-${batchIndex}`, `${lateRetrySeconds} seconds`);
              break;
            }
            const credited = await queryCreditedHashes(`query-credited-${batchIndex}`, txHashes);
            const creditedSet = new Set(credited);
            const remainingHashes = txHashes.filter((hash) => !creditedSet.has(hash));
            await step.do(`reconcile-batch-${batchIndex}`, async () => {
              await stub.reconcileBatch(params.workflowId, {
                creditedHashes: credited,
                deferHashes: remainingHashes,
                deferSeconds: Math.max(1, lateRetrySeconds),
                maxUnfinalizedRetries,
              });
            });
            batchResolved = true;
            break;
          }
          case "below_minimum": {
            const observedMicrocents = batchCredited + BigInt(result.amount);
            const possiblyUnfinalized =
              expectedMicrocents === null || observedMicrocents < expectedMicrocents;
            if (!lateFinalityRetried && lateRetrySeconds > 0 && possiblyUnfinalized) {
              lateFinalityRetried = true;
              await step.sleep(`wait-for-late-finality-${batchIndex}`, `${lateRetrySeconds} seconds`);
              break;
            }
            lastBelowMinimum = result.amount;
            const credited = await queryCreditedHashes(`query-credited-${batchIndex}`, txHashes);
            const creditedSet = new Set(credited);
            const remainingEntries = entries.filter((entry) => !creditedSet.has(entry.txHash));
            const remainingBaseUnits = (BigInt(result.amount) / MICROCENTS_PER_BASE_UNIT).toString();
            const remainingExpectedMicrocents = computeExpectedMicrocents(remainingEntries);
            const unfinalizedRemaining =
              remainingEntries.length > 1 &&
              (remainingExpectedMicrocents === null || BigInt(result.amount) < remainingExpectedMicrocents);

            await step.do(`reconcile-batch-${batchIndex}`, async () => {
              if (unfinalizedRemaining) {
                await stub.reconcileBatch(params.workflowId, {
                  creditedHashes: credited,
                  deferHashes: remainingEntries.map((entry) => entry.txHash),
                  deferSeconds: Math.max(1, lateRetrySeconds),
                  maxUnfinalizedRetries,
                });
              } else if (remainingEntries.length === 1) {
                await stub.reconcileBatch(params.workflowId, {
                  creditedHashes: credited,
                  waitingForMore: [
                    {
                      txHash: remainingEntries[0]!.txHash,
                      amountBaseUnits: remainingBaseUnits,
                    },
                  ],
                });
              } else {
                await stub.reconcileBatch(params.workflowId, {
                  creditedHashes: credited,
                  waitingForMore: remainingEntries,
                });
              }
            });
            batchResolved = true;
            break;
          }
          case "nothing_to_claim": {
            if (!lateFinalityRetried && lateRetrySeconds > 0) {
              lateFinalityRetried = true;
              await step.sleep(`wait-for-late-finality-${batchIndex}`, `${lateRetrySeconds} seconds`);
              break;
            }
            const credited = await queryCreditedHashes(`query-credited-${batchIndex}`, txHashes);
            const creditedSet = new Set(credited);
            const remainingHashes = txHashes.filter((hash) => !creditedSet.has(hash));
            await step.do(`reconcile-batch-${batchIndex}`, async () => {
              await stub.reconcileBatch(params.workflowId, {
                creditedHashes: credited,
                deferHashes: remainingHashes,
                deferSeconds: Math.max(1, lateRetrySeconds),
                maxUnfinalizedRetries,
                expireAfterMaxAge: true,
              });
            });
            batchResolved = true;
            break;
          }
          default: {
            const exhaustive: never = result;
            throw new NonRetryableError(`unexpected claim result: ${JSON.stringify(exhaustive)}`);
          }
        }
      }

      batchIndex += 1;
    }

    await step.do("handoff-continuation", async () => {
      await stub.handoffContinuation(
        params.workflowId,
        params.chain,
        params.principal,
        minDepositBaseUnits.toString(),
      );
    });

    if (grandTotalCredited > 0n) {
      return { status: "credited", credited: grandTotalCredited.toString() };
    }
    if (lastBelowMinimum !== null) {
      return { status: "below_minimum", amount: lastBelowMinimum };
    }
    return { status: "nothing_to_claim" };
  }
}
