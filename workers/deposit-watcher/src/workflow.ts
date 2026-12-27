import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";

import type { ChainName } from "./alchemy";
import { bytesToHex, parseWatchPrincipal } from "./derivation";
import { claimDepositsForOn, type DelegatedClaimOutcome } from "./ledger";

const TEXT_ENCODER = new TextEncoder();
const TX_HASH_PATTERN = /^0x[0-9a-f]{64}$/;
const DEFAULT_FINALITY_DELAY_SECONDS = 900;
const DEFAULT_LATE_FINALITY_RETRY_SECONDS = 300;

export interface DepositClaimParams {
  chain: ChainName;
  principal: string;
  txHash: string;
}

export type DepositClaimWorkflowResult =
  | { status: "credited"; credited: string }
  | { status: "below_minimum"; amount: string }
  | { status: "nothing_to_claim" };

export async function workflowInstanceId(chain: ChainName, txHash: string, principal: string): Promise<string> {
  const canonical = `${chain}:${txHash.toLowerCase()}:${principal}`;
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

function assertValidParams(params: DepositClaimParams): { chain: ChainName; principal: string; txHash: string } {
  if (params.chain !== "Ethereum" && params.chain !== "Base") {
    throw new NonRetryableError("invalid chain");
  }
  let parsedPrincipal: { canonical: string; bytes: Uint8Array };
  try {
    parsedPrincipal = parseWatchPrincipal(params.principal);
  } catch (error) {
    throw new NonRetryableError(error instanceof Error ? error.message : "invalid principal");
  }
  const txHash = params.txHash.trim().toLowerCase();
  if (!TX_HASH_PATTERN.test(txHash)) {
    throw new NonRetryableError("invalid transaction hash");
  }
  return {
    chain: params.chain,
    principal: parsedPrincipal.canonical,
    txHash,
  };
}

function handleClaimOutcome(outcome: DelegatedClaimOutcome): DepositClaimWorkflowResult {
  switch (outcome.kind) {
    case "credited":
      return { status: "credited", credited: outcome.credited };
    case "below_minimum":
      return { status: "below_minimum", amount: outcome.amount };
    case "nothing_to_claim":
      return { status: "nothing_to_claim" };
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

    const executeClaim = async (): Promise<DepositClaimWorkflowResult> => {
      const outcome = await claimDepositsForOn({
        host: this.env.IC_HOST || "https://ic0.app",
        rootKeyHex: this.env.IC_ROOT_KEY || "",
        ledgerCanisterId: this.env.LEDGER_CANISTER_ID,
        claimerPem: this.env.CLAIMER_IDENTITY_PEM,
        account: params.principal,
        chain: params.chain,
        txHashes: [params.txHash],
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

    const firstAttempt = await step.do("claim-deposits-for-on", stepConfig, executeClaim);
    if (firstAttempt.status !== "nothing_to_claim") {
      return firstAttempt;
    }

    const lateRetrySeconds = parseNonNegativeSeconds(
      this.env.LATE_FINALITY_RETRY_DELAY_SECONDS,
      DEFAULT_LATE_FINALITY_RETRY_SECONDS,
    );
    if (lateRetrySeconds <= 0) {
      return firstAttempt;
    }

    await step.sleep("wait-for-late-finality", `${lateRetrySeconds} seconds`);
    return step.do("claim-deposits-for-on-retry", stepConfig, executeClaim);
  }
}
