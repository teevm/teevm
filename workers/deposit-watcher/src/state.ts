import { DurableObject } from "cloudflare:workers";
import { sha256 } from "@noble/hashes/sha2.js";

import type { ChainName } from "./alchemy";
import { bytesToHex } from "./derivation";

const TEXT_ENCODER = new TextEncoder();
const TX_HASH_PATTERN = /^0x[0-9a-f]{64}$/;
const WATCHDOG_ALARM_MS = 30_000;
const MAX_UNFINALIZED_AGE_MS = 2 * 60 * 60 * 1000;
const DEFAULT_MAX_UNFINALIZED_RETRIES = 12;

export const MAX_CLAIM_TRANSACTIONS = 20;

export interface PendingTransferEntry {
  txHash: string;
  amountBaseUnits: string | null;
  observedAtMs?: number;
}

export interface RecordDepositsResult {
  scheduled: number;
  queued: number;
  deduplicated: number;
}

export type NextBatchDecision =
  | { action: "claim"; entries: PendingTransferEntry[] }
  | { action: "sleep"; sleepSeconds: number }
  | { action: "done" };

export interface ReconcileBatchInput {
  creditedHashes?: readonly string[];
  deferHashes?: readonly string[];
  deferSeconds?: number;
  maxUnfinalizedRetries?: number;
  expireAfterMaxAge?: boolean;
  waitingForMore?: readonly PendingTransferEntry[];
}

export function computeRunnerWorkflowId(
  chain: ChainName,
  principal: string,
  generation: number,
): string {
  const digest = sha256(TEXT_ENCODER.encode(`${chain}:${principal}`));
  return `claim-${chain.toLowerCase()}-${bytesToHex(digest).slice(0, 40)}-${generation}`;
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

type DepositRow = {
  tx_hash: string;
  amount_base_units: string | null;
  observed_at_ms: number;
  next_attempt_at_ms: number;
  retry_count: number;
  waiting_for_more: number;
  status: string;
};

type RunnerRow = {
  chain: string;
  principal: string;
  generation: number;
  active_workflow_id: string | null;
  parent_workflow_id: string | null;
};

function isChunkClaimable(rows: readonly DepositRow[], minDepositBaseUnits: bigint): boolean {
  if (rows.length === 0) {
    return false;
  }
  if (rows.every((row) => row.waiting_for_more !== 0)) {
    return false;
  }
  if (minDepositBaseUnits === 0n) {
    return true;
  }
  let knownTotal = 0n;
  for (const row of rows) {
    if (row.amount_base_units === null) {
      return true;
    }
    knownTotal += BigInt(row.amount_base_units);
  }
  return knownTotal >= minDepositBaseUnits;
}

function compareRowsByValueDesc(a: DepositRow, b: DepositRow): number {
  if (a.amount_base_units === null && b.amount_base_units !== null) {
    return -1;
  }
  if (a.amount_base_units !== null && b.amount_base_units === null) {
    return 1;
  }
  if (a.amount_base_units !== null && b.amount_base_units !== null) {
    const amountA = BigInt(a.amount_base_units);
    const amountB = BigInt(b.amount_base_units);
    if (amountA > amountB) {
      return -1;
    }
    if (amountA < amountB) {
      return 1;
    }
  }
  if (a.observed_at_ms !== b.observed_at_ms) {
    return a.observed_at_ms - b.observed_at_ms;
  }
  return a.tx_hash.localeCompare(b.tx_hash);
}

function compareRowsByObservedAsc(a: DepositRow, b: DepositRow): number {
  if (a.observed_at_ms !== b.observed_at_ms) {
    return a.observed_at_ms - b.observed_at_ms;
  }
  return a.tx_hash.localeCompare(b.tx_hash);
}

function selectBestBatch(
  rows: readonly DepositRow[],
  minDepositBaseUnits: bigint,
): DepositRow[] | null {
  if (rows.length === 0) {
    return null;
  }
  const oldest = rows.slice(0, MAX_CLAIM_TRANSACTIONS);
  if (isChunkClaimable(oldest, minDepositBaseUnits)) {
    return oldest;
  }
  if (rows.length <= MAX_CLAIM_TRANSACTIONS) {
    return null;
  }
  const topByValue = [...rows].sort(compareRowsByValueDesc).slice(0, MAX_CLAIM_TRANSACTIONS);
  if (!isChunkClaimable(topByValue, minDepositBaseUnits)) {
    return null;
  }
  topByValue.sort(compareRowsByObservedAsc);
  return topByValue;
}

function findFirstClaimableChunk(
  rows: readonly DepositRow[],
  minDepositBaseUnits: bigint,
): DepositRow[] | null {
  const nonWaiting = rows.filter((row) => row.waiting_for_more === 0);
  if (nonWaiting.length === 0) {
    return null;
  }

  const fresh = nonWaiting.filter((row) => row.retry_count === 0);
  const freshBatch = selectBestBatch(fresh, minDepositBaseUnits);
  if (freshBatch) {
    return freshBatch;
  }

  if (fresh.length > 0 && fresh.length < MAX_CLAIM_TRANSACTIONS) {
    const retried = nonWaiting
      .filter((row) => row.retry_count !== 0)
      .sort(compareRowsByValueDesc);
    if (retried.length > 0) {
      const freshWithRetried = [
        ...fresh,
        ...retried.slice(0, MAX_CLAIM_TRANSACTIONS - fresh.length),
      ];
      if (isChunkClaimable(freshWithRetried, minDepositBaseUnits)) {
        freshWithRetried.sort(compareRowsByObservedAsc);
        return freshWithRetried;
      }
    }
  }

  const nonWaitingBatch = selectBestBatch(nonWaiting, minDepositBaseUnits);
  if (nonWaitingBatch) {
    return nonWaitingBatch;
  }

  const waiting = rows.filter((row) => row.waiting_for_more !== 0);
  if (waiting.length === 0) {
    return null;
  }

  const sortedNonWaiting = [...nonWaiting].sort(compareRowsByValueDesc);
  const sortedWaiting = [...waiting].sort(compareRowsByValueDesc);

  if (sortedNonWaiting.length < MAX_CLAIM_TRANSACTIONS) {
    const padded = [
      ...sortedNonWaiting,
      ...sortedWaiting.slice(0, MAX_CLAIM_TRANSACTIONS - sortedNonWaiting.length),
    ];
    if (isChunkClaimable(padded, minDepositBaseUnits)) {
      padded.sort(compareRowsByObservedAsc);
      return padded;
    }
  }

  const lead = sortedNonWaiting[0]!;
  const remaining = [...sortedNonWaiting.slice(1), ...sortedWaiting].sort(compareRowsByValueDesc);
  const candidate = [lead, ...remaining.slice(0, MAX_CLAIM_TRANSACTIONS - 1)];
  if (!isChunkClaimable(candidate, minDepositBaseUnits)) {
    return null;
  }
  candidate.sort(compareRowsByObservedAsc);
  return candidate;
}

function rowReadyAtMs(row: DepositRow, finalityDelayMs: number): number {
  return Math.max(row.observed_at_ms + finalityDelayMs, row.next_attempt_at_ms);
}

export class WatchRegistry extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS watched_addresses (
          address TEXT PRIMARY KEY,
          principal TEXT NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS watched_webhooks (
          address TEXT NOT NULL,
          webhook_id TEXT NOT NULL,
          PRIMARY KEY (address, webhook_id)
        )
      `);
    });
  }

  async prepareWatch(
    address: string,
    principal: string,
    webhookIds: readonly string[],
    maxWatched: number,
  ): Promise<{ allowed: boolean; isNew: boolean; missingWebhooks: string[] }> {
    const normalized = address.trim().toLowerCase();
    return this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec<{ address: string }>("SELECT address FROM watched_addresses WHERE address = ?", normalized)
        .toArray();
      let isNew = false;
      if (existing.length === 0) {
        if (maxWatched > 0) {
          const countRows = this.ctx.storage.sql
            .exec<{ count: number }>("SELECT COUNT(*) AS count FROM watched_addresses")
            .toArray();
          const count = Number(countRows[0]?.count ?? 0);
          if (count >= maxWatched) {
            return { allowed: false, isNew: true, missingWebhooks: [] };
          }
        }
        this.ctx.storage.sql.exec(
          "INSERT INTO watched_addresses (address, principal) VALUES (?, ?)",
          normalized,
          principal,
        );
        isNew = true;
      }

      const registeredRows = this.ctx.storage.sql
        .exec<{ webhook_id: string }>(
          "SELECT webhook_id FROM watched_webhooks WHERE address = ?",
          normalized,
        )
        .toArray();
      const registered = new Set(registeredRows.map((row) => row.webhook_id));
      const missingWebhooks = webhookIds.filter((id) => !registered.has(id));
      return { allowed: true, isNew, missingWebhooks };
    });
  }

  async markWebhookRegistered(address: string, webhookId: string): Promise<void> {
    const normalized = address.trim().toLowerCase();
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO watched_webhooks (address, webhook_id) VALUES (?, ?)",
      normalized,
      webhookId,
    );
  }

  async getPrincipal(address: string): Promise<string | null> {
    const normalized = address.trim().toLowerCase();
    const rows = this.ctx.storage.sql
      .exec<{ principal: string }>("SELECT principal FROM watched_addresses WHERE address = ?", normalized)
      .toArray();
    return rows[0]?.principal ?? null;
  }

  async getRegisteredWebhooks(address: string): Promise<string[]> {
    const normalized = address.trim().toLowerCase();
    return this.ctx.storage.sql
      .exec<{ webhook_id: string }>(
        "SELECT webhook_id FROM watched_webhooks WHERE address = ? ORDER BY webhook_id ASC",
        normalized,
      )
      .toArray()
      .map((row) => row.webhook_id);
  }

  async countWatched(): Promise<number> {
    const rows = this.ctx.storage.sql
      .exec<{ count: number }>("SELECT COUNT(*) AS count FROM watched_addresses")
      .toArray();
    return Number(rows[0]?.count ?? 0);
  }
}

export class PendingDeposits extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS deposits (
          tx_hash TEXT PRIMARY KEY,
          amount_base_units TEXT,
          observed_at_ms INTEGER NOT NULL,
          next_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
          retry_count INTEGER NOT NULL DEFAULT 0,
          waiting_for_more INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS runner (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          chain TEXT NOT NULL,
          principal TEXT NOT NULL,
          generation INTEGER NOT NULL,
          active_workflow_id TEXT,
          parent_workflow_id TEXT
        )
      `);
    });
  }

  private getPendingRowsSync(): DepositRow[] {
    return this.ctx.storage.sql
      .exec<DepositRow>(
        "SELECT tx_hash, amount_base_units, observed_at_ms, next_attempt_at_ms, retry_count, waiting_for_more, status FROM deposits WHERE status = 'pending' ORDER BY observed_at_ms ASC, tx_hash ASC",
      )
      .toArray();
  }

  private getRunnerSync(): RunnerRow | null {
    const rows = this.ctx.storage.sql
      .exec<RunnerRow>(
        "SELECT chain, principal, generation, active_workflow_id, parent_workflow_id FROM runner WHERE id = 1",
      )
      .toArray();
    return rows[0] ?? null;
  }

  private parseMinDepositBaseUnits(): bigint {
    const raw = this.env.MIN_DEPOSIT_BASE_UNITS?.trim();
    if (!raw || !/^\d+$/.test(raw)) {
      return 10_000_000n;
    }
    return BigInt(raw);
  }

  private allocateRunnerSync(chain: ChainName, principal: string): { workflowId: string; isNew: boolean } {
    const existing = this.getRunnerSync();
    if (existing?.active_workflow_id) {
      return { workflowId: existing.active_workflow_id, isNew: false };
    }
    const nextGen = (existing?.generation ?? 0) + 1;
    const workflowId = computeRunnerWorkflowId(chain, principal, nextGen);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO runner (id, chain, principal, generation, active_workflow_id, parent_workflow_id) VALUES (1, ?, ?, ?, ?, NULL)",
      chain,
      principal,
      nextGen,
      workflowId,
    );
    return { workflowId, isNew: true };
  }

  private async ensureWorkflowStarted(
    chain: ChainName,
    principal: string,
    workflowId: string,
  ): Promise<boolean> {
    try {
      await this.env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: workflowId,
        params: {
          chain,
          principal,
          workflowId,
        },
      });
      return true;
    } catch (error) {
      if (!isDuplicateWorkflowError(error)) {
        throw error;
      }
      try {
        const existing = await this.env.DEPOSIT_CLAIM_WORKFLOW.get(workflowId);
        const state = await existing.status();
        if (
          state.status === "complete" ||
          state.status === "errored" ||
          state.status === "terminated"
        ) {
          const nextWorkflowId = this.ctx.storage.transactionSync(() => {
            const runner = this.getRunnerSync();
            if (!runner || runner.active_workflow_id !== workflowId) {
              return null;
            }
            const nextGen = runner.generation + 1;
            const id = computeRunnerWorkflowId(chain, principal, nextGen);
            this.ctx.storage.sql.exec(
              "UPDATE runner SET generation = ?, active_workflow_id = ?, parent_workflow_id = NULL WHERE id = 1",
              nextGen,
              id,
            );
            return id;
          });
          if (nextWorkflowId) {
            await this.env.DEPOSIT_CLAIM_WORKFLOW.create({
              id: nextWorkflowId,
              params: {
                chain,
                principal,
                workflowId: nextWorkflowId,
              },
            });
            return true;
          }
        }
      } catch {
        return false;
      }
      return false;
    }
  }

  async recordDeposits(
    chain: ChainName,
    principal: string,
    incoming: readonly PendingTransferEntry[],
    minDepositBaseUnitsRaw: string,
  ): Promise<RecordDepositsResult> {
    const minDepositBaseUnits = BigInt(minDepositBaseUnitsRaw);
    const nowMs = Date.now();

    const plan = this.ctx.storage.transactionSync(() => {
      let insertedAny = false;
      let duplicateCount = 0;

      for (const entry of incoming) {
        const txHash = entry.txHash.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        const amountBaseUnits =
          entry.amountBaseUnits !== null && /^\d+$/.test(entry.amountBaseUnits)
            ? entry.amountBaseUnits
            : null;

        const existingRows = this.ctx.storage.sql
          .exec<DepositRow>(
            "SELECT tx_hash, amount_base_units, observed_at_ms, next_attempt_at_ms, retry_count, waiting_for_more, status FROM deposits WHERE tx_hash = ?",
            txHash,
          )
          .toArray();
        const existing = existingRows[0];

        if (!existing) {
          this.ctx.storage.sql.exec(
            "INSERT INTO deposits (tx_hash, amount_base_units, observed_at_ms, next_attempt_at_ms, retry_count, waiting_for_more, status) VALUES (?, ?, ?, 0, 0, 0, 'pending')",
            txHash,
            amountBaseUnits,
            nowMs,
          );
          insertedAny = true;
          continue;
        }

        if (existing.status === "credited") {
          duplicateCount += 1;
          continue;
        }

        if (existing.status === "expired") {
          this.ctx.storage.sql.exec(
            "UPDATE deposits SET status = 'pending', observed_at_ms = ?, next_attempt_at_ms = 0, retry_count = 0, waiting_for_more = 0, amount_base_units = COALESCE(?, amount_base_units) WHERE tx_hash = ?",
            nowMs,
            amountBaseUnits,
            txHash,
          );
          insertedAny = true;
          continue;
        }

        if (existing.amount_base_units === null && amountBaseUnits !== null) {
          this.ctx.storage.sql.exec(
            "UPDATE deposits SET amount_base_units = ? WHERE tx_hash = ?",
            amountBaseUnits,
            txHash,
          );
        } else {
          duplicateCount += 1;
        }
      }

      if (insertedAny) {
        this.ctx.storage.sql.exec(
          "UPDATE deposits SET waiting_for_more = 0, next_attempt_at_ms = 0 WHERE status = 'pending'",
        );
      }

      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO runner (id, chain, principal, generation, active_workflow_id, parent_workflow_id) VALUES (1, ?, ?, 0, NULL, NULL)",
        chain,
        principal,
      );

      const pendingRows = this.getPendingRowsSync();
      const claimable = findFirstClaimableChunk(pendingRows, minDepositBaseUnits) !== null;
      if (!claimable) {
        return {
          needsRunner: false as const,
          queued: insertedAny && pendingRows.length > 0 ? 1 : 0,
          deduplicated: duplicateCount,
        };
      }

      const runner = this.allocateRunnerSync(chain, principal);
      return {
        needsRunner: true as const,
        workflowId: runner.workflowId,
        insertedAny,
        deduplicated: duplicateCount,
      };
    });

    if (!plan.needsRunner) {
      return { scheduled: 0, queued: plan.queued, deduplicated: plan.deduplicated };
    }

    await this.ctx.storage.setAlarm(Date.now() + WATCHDOG_ALARM_MS);
    const created = await this.ensureWorkflowStarted(chain, principal, plan.workflowId);
    if (created) {
      return { scheduled: 1, queued: 0, deduplicated: plan.deduplicated };
    }
    return {
      scheduled: 0,
      queued: plan.insertedAny ? 1 : 0,
      deduplicated: plan.insertedAny ? plan.deduplicated : Math.max(1, plan.deduplicated),
    };
  }

  async nextBatch(
    workflowId: string,
    finalityDelaySeconds: number,
    minDepositBaseUnitsRaw: string,
  ): Promise<NextBatchDecision> {
    const minDepositBaseUnits = BigInt(minDepositBaseUnitsRaw);
    const finalityDelayMs = Math.max(0, finalityDelaySeconds) * 1000;
    const nowMs = Date.now();

    const result = this.ctx.storage.transactionSync((): { decision: NextBatchDecision; clearAlarm: boolean } => {
      const runner = this.getRunnerSync();
      if (!runner || runner.active_workflow_id !== workflowId) {
        return { decision: { action: "done" }, clearAlarm: false };
      }

      const pendingRows = this.getPendingRowsSync();
      const matureRows = pendingRows.filter((row) => rowReadyAtMs(row, finalityDelayMs) <= nowMs);
      const matureChunk = findFirstClaimableChunk(matureRows, minDepositBaseUnits);
      if (matureChunk) {
        return {
          decision: {
            action: "claim",
            entries: matureChunk.map((row) => ({
              txHash: row.tx_hash,
              amountBaseUnits: row.amount_base_units,
              observedAtMs: row.observed_at_ms,
            })),
          },
          clearAlarm: false,
        };
      }

      const futureChunk = findFirstClaimableChunk(pendingRows, minDepositBaseUnits);
      if (futureChunk) {
        const readyAt = Math.max(...futureChunk.map((row) => rowReadyAtMs(row, finalityDelayMs)));
        const remainingMs = readyAt - nowMs;
        if (remainingMs <= 0) {
          return {
            decision: {
              action: "claim",
              entries: futureChunk.map((row) => ({
                txHash: row.tx_hash,
                amountBaseUnits: row.amount_base_units,
                observedAtMs: row.observed_at_ms,
              })),
            },
            clearAlarm: false,
          };
        }
        return {
          decision: {
            action: "sleep",
            sleepSeconds: Math.max(1, Math.ceil(remainingMs / 1000)),
          },
          clearAlarm: false,
        };
      }

      this.ctx.storage.sql.exec(
        "UPDATE runner SET active_workflow_id = NULL, parent_workflow_id = NULL WHERE id = 1",
      );
      return { decision: { action: "done" }, clearAlarm: true };
    });

    if (result.clearAlarm) {
      await this.ctx.storage.deleteAlarm();
    }
    return result.decision;
  }

  async reconcileBatch(workflowId: string, input: ReconcileBatchInput): Promise<void> {
    const nowMs = Date.now();
    const deferMs = Math.max(1, input.deferSeconds ?? 300) * 1000;
    const maxRetries = Math.max(1, input.maxUnfinalizedRetries ?? DEFAULT_MAX_UNFINALIZED_RETRIES);

    this.ctx.storage.transactionSync(() => {
      const runner = this.getRunnerSync();
      if (!runner || runner.active_workflow_id !== workflowId) {
        return;
      }

      for (const raw of input.creditedHashes ?? []) {
        const txHash = raw.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        this.ctx.storage.sql.exec(
          "UPDATE deposits SET status = 'credited', waiting_for_more = 0, next_attempt_at_ms = 0, retry_count = 0 WHERE tx_hash = ?",
          txHash,
        );
      }

      for (const raw of input.deferHashes ?? []) {
        const txHash = raw.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        const rows = this.ctx.storage.sql
          .exec<DepositRow>(
            "SELECT tx_hash, amount_base_units, observed_at_ms, next_attempt_at_ms, retry_count, waiting_for_more, status FROM deposits WHERE tx_hash = ? AND status = 'pending'",
            txHash,
          )
          .toArray();
        const row = rows[0];
        if (!row) {
          continue;
        }
        const nextRetryCount = row.retry_count + 1;
        const exhausted =
          nextRetryCount >= maxRetries || nowMs - row.observed_at_ms >= MAX_UNFINALIZED_AGE_MS;
        if (exhausted) {
          if (input.expireAfterMaxAge) {
            this.ctx.storage.sql.exec("UPDATE deposits SET status = 'expired' WHERE tx_hash = ?", txHash);
          } else {
            this.ctx.storage.sql.exec(
              "UPDATE deposits SET waiting_for_more = 1, next_attempt_at_ms = 0, retry_count = ? WHERE tx_hash = ? AND status = 'pending'",
              nextRetryCount,
              txHash,
            );
          }
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE deposits SET next_attempt_at_ms = ?, retry_count = ?, waiting_for_more = 0 WHERE tx_hash = ? AND status = 'pending'",
            nowMs + deferMs,
            nextRetryCount,
            txHash,
          );
        }
      }

      for (const entry of input.waitingForMore ?? []) {
        const txHash = entry.txHash.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        const amountBaseUnits =
          entry.amountBaseUnits !== null && /^\d+$/.test(entry.amountBaseUnits)
            ? entry.amountBaseUnits
            : null;
        if (amountBaseUnits !== null) {
          this.ctx.storage.sql.exec(
            "UPDATE deposits SET amount_base_units = ?, waiting_for_more = 1, next_attempt_at_ms = 0 WHERE tx_hash = ? AND status = 'pending'",
            amountBaseUnits,
            txHash,
          );
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE deposits SET waiting_for_more = 1, next_attempt_at_ms = 0 WHERE tx_hash = ? AND status = 'pending'",
            txHash,
          );
        }
      }
    });
  }

  async handoffContinuation(
    currentWorkflowId: string,
    chain: ChainName,
    principal: string,
    minDepositBaseUnitsRaw: string,
  ): Promise<string | null> {
    const minDepositBaseUnits = BigInt(minDepositBaseUnitsRaw);
    const outcome = this.ctx.storage.transactionSync((): { nextWorkflowId: string | null; clearAlarm: boolean } => {
      const runner = this.getRunnerSync();
      if (!runner) {
        return { nextWorkflowId: null, clearAlarm: false };
      }

      if (runner.parent_workflow_id === currentWorkflowId && runner.active_workflow_id) {
        return { nextWorkflowId: runner.active_workflow_id, clearAlarm: false };
      }

      if (runner.active_workflow_id !== currentWorkflowId) {
        return { nextWorkflowId: null, clearAlarm: false };
      }

      const pendingRows = this.getPendingRowsSync();
      const claimable = findFirstClaimableChunk(pendingRows, minDepositBaseUnits) !== null;
      if (!claimable) {
        this.ctx.storage.sql.exec(
          "UPDATE runner SET active_workflow_id = NULL, parent_workflow_id = NULL WHERE id = 1",
        );
        return { nextWorkflowId: null, clearAlarm: true };
      }

      const nextGen = runner.generation + 1;
      const workflowId = computeRunnerWorkflowId(chain, principal, nextGen);
      this.ctx.storage.sql.exec(
        "UPDATE runner SET generation = ?, active_workflow_id = ?, parent_workflow_id = ? WHERE id = 1",
        nextGen,
        workflowId,
        currentWorkflowId,
      );
      return { nextWorkflowId: workflowId, clearAlarm: false };
    });

    if (outcome.clearAlarm) {
      await this.ctx.storage.deleteAlarm();
      return null;
    }
    if (!outcome.nextWorkflowId) {
      return null;
    }

    await this.ctx.storage.setAlarm(Date.now() + WATCHDOG_ALARM_MS);
    await this.ensureWorkflowStarted(chain, principal, outcome.nextWorkflowId);
    return outcome.nextWorkflowId;
  }

  async alarm(): Promise<void> {
    const runner = this.getRunnerSync();
    if (!runner) {
      return;
    }
    const chain = runner.chain as ChainName;
    const principal = runner.principal;
    const minDepositBaseUnits = this.parseMinDepositBaseUnits();
    const pendingRows = this.getPendingRowsSync();
    const claimable = findFirstClaimableChunk(pendingRows, minDepositBaseUnits) !== null;

    if (!claimable) {
      this.ctx.storage.sql.exec(
        "UPDATE runner SET active_workflow_id = NULL, parent_workflow_id = NULL WHERE id = 1",
      );
      return;
    }

    if (runner.active_workflow_id) {
      let needsCreate = false;
      let needsNewGeneration = false;
      try {
        const instance = await this.env.DEPOSIT_CLAIM_WORKFLOW.get(runner.active_workflow_id);
        const state = await instance.status();
        if (
          state.status === "complete" ||
          state.status === "errored" ||
          state.status === "terminated"
        ) {
          needsNewGeneration = true;
        } else {
          await this.ctx.storage.setAlarm(Date.now() + 5 * 60_000);
          return;
        }
      } catch {
        needsCreate = true;
      }

      if (needsCreate) {
        await this.ctx.storage.setAlarm(Date.now() + WATCHDOG_ALARM_MS);
        await this.ensureWorkflowStarted(chain, principal, runner.active_workflow_id);
        return;
      }

      if (needsNewGeneration) {
        const nextGen = runner.generation + 1;
        const workflowId = computeRunnerWorkflowId(chain, principal, nextGen);
        this.ctx.storage.sql.exec(
          "UPDATE runner SET generation = ?, active_workflow_id = ?, parent_workflow_id = NULL WHERE id = 1",
          nextGen,
          workflowId,
        );
        await this.ctx.storage.setAlarm(Date.now() + WATCHDOG_ALARM_MS);
        await this.ensureWorkflowStarted(chain, principal, workflowId);
        return;
      }
    }

    const allocated = this.allocateRunnerSync(chain, principal);
    await this.ctx.storage.setAlarm(Date.now() + WATCHDOG_ALARM_MS);
    await this.ensureWorkflowStarted(chain, principal, allocated.workflowId);
  }

  async listPending(): Promise<PendingTransferEntry[]> {
    return this.getPendingRowsSync().map((row) => ({
      txHash: row.tx_hash,
      amountBaseUnits: row.amount_base_units,
      observedAtMs: row.observed_at_ms,
    }));
  }

  async getActiveWorkflowId(): Promise<string | null> {
    return this.getRunnerSync()?.active_workflow_id ?? null;
  }
}
