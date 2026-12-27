import { DurableObject } from "cloudflare:workers";
import { sha256 } from "@noble/hashes/sha2.js";

import type { ChainName } from "./alchemy";
import { bytesToHex } from "./derivation";

const TEXT_ENCODER = new TextEncoder();
const TX_HASH_PATTERN = /^0x[0-9a-f]{64}$/;
const WATCHDOG_ALARM_MS = 30_000;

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
  status: string;
};

type RunnerRow = {
  chain: string;
  principal: string;
  generation: number;
  active_workflow_id: string | null;
};

function isChunkClaimable(rows: readonly DepositRow[], minDepositBaseUnits: bigint): boolean {
  if (rows.length === 0) {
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

function findFirstClaimableChunk(
  rows: readonly DepositRow[],
  minDepositBaseUnits: bigint,
): DepositRow[] | null {
  for (let offset = 0; offset < rows.length; offset += MAX_CLAIM_TRANSACTIONS) {
    const chunk = rows.slice(offset, offset + MAX_CLAIM_TRANSACTIONS);
    if (isChunkClaimable(chunk, minDepositBaseUnits)) {
      return chunk;
    }
  }
  return null;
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
          status TEXT NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS runner (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          chain TEXT NOT NULL,
          principal TEXT NOT NULL,
          generation INTEGER NOT NULL,
          active_workflow_id TEXT
        )
      `);
    });
  }

  private getPendingRowsSync(): DepositRow[] {
    return this.ctx.storage.sql
      .exec<DepositRow>(
        "SELECT tx_hash, amount_base_units, observed_at_ms, status FROM deposits WHERE status = 'pending' ORDER BY observed_at_ms ASC, tx_hash ASC",
      )
      .toArray();
  }

  private getRunnerSync(): RunnerRow | null {
    const rows = this.ctx.storage.sql
      .exec<RunnerRow>("SELECT chain, principal, generation, active_workflow_id FROM runner WHERE id = 1")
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
      "INSERT OR REPLACE INTO runner (id, chain, principal, generation, active_workflow_id) VALUES (1, ?, ?, ?, ?)",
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
              "UPDATE runner SET generation = ?, active_workflow_id = ? WHERE id = 1",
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
            "SELECT tx_hash, amount_base_units, observed_at_ms, status FROM deposits WHERE tx_hash = ?",
            txHash,
          )
          .toArray();
        const existing = existingRows[0];

        if (!existing) {
          this.ctx.storage.sql.exec(
            "INSERT INTO deposits (tx_hash, amount_base_units, observed_at_ms, status) VALUES (?, ?, ?, 'pending')",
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

      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO runner (id, chain, principal, generation, active_workflow_id) VALUES (1, ?, ?, 0, NULL)",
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
        isNewRunner: runner.isNew,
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

    const decision = this.ctx.storage.transactionSync((): NextBatchDecision => {
      const pendingRows = this.getPendingRowsSync();
      const matureRows = pendingRows.filter((row) => row.observed_at_ms + finalityDelayMs <= nowMs);
      const matureChunk = findFirstClaimableChunk(matureRows, minDepositBaseUnits);
      if (matureChunk) {
        return {
          action: "claim",
          entries: matureChunk.map((row) => ({
            txHash: row.tx_hash,
            amountBaseUnits: row.amount_base_units,
            observedAtMs: row.observed_at_ms,
          })),
        };
      }

      const futureChunk = findFirstClaimableChunk(pendingRows, minDepositBaseUnits);
      if (futureChunk) {
        const latestObserved = Math.max(...futureChunk.map((row) => row.observed_at_ms));
        const remainingMs = latestObserved + finalityDelayMs - nowMs;
        if (remainingMs <= 0) {
          return {
            action: "claim",
            entries: futureChunk.map((row) => ({
              txHash: row.tx_hash,
              amountBaseUnits: row.amount_base_units,
              observedAtMs: row.observed_at_ms,
            })),
          };
        }
        return {
          action: "sleep",
          sleepSeconds: Math.max(1, Math.ceil(remainingMs / 1000)),
        };
      }

      const runner = this.getRunnerSync();
      if (runner && runner.active_workflow_id === workflowId) {
        this.ctx.storage.sql.exec("UPDATE runner SET active_workflow_id = NULL WHERE id = 1");
      }
      return { action: "done" };
    });

    if (decision.action === "done") {
      await this.ctx.storage.deleteAlarm();
    }
    return decision;
  }

  async markCredited(txHashes: readonly string[]): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      for (const raw of txHashes) {
        const txHash = raw.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        this.ctx.storage.sql.exec(
          "UPDATE deposits SET status = 'credited' WHERE tx_hash = ?",
          txHash,
        );
      }
    });
  }

  async updatePendingAmounts(updates: readonly PendingTransferEntry[]): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      for (const entry of updates) {
        const txHash = entry.txHash.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        const amountBaseUnits =
          entry.amountBaseUnits !== null && /^\d+$/.test(entry.amountBaseUnits)
            ? entry.amountBaseUnits
            : null;
        this.ctx.storage.sql.exec(
          "UPDATE deposits SET amount_base_units = ? WHERE tx_hash = ? AND status = 'pending'",
          amountBaseUnits,
          txHash,
        );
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
    const nextWorkflowId = this.ctx.storage.transactionSync(() => {
      const pendingRows = this.getPendingRowsSync();
      const claimable = findFirstClaimableChunk(pendingRows, minDepositBaseUnits) !== null;
      const runner = this.getRunnerSync();
      if (!claimable) {
        if (runner && runner.active_workflow_id === currentWorkflowId) {
          this.ctx.storage.sql.exec("UPDATE runner SET active_workflow_id = NULL WHERE id = 1");
        }
        return null;
      }
      const nextGen = (runner?.generation ?? 0) + 1;
      const workflowId = computeRunnerWorkflowId(chain, principal, nextGen);
      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO runner (id, chain, principal, generation, active_workflow_id) VALUES (1, ?, ?, ?, ?)",
        chain,
        principal,
        nextGen,
        workflowId,
      );
      return workflowId;
    });

    if (!nextWorkflowId) {
      await this.ctx.storage.deleteAlarm();
      return null;
    }

    await this.ctx.storage.setAlarm(Date.now() + WATCHDOG_ALARM_MS);
    await this.ensureWorkflowStarted(chain, principal, nextWorkflowId);
    return nextWorkflowId;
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
      this.ctx.storage.sql.exec("UPDATE runner SET active_workflow_id = NULL WHERE id = 1");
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
          "UPDATE runner SET generation = ?, active_workflow_id = ? WHERE id = 1",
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
}
