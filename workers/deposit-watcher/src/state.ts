import { DurableObject } from "cloudflare:workers";
import { sha256 } from "@noble/hashes/sha2.js";

import type { ChainName } from "./alchemy";
import { bytesToHex } from "./derivation";

const TEXT_ENCODER = new TextEncoder();
const TX_HASH_PATTERN = /^0x[0-9a-f]{64}$/;

export const MAX_CLAIM_TRANSACTIONS = 20;

export interface PendingTransferEntry {
  txHash: string;
  amountBaseUnits: string | null;
}

export interface ReadyClaimBatch {
  batchId: string;
  entries: PendingTransferEntry[];
}

export interface EnqueueResult {
  batches: ReadyClaimBatch[];
  queuedCount: number;
  duplicateCount: number;
}

export function normalizeClaimTxHashes(txHashes: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const raw of txHashes) {
    const normalized = raw.trim().toLowerCase();
    if (!TX_HASH_PATTERN.test(normalized)) {
      throw new Error("invalid transaction hash");
    }
    unique.add(normalized);
  }
  const sorted = [...unique].sort();
  if (sorted.length === 0 || sorted.length > MAX_CLAIM_TRANSACTIONS) {
    throw new Error("invalid transaction hash batch size");
  }
  return sorted;
}

export function computeWorkflowInstanceId(
  chain: ChainName,
  txHashes: readonly string[],
  principal: string,
): string {
  const sorted = normalizeClaimTxHashes(txHashes);
  const canonical = `${chain}:${sorted.join(",")}:${principal}`;
  const digest = sha256(TEXT_ENCODER.encode(canonical));
  return `claim-${chain.toLowerCase()}-${bytesToHex(digest).slice(0, 48)}`;
}

type PendingRow = {
  tx_hash: string;
  amount_base_units: string | null;
  observed_at_ms: number;
  status: string;
  batch_id: string | null;
};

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
        CREATE TABLE IF NOT EXISTS pending_transfers (
          tx_hash TEXT PRIMARY KEY,
          amount_base_units TEXT,
          observed_at_ms INTEGER NOT NULL,
          status TEXT NOT NULL,
          batch_id TEXT
        )
      `);
    });
  }

  private takeReadyBatchesSync(
    chain: ChainName,
    principal: string,
    minDepositBaseUnits: bigint,
  ): ReadyClaimBatch[] {
    const pendingRows = this.ctx.storage.sql
      .exec<PendingRow>(
        "SELECT tx_hash, amount_base_units, observed_at_ms, status, batch_id FROM pending_transfers WHERE status = 'pending' ORDER BY observed_at_ms ASC, tx_hash ASC",
      )
      .toArray();

    const batches: ReadyClaimBatch[] = [];
    for (let offset = 0; offset < pendingRows.length; offset += MAX_CLAIM_TRANSACTIONS) {
      const chunk = pendingRows.slice(offset, offset + MAX_CLAIM_TRANSACTIONS);
      let knownTotal = 0n;
      let hasUnknown = false;
      for (const row of chunk) {
        if (row.amount_base_units === null) {
          hasUnknown = true;
        } else {
          knownTotal += BigInt(row.amount_base_units);
        }
      }
      if (minDepositBaseUnits > 0n && !hasUnknown && knownTotal < minDepositBaseUnits) {
        continue;
      }

      const entries: PendingTransferEntry[] = chunk.map((row) => ({
        txHash: row.tx_hash,
        amountBaseUnits: row.amount_base_units,
      }));
      const batchId = computeWorkflowInstanceId(
        chain,
        entries.map((entry) => entry.txHash),
        principal,
      );
      for (const entry of entries) {
        this.ctx.storage.sql.exec(
          "UPDATE pending_transfers SET status = 'in_flight', batch_id = ? WHERE tx_hash = ?",
          batchId,
          entry.txHash,
        );
      }
      batches.push({ batchId, entries });
    }
    return batches;
  }

  async enqueueAndTakeBatches(
    chain: ChainName,
    principal: string,
    incoming: readonly PendingTransferEntry[],
    minDepositBaseUnitsRaw: string,
  ): Promise<EnqueueResult> {
    const minDepositBaseUnits = BigInt(minDepositBaseUnitsRaw);
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      let duplicateCount = 0;
      let insertedAny = false;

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
          .exec<PendingRow>(
            "SELECT tx_hash, amount_base_units, observed_at_ms, status, batch_id FROM pending_transfers WHERE tx_hash = ?",
            txHash,
          )
          .toArray();
        const existing = existingRows[0];

        if (!existing) {
          this.ctx.storage.sql.exec(
            "INSERT INTO pending_transfers (tx_hash, amount_base_units, observed_at_ms, status, batch_id) VALUES (?, ?, ?, 'pending', NULL)",
            txHash,
            amountBaseUnits,
            nowMs,
          );
          insertedAny = true;
          continue;
        }

        if (existing.status === "credited" || existing.status === "in_flight") {
          duplicateCount += 1;
          continue;
        }

        if (existing.amount_base_units === null && amountBaseUnits !== null) {
          this.ctx.storage.sql.exec(
            "UPDATE pending_transfers SET amount_base_units = ? WHERE tx_hash = ?",
            amountBaseUnits,
            txHash,
          );
        }
      }

      const batches = this.takeReadyBatchesSync(chain, principal, minDepositBaseUnits);
      const remainingPendingRows = this.ctx.storage.sql
        .exec<{ count: number }>("SELECT COUNT(*) AS count FROM pending_transfers WHERE status = 'pending'")
        .toArray();
      const remainingPending = Number(remainingPendingRows[0]?.count ?? 0);
      const queuedCount = batches.length === 0 && insertedAny && remainingPending > 0 ? 1 : 0;

      return { batches, queuedCount, duplicateCount };
    });
  }

  async releaseBatch(batchId: string): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "UPDATE pending_transfers SET status = 'pending', batch_id = NULL WHERE batch_id = ? AND status = 'in_flight'",
        batchId,
      );
    });
  }

  async completeBatchCredited(txHashes: readonly string[]): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      for (const raw of txHashes) {
        const txHash = raw.trim().toLowerCase();
        if (!TX_HASH_PATTERN.test(txHash)) {
          continue;
        }
        this.ctx.storage.sql.exec(
          "UPDATE pending_transfers SET status = 'credited', batch_id = NULL WHERE tx_hash = ?",
          txHash,
        );
      }
    });
  }

  async requeueBatchBelowMinimum(
    chain: ChainName,
    principal: string,
    txHashes: readonly string[],
    remainingBaseUnits: string | null,
    minDepositBaseUnitsRaw: string,
  ): Promise<ReadyClaimBatch[]> {
    const minDepositBaseUnits = BigInt(minDepositBaseUnitsRaw);
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const normalized = normalizeClaimTxHashes(txHashes);
      let groupObservedMs = nowMs;
      for (const txHash of normalized) {
        const existingRows = this.ctx.storage.sql
          .exec<PendingRow>(
            "SELECT tx_hash, amount_base_units, observed_at_ms, status, batch_id FROM pending_transfers WHERE tx_hash = ?",
            txHash,
          )
          .toArray();
        const existingObserved = existingRows[0]?.observed_at_ms;
        if (existingObserved !== undefined && existingObserved < groupObservedMs) {
          groupObservedMs = existingObserved;
        }
      }
      for (let i = 0; i < normalized.length; i += 1) {
        const txHash = normalized[i]!;
        const assignedAmount =
          remainingBaseUnits === null ? null : i === 0 ? remainingBaseUnits : "0";
        const existingRows = this.ctx.storage.sql
          .exec<PendingRow>(
            "SELECT tx_hash, amount_base_units, observed_at_ms, status, batch_id FROM pending_transfers WHERE tx_hash = ?",
            txHash,
          )
          .toArray();
        if (existingRows.length === 0) {
          this.ctx.storage.sql.exec(
            "INSERT INTO pending_transfers (tx_hash, amount_base_units, observed_at_ms, status, batch_id) VALUES (?, ?, ?, 'pending', NULL)",
            txHash,
            assignedAmount,
            groupObservedMs,
          );
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE pending_transfers SET status = 'pending', batch_id = NULL, amount_base_units = ?, observed_at_ms = ? WHERE tx_hash = ? AND status != 'credited'",
            assignedAmount,
            groupObservedMs,
            txHash,
          );
        }
      }
      if (minDepositBaseUnits === 0n) {
        return [];
      }
      return this.takeReadyBatchesSync(chain, principal, minDepositBaseUnits);
    });
  }

  async listPending(): Promise<PendingTransferEntry[]> {
    return this.ctx.storage.sql
      .exec<PendingRow>(
        "SELECT tx_hash, amount_base_units, observed_at_ms, status, batch_id FROM pending_transfers WHERE status = 'pending' ORDER BY observed_at_ms ASC, tx_hash ASC",
      )
      .toArray()
      .map((row) => ({
        txHash: row.tx_hash,
        amountBaseUnits: row.amount_base_units,
      }));
  }
}
