import {
  addAddressToWebhook,
  extractAcceptedTransfers,
  verifyAlchemySignature,
  type AlchemyNetwork,
  type ChainName,
} from "./alchemy";
import { deriveDepositAddress, parseWatchPrincipal } from "./derivation";
import {
  DepositClaimWorkflow,
  loadPendingTransfers,
  mergePendingTransfers,
  savePendingTransfers,
  workflowInstanceId,
  type PendingTransferEntry,
} from "./workflow";

export { DepositClaimWorkflow };

const MAX_WATCH_BODY_BYTES = 4 * 1024;
const MAX_WEBHOOK_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_WATCHED_ADDRESSES = 10_000;
const DEFAULT_MIN_DEPOSIT_BASE_UNITS = 10_000_000n;
const DEFAULT_MIN_PENDING_TRANSFER_BASE_UNITS = 500_000n;
const WATCHED_COUNT_KEY = "__meta:watched_count";
const GLOBAL_WATCH_RATE_LIMIT_KEY = "global:new-watch";

const WATCH_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

interface WatchedAddressRecord {
  principal: string;
  webhooks: string[];
}

interface ChainWebhookConfig {
  chain: ChainName;
  network: AlchemyNetwork;
  webhookId: string;
  signingKey: string;
  acceptedContracts: Set<string>;
}

class BodyTooLargeError extends Error {
  constructor() {
    super("request body too large");
  }
}

function jsonResponse(body: unknown, status: number, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...(extraHeaders ?? {}),
    },
  });
}

async function readBodyWithLimit(request: Request, maxBytes: number): Promise<Uint8Array> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsedLength = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new BodyTooLargeError();
    }
  }
  const stream = request.body;
  if (!stream) {
    return new Uint8Array(0);
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new BodyTooLargeError();
    }
    chunks.push(value);
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function normalizeContracts(contracts: readonly string[]): Set<string> {
  const set = new Set<string>();
  for (const contract of contracts) {
    const trimmed = contract.trim().toLowerCase();
    if (/^0x[0-9a-f]{40}$/.test(trimmed)) {
      set.add(trimmed);
    }
  }
  return set;
}

function chainConfigFor(env: Env, chain: ChainName): ChainWebhookConfig {
  switch (chain) {
    case "Ethereum":
      return {
        chain: "Ethereum",
        network: "ETH_MAINNET",
        webhookId: (env.ALCHEMY_ETH_WEBHOOK_ID || "").trim(),
        signingKey: (env.ALCHEMY_ETH_SIGNING_KEY || "").trim(),
        acceptedContracts: normalizeContracts([env.ETH_USDC_CONTRACT || "", env.ETH_USDT_CONTRACT || ""]),
      };
    case "Base":
      return {
        chain: "Base",
        network: "BASE_MAINNET",
        webhookId: (env.ALCHEMY_BASE_WEBHOOK_ID || "").trim(),
        signingKey: (env.ALCHEMY_BASE_SIGNING_KEY || "").trim(),
        acceptedContracts: normalizeContracts([env.BASE_USDC_CONTRACT || ""]),
      };
    default: {
      const exhaustive: never = chain;
      throw new Error(`unsupported chain: ${String(exhaustive)}`);
    }
  }
}

function configuredWebhookIds(env: Env): string[] {
  const ids: string[] = [];
  const eth = (env.ALCHEMY_ETH_WEBHOOK_ID || "").trim();
  const base = (env.ALCHEMY_BASE_WEBHOOK_ID || "").trim();
  if (eth) {
    ids.push(eth);
  }
  if (base && base !== eth) {
    ids.push(base);
  }
  return ids;
}

function parseNonNegativeInt(raw: string | undefined, fallback: number): number {
  if (!raw || raw.trim().length === 0) {
    return fallback;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    return fallback;
  }
  return parsed;
}

function parseNonNegativeBigInt(raw: string | undefined, fallback: bigint): bigint {
  if (!raw || raw.trim().length === 0) {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return fallback;
  }
  return BigInt(trimmed);
}

async function readWatchedCount(kv: KVNamespace): Promise<number> {
  const raw = await kv.get(WATCHED_COUNT_KEY);
  if (!raw) {
    return 0;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
}

function isDuplicateWorkflowError(error: unknown): boolean {
  if (!(error instanceof Error)) {
    return false;
  }
  const message = error.message.toLowerCase();
  return (
    message.includes("already exists") ||
    message.includes("instance.already_exists") ||
    message.includes("duplicate") ||
    message.includes("10405") ||
    message.includes("10415")
  );
}

async function handleWatch(request: Request, env: Env): Promise<Response> {
  const clientIp = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const rateLimit = await env.WATCH_RATE_LIMITER.limit({ key: clientIp });
  if (!rateLimit.success) {
    return jsonResponse({ error: "rate limit exceeded" }, 429, WATCH_CORS_HEADERS);
  }

  let rawBody: Uint8Array;
  try {
    rawBody = await readBodyWithLimit(request, MAX_WATCH_BODY_BYTES);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      return jsonResponse({ error: "request body too large" }, 413, WATCH_CORS_HEADERS);
    }
    return jsonResponse({ error: "failed to read request body" }, 400, WATCH_CORS_HEADERS);
  }

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(new TextDecoder().decode(rawBody));
  } catch {
    return jsonResponse({ error: "invalid JSON body" }, 400, WATCH_CORS_HEADERS);
  }

  if (typeof parsedBody !== "object" || parsedBody === null || typeof (parsedBody as { principal?: unknown }).principal !== "string") {
    return jsonResponse({ error: "principal must be a string" }, 400, WATCH_CORS_HEADERS);
  }

  let principal: { canonical: string; bytes: Uint8Array };
  try {
    principal = parseWatchPrincipal((parsedBody as { principal: string }).principal);
  } catch (error) {
    return jsonResponse(
      { error: error instanceof Error ? error.message : "invalid principal" },
      400,
      WATCH_CORS_HEADERS,
    );
  }

  const rootPublicKey = (env.LEDGER_ROOT_PUBLIC_KEY || "").trim();
  const rootChainCode = (env.LEDGER_ROOT_CHAIN_CODE || "").trim();
  const notifyToken = (env.ALCHEMY_NOTIFY_TOKEN || "").trim();
  const webhookIds = configuredWebhookIds(env);
  if (!rootPublicKey || !rootChainCode || !notifyToken || webhookIds.length === 0) {
    return jsonResponse({ error: "deposit watcher is not configured" }, 503, WATCH_CORS_HEADERS);
  }

  let address: string;
  try {
    address = deriveDepositAddress(rootPublicKey, rootChainCode, principal.bytes);
  } catch {
    return jsonResponse({ error: "deposit watcher key configuration is invalid" }, 503, WATCH_CORS_HEADERS);
  }

  const addressKey = address.toLowerCase();
  const existing = await env.WATCHED_ADDRESSES.get<WatchedAddressRecord>(addressKey, "json");
  if (existing && existing.principal !== principal.canonical) {
    return jsonResponse({ error: "derived deposit address collision" }, 409, WATCH_CORS_HEADERS);
  }

  const registered = new Set(existing?.webhooks ?? []);
  const missingWebhooks = webhookIds.filter((id) => !registered.has(id));
  if (missingWebhooks.length === 0 && existing) {
    return jsonResponse(
      { address, principal: principal.canonical, watched: true },
      200,
      WATCH_CORS_HEADERS,
    );
  }

  const globalRateLimit = await env.WATCH_GLOBAL_RATE_LIMITER.limit({ key: GLOBAL_WATCH_RATE_LIMIT_KEY });
  if (!globalRateLimit.success) {
    return jsonResponse({ error: "global registration rate limit exceeded" }, 429, WATCH_CORS_HEADERS);
  }

  const maxWatchedAddresses = parseNonNegativeInt(env.MAX_WATCHED_ADDRESSES, DEFAULT_MAX_WATCHED_ADDRESSES);
  const currentWatchedCount = existing ? 0 : await readWatchedCount(env.WATCHED_ADDRESSES);
  if (!existing && maxWatchedAddresses > 0 && currentWatchedCount >= maxWatchedAddresses) {
    return jsonResponse({ error: "watched address limit reached" }, 429, WATCH_CORS_HEADERS);
  }

  const persistRecord = async (): Promise<void> => {
    const record: WatchedAddressRecord = {
      principal: principal.canonical,
      webhooks: [...registered],
    };
    await env.WATCHED_ADDRESSES.put(addressKey, JSON.stringify(record));
  };

  if (!existing) {
    await persistRecord();
    await env.WATCHED_ADDRESSES.put(WATCHED_COUNT_KEY, String(currentWatchedCount + 1));
  }

  const apiBaseUrl = (env.ALCHEMY_API_BASE_URL || "https://dashboard.alchemy.com").trim();
  try {
    for (const webhookId of missingWebhooks) {
      await addAddressToWebhook({
        apiBaseUrl,
        notifyToken,
        webhookId,
        address: addressKey,
      });
      registered.add(webhookId);
      await persistRecord();
    }
  } catch {
    return jsonResponse({ error: "failed to register address with webhook provider" }, 502, WATCH_CORS_HEADERS);
  }

  return jsonResponse(
    { address, principal: principal.canonical, watched: true },
    200,
    WATCH_CORS_HEADERS,
  );
}

async function authenticateWebhookChain(
  rawBody: Uint8Array,
  signatureHeader: string | null,
  env: Env,
  explicitChain: ChainName | null,
): Promise<ChainWebhookConfig | null> {
  if (explicitChain !== null) {
    const config = chainConfigFor(env, explicitChain);
    const valid = await verifyAlchemySignature(rawBody, signatureHeader, config.signingKey);
    return valid ? config : null;
  }

  const ethConfig = chainConfigFor(env, "Ethereum");
  const baseConfig = chainConfigFor(env, "Base");
  const [ethValid, baseValid] = await Promise.all([
    verifyAlchemySignature(rawBody, signatureHeader, ethConfig.signingKey),
    verifyAlchemySignature(rawBody, signatureHeader, baseConfig.signingKey),
  ]);

  if (ethValid && !baseValid) {
    return ethConfig;
  }
  if (baseValid && !ethValid) {
    return baseConfig;
  }
  if (ethValid && baseValid) {
    try {
      const parsed = JSON.parse(new TextDecoder().decode(rawBody)) as { event?: { network?: unknown } };
      if (parsed.event?.network === "BASE_MAINNET") {
        return baseConfig;
      }
      if (parsed.event?.network === "ETH_MAINNET") {
        return ethConfig;
      }
    } catch {
      return null;
    }
  }
  return null;
}

async function handleWebhook(request: Request, env: Env, explicitChain: ChainName | null): Promise<Response> {
  let rawBody: Uint8Array;
  try {
    rawBody = await readBodyWithLimit(request, MAX_WEBHOOK_BODY_BYTES);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      return jsonResponse({ error: "request body too large" }, 413);
    }
    return jsonResponse({ error: "failed to read request body" }, 400);
  }

  const signature = request.headers.get("X-Alchemy-Signature");
  const chainConfig = await authenticateWebhookChain(rawBody, signature, env, explicitChain);
  if (!chainConfig) {
    return jsonResponse({ error: "invalid signature" }, 401);
  }

  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(rawBody));
  } catch {
    return jsonResponse({ error: "invalid JSON body" }, 400);
  }

  const minDepositBaseUnits = parseNonNegativeBigInt(env.MIN_DEPOSIT_BASE_UNITS, DEFAULT_MIN_DEPOSIT_BASE_UNITS);
  const minPendingTransferBaseUnits = parseNonNegativeBigInt(
    env.MIN_PENDING_TRANSFER_BASE_UNITS,
    DEFAULT_MIN_PENDING_TRANSFER_BASE_UNITS,
  );

  let transfers;
  try {
    transfers = extractAcceptedTransfers(payload, {
      expectedNetwork: chainConfig.network,
      expectedWebhookId: chainConfig.webhookId,
      acceptedContracts: chainConfig.acceptedContracts,
      minTransferBaseUnits: minPendingTransferBaseUnits,
    });
  } catch (error) {
    return jsonResponse(
      { error: error instanceof Error ? error.message : "invalid webhook payload" },
      400,
    );
  }

  const incomingByPrincipal = new Map<string, PendingTransferEntry[]>();
  for (const transfer of transfers) {
    const watched = await env.WATCHED_ADDRESSES.get<WatchedAddressRecord>(transfer.toAddress, "json");
    if (!watched || !watched.principal) {
      continue;
    }
    const entries = incomingByPrincipal.get(watched.principal) ?? [];
    entries.push({
      txHash: transfer.hash,
      amountBaseUnits: transfer.amountBaseUnits === null ? null : transfer.amountBaseUnits.toString(),
    });
    incomingByPrincipal.set(watched.principal, entries);
  }

  let scheduled = 0;
  let deduplicated = 0;
  let queued = 0;

  for (const [principal, incoming] of incomingByPrincipal.entries()) {
    const existingPending = await loadPendingTransfers(env.WATCHED_ADDRESSES, chainConfig.chain, principal);
    const merged = mergePendingTransfers(existingPending, incoming);

    let knownTotal = 0n;
    let hasUnknown = false;
    for (const entry of merged) {
      if (entry.amountBaseUnits === null) {
        hasUnknown = true;
      } else {
        knownTotal += BigInt(entry.amountBaseUnits);
      }
    }

    if (minDepositBaseUnits > 0n && !hasUnknown && knownTotal < minDepositBaseUnits) {
      await savePendingTransfers(env.WATCHED_ADDRESSES, chainConfig.chain, principal, merged);
      queued += 1;
      continue;
    }

    const txHashes = merged.map((entry) => entry.txHash);
    const id = await workflowInstanceId(chainConfig.chain, txHashes, principal);
    try {
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id,
        params: {
          chain: chainConfig.chain,
          principal,
          txHashes,
        },
      });
      await savePendingTransfers(env.WATCHED_ADDRESSES, chainConfig.chain, principal, merged);
      scheduled += 1;
    } catch (error) {
      if (isDuplicateWorkflowError(error)) {
        deduplicated += 1;
      } else {
        throw error;
      }
    }
  }

  return jsonResponse({ ok: true, scheduled, deduplicated, queued }, 200);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/health" && request.method === "GET") {
      return jsonResponse({ ok: true }, 200);
    }

    if (pathname === "/watch") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: WATCH_CORS_HEADERS });
      }
      if (request.method === "POST") {
        return handleWatch(request, env);
      }
      return jsonResponse({ error: "method not allowed" }, 405, WATCH_CORS_HEADERS);
    }

    if (pathname === "/webhook" || pathname === "/webhook/ethereum" || pathname === "/webhook/base") {
      if (request.method !== "POST") {
        return jsonResponse({ error: "method not allowed" }, 405);
      }
      const explicitChain: ChainName | null =
        pathname === "/webhook/ethereum"
          ? "Ethereum"
          : pathname === "/webhook/base"
            ? "Base"
            : null;
      return handleWebhook(request, env, explicitChain);
    }

    return jsonResponse({ error: "not found" }, 404);
  },
} satisfies ExportedHandler<Env>;
