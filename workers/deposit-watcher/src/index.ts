import {
  addAddressToWebhook,
  extractAcceptedTransfers,
  verifyAlchemySignature,
  type AlchemyNetwork,
  type ChainName,
} from "./alchemy";
import { deriveDepositAddress, parseWatchPrincipal } from "./derivation";
import { PendingDeposits, WatchRegistry, type PendingTransferEntry } from "./state";
import { DepositClaimWorkflow, pendingDepositsStub, scheduleReadyBatches } from "./workflow";

export { DepositClaimWorkflow, PendingDeposits, WatchRegistry };

const MAX_WATCH_BODY_BYTES = 4 * 1024;
const MAX_WEBHOOK_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_WATCHED_ADDRESSES = 10_000;
const DEFAULT_MIN_DEPOSIT_BASE_UNITS = 10_000_000n;
const DEFAULT_MIN_PENDING_TRANSFER_BASE_UNITS = 500_000n;
const GLOBAL_WATCH_RATE_LIMIT_KEY = "global:new-watch";

const WATCH_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

interface ChainWebhookConfig {
  chain: ChainName;
  network: AlchemyNetwork;
  webhookId: string;
  signingKey: string;
  acceptedContracts: ReadonlySet<string>;
}

export function addressPrincipalKey(addressLower: string): string {
  return `addr:${addressLower}`;
}

export function watchRegistryStub(env: Pick<Env, "WATCH_REGISTRY">) {
  return env.WATCH_REGISTRY.get(env.WATCH_REGISTRY.idFromName("global"));
}

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...extraHeaders,
    },
  });
}

async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const contentLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      return null;
    }
  }
  if (!request.body) {
    return new Uint8Array(0);
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const bytes = await readBoundedBytes(request, maxBytes);
  return bytes === null ? null : new TextDecoder().decode(bytes);
}

function normalizeContractSet(contracts: readonly (string | undefined)[]): ReadonlySet<string> {
  const set = new Set<string>();
  for (const contract of contracts) {
    const trimmed = contract?.trim().toLowerCase();
    if (trimmed) {
      set.add(trimmed);
    }
  }
  return set;
}

function configuredChains(env: Env): ChainWebhookConfig[] {
  const chains: ChainWebhookConfig[] = [];
  if (env.ALCHEMY_ETH_WEBHOOK_ID && env.ALCHEMY_ETH_SIGNING_KEY) {
    chains.push({
      chain: "Ethereum",
      network: "ETH_MAINNET",
      webhookId: env.ALCHEMY_ETH_WEBHOOK_ID.trim(),
      signingKey: env.ALCHEMY_ETH_SIGNING_KEY,
      acceptedContracts: normalizeContractSet([env.ETH_USDC_CONTRACT, env.ETH_USDT_CONTRACT]),
    });
  }
  if (env.ALCHEMY_BASE_WEBHOOK_ID && env.ALCHEMY_BASE_SIGNING_KEY) {
    chains.push({
      chain: "Base",
      network: "BASE_MAINNET",
      webhookId: env.ALCHEMY_BASE_WEBHOOK_ID.trim(),
      signingKey: env.ALCHEMY_BASE_SIGNING_KEY,
      acceptedContracts: normalizeContractSet([env.BASE_USDC_CONTRACT]),
    });
  }
  return chains;
}

function configuredWebhookIds(env: Env): string[] {
  const ids: string[] = [];
  if (env.ALCHEMY_ETH_WEBHOOK_ID?.trim()) {
    ids.push(env.ALCHEMY_ETH_WEBHOOK_ID.trim());
  }
  if (env.ALCHEMY_BASE_WEBHOOK_ID?.trim()) {
    ids.push(env.ALCHEMY_BASE_WEBHOOK_ID.trim());
  }
  return ids;
}

function parseNonNegativeInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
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

async function handleWatch(request: Request, env: Env): Promise<Response> {
  if (env.WATCH_RATE_LIMITER) {
    const clientKey = request.headers.get("CF-Connecting-IP") || "unknown";
    const { success } = await env.WATCH_RATE_LIMITER.limit({ key: clientKey });
    if (!success) {
      return jsonResponse({ error: "rate limit exceeded" }, 429, WATCH_CORS_HEADERS);
    }
  }

  const rawBody = await readBoundedText(request, MAX_WATCH_BODY_BYTES);
  if (rawBody === null) {
    return jsonResponse({ error: "request body too large" }, 413, WATCH_CORS_HEADERS);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: "invalid JSON body" }, 400, WATCH_CORS_HEADERS);
  }

  if (
    typeof parsed !== "object" ||
    parsed === null ||
    typeof (parsed as { principal?: unknown }).principal !== "string"
  ) {
    return jsonResponse({ error: "missing principal field" }, 400, WATCH_CORS_HEADERS);
  }

  let principal: { canonical: string; bytes: Uint8Array };
  try {
    principal = parseWatchPrincipal((parsed as { principal: string }).principal);
  } catch (error) {
    return jsonResponse(
      { error: error instanceof Error ? error.message : "invalid principal" },
      400,
      WATCH_CORS_HEADERS,
    );
  }

  const rootPublicKeyHex = env.LEDGER_ROOT_PUBLIC_KEY?.trim() ?? "";
  const rootChainCodeHex = env.LEDGER_ROOT_CHAIN_CODE?.trim() ?? "";
  const notifyToken = env.ALCHEMY_NOTIFY_TOKEN?.trim() ?? "";
  const webhookIds = configuredWebhookIds(env);

  if (!rootPublicKeyHex || !rootChainCodeHex || !notifyToken || webhookIds.length === 0) {
    return jsonResponse({ error: "watcher is not configured" }, 503, WATCH_CORS_HEADERS);
  }

  let address: string;
  try {
    address = deriveDepositAddress(rootPublicKeyHex, rootChainCodeHex, principal.bytes);
  } catch {
    return jsonResponse({ error: "invalid root key configuration" }, 500, WATCH_CORS_HEADERS);
  }

  const addressKey = address.toLowerCase();
  const registry = watchRegistryStub(env);
  const existingPrincipal = await env.WATCHED_ADDRESSES.get(addressPrincipalKey(addressKey));

  if (!existingPrincipal && env.WATCH_GLOBAL_RATE_LIMITER) {
    const knownInRegistry = await registry.getPrincipal(addressKey);
    if (!knownInRegistry) {
      const { success } = await env.WATCH_GLOBAL_RATE_LIMITER.limit({ key: GLOBAL_WATCH_RATE_LIMIT_KEY });
      if (!success) {
        return jsonResponse({ error: "global registration rate limit exceeded" }, 429, WATCH_CORS_HEADERS);
      }
    }
  }

  const maxWatchedAddresses = parseNonNegativeInt(env.MAX_WATCHED_ADDRESSES, DEFAULT_MAX_WATCHED_ADDRESSES);
  const prep = await registry.prepareWatch(addressKey, principal.canonical, webhookIds, maxWatchedAddresses);
  if (!prep.allowed) {
    return jsonResponse({ error: "watched address limit reached" }, 429, WATCH_CORS_HEADERS);
  }

  if (prep.isNew) {
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(addressKey), principal.canonical);
  }

  if (prep.missingWebhooks.length === 0) {
    return jsonResponse(
      { address, principal: principal.canonical, watched: true },
      200,
      WATCH_CORS_HEADERS,
    );
  }

  const apiBaseUrl = (env.ALCHEMY_API_BASE_URL || "https://dashboard.alchemy.com").trim();
  try {
    for (const webhookId of prep.missingWebhooks) {
      await addAddressToWebhook({
        apiBaseUrl,
        notifyToken,
        webhookId,
        address: addressKey,
      });
      await registry.markWebhookRegistered(addressKey, webhookId);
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

async function resolveVerifiedChain(
  rawBody: Uint8Array,
  signatureHeader: string,
  path: string,
  env: Env,
): Promise<ChainWebhookConfig | null> {
  const chains = configuredChains(env);
  if (path === "/webhook/ethereum") {
    const config = chains.find((c) => c.chain === "Ethereum");
    if (!config) {
      return null;
    }
    return (await verifyAlchemySignature(rawBody, signatureHeader, config.signingKey)) ? config : null;
  }
  if (path === "/webhook/base") {
    const config = chains.find((c) => c.chain === "Base");
    if (!config) {
      return null;
    }
    return (await verifyAlchemySignature(rawBody, signatureHeader, config.signingKey)) ? config : null;
  }
  for (const config of chains) {
    if (await verifyAlchemySignature(rawBody, signatureHeader, config.signingKey)) {
      return config;
    }
  }
  return null;
}

async function handleWebhook(request: Request, env: Env, pathname: string): Promise<Response> {
  const signatureHeader = request.headers.get("X-Alchemy-Signature");
  if (!signatureHeader) {
    return jsonResponse({ error: "missing signature" }, 401);
  }

  const rawBodyBytes = await readBoundedBytes(request, MAX_WEBHOOK_BODY_BYTES);
  if (rawBodyBytes === null) {
    return jsonResponse({ error: "request body too large" }, 413);
  }

  const chainConfig = await resolveVerifiedChain(rawBodyBytes, signatureHeader, pathname, env);
  if (!chainConfig) {
    return jsonResponse({ error: "invalid signature" }, 401);
  }

  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(rawBodyBytes));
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

  const registry = watchRegistryStub(env);
  const incomingByPrincipal = new Map<string, PendingTransferEntry[]>();
  for (const transfer of transfers) {
    const watchedPrincipal =
      (await env.WATCHED_ADDRESSES.get(addressPrincipalKey(transfer.toAddress))) ??
      (await registry.getPrincipal(transfer.toAddress));
    if (!watchedPrincipal) {
      continue;
    }
    const entries = incomingByPrincipal.get(watchedPrincipal) ?? [];
    entries.push({
      txHash: transfer.hash,
      amountBaseUnits: transfer.amountBaseUnits === null ? null : transfer.amountBaseUnits.toString(),
    });
    incomingByPrincipal.set(watchedPrincipal, entries);
  }

  let scheduled = 0;
  let deduplicated = 0;
  let queued = 0;

  for (const [principal, incoming] of incomingByPrincipal.entries()) {
    const stub = pendingDepositsStub(env, chainConfig.chain, principal);
    const result = await stub.enqueueAndTakeBatches(
      chainConfig.chain,
      principal,
      incoming,
      minDepositBaseUnits.toString(),
    );
    queued += result.queuedCount;
    deduplicated += result.duplicateCount;
    if (result.batches.length > 0) {
      const outcome = await scheduleReadyBatches(env, chainConfig.chain, principal, result.batches);
      scheduled += outcome.scheduled;
      deduplicated += outcome.deduplicated;
    }
  }

  return jsonResponse({ ok: true, scheduled, deduplicated, queued }, 200);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;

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
      if (request.method === "POST") {
        return handleWebhook(request, env, pathname);
      }
      return jsonResponse({ error: "method not allowed" }, 405);
    }

    if (pathname === "/health" && request.method === "GET") {
      return jsonResponse({ ok: true }, 200);
    }

    return jsonResponse({ error: "not found" }, 404);
  },
} satisfies ExportedHandler<Env>;
