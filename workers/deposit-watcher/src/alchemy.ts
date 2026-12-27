import { hexToBytes } from "./derivation";

const TEXT_ENCODER = new TextEncoder();

export type ChainName = "Ethereum" | "Base";
export type AlchemyNetwork = "ETH_MAINNET" | "BASE_MAINNET";

export interface AcceptedTransfer {
  hash: string;
  toAddress: string;
}

const TX_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const EVM_ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const SIGNATURE_HEX_PATTERN = /^[0-9a-fA-F]{64}$/;

export async function computeAlchemySignature(rawBody: Uint8Array, signingKey: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(signingKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, rawBody);
  return new Uint8Array(mac);
}

export async function verifyAlchemySignature(
  rawBody: Uint8Array,
  signatureHeader: string | null,
  signingKey: string,
): Promise<boolean> {
  if (!signingKey || !signatureHeader) {
    return false;
  }
  const trimmed = signatureHeader.trim();
  if (!SIGNATURE_HEX_PATTERN.test(trimmed)) {
    return false;
  }
  const received = hexToBytes(trimmed, 32);
  const expected = await computeAlchemySignature(rawBody, signingKey);
  return crypto.subtle.timingSafeEqual(expected, received);
}

export async function addAddressToWebhook(params: {
  apiBaseUrl: string;
  notifyToken: string;
  webhookId: string;
  address: string;
}): Promise<void> {
  const endpoint = `${params.apiBaseUrl.replace(/\/+$/, "")}/api/update-webhook-addresses`;
  const response = await fetch(endpoint, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
      "X-Alchemy-Token": params.notifyToken,
    },
    body: JSON.stringify({
      webhook_id: params.webhookId,
      addresses_to_add: [params.address.toLowerCase()],
      addresses_to_remove: [],
    }),
  });
  if (!response.ok) {
    throw new Error(`alchemy webhook update failed with status ${response.status}`);
  }
}

interface RawActivityEntry {
  hash?: unknown;
  toAddress?: unknown;
  category?: unknown;
  rawContract?: {
    address?: unknown;
  };
  log?: {
    address?: unknown;
    removed?: unknown;
  };
}

interface RawWebhookPayload {
  webhookId?: unknown;
  type?: unknown;
  event?: {
    network?: unknown;
    activity?: unknown;
  };
}

export function extractAcceptedTransfers(
  payload: unknown,
  options: {
    expectedNetwork: AlchemyNetwork;
    expectedWebhookId: string;
    acceptedContracts: ReadonlySet<string>;
  },
): AcceptedTransfer[] {
  if (typeof payload !== "object" || payload === null) {
    throw new Error("webhook payload must be a JSON object");
  }
  const body = payload as RawWebhookPayload;
  if (body.type !== "ADDRESS_ACTIVITY") {
    throw new Error("unsupported webhook type");
  }
  if (options.expectedWebhookId && body.webhookId !== options.expectedWebhookId) {
    throw new Error("webhookId mismatch");
  }
  if (typeof body.event !== "object" || body.event === null) {
    throw new Error("missing webhook event");
  }
  if (body.event.network !== options.expectedNetwork) {
    throw new Error("webhook network mismatch");
  }
  if (!Array.isArray(body.event.activity)) {
    throw new Error("missing webhook activity array");
  }

  const transfers: AcceptedTransfer[] = [];
  for (const item of body.event.activity) {
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const entry = item as RawActivityEntry;
    if (entry.log?.removed === true) {
      continue;
    }
    if (entry.category !== undefined && entry.category !== "token" && entry.category !== "erc20") {
      continue;
    }
    const contractCandidate =
      typeof entry.rawContract?.address === "string"
        ? entry.rawContract.address
        : typeof entry.log?.address === "string"
          ? entry.log.address
          : null;
    if (!contractCandidate || !EVM_ADDRESS_PATTERN.test(contractCandidate)) {
      continue;
    }
    if (!options.acceptedContracts.has(contractCandidate.toLowerCase())) {
      continue;
    }
    if (typeof entry.hash !== "string" || !TX_HASH_PATTERN.test(entry.hash)) {
      continue;
    }
    if (typeof entry.toAddress !== "string" || !EVM_ADDRESS_PATTERN.test(entry.toAddress)) {
      continue;
    }
    transfers.push({
      hash: entry.hash.toLowerCase(),
      toAddress: entry.toAddress.toLowerCase(),
    });
  }
  return transfers;
}
