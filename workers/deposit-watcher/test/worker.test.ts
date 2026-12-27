import { Principal } from "@icp-sdk/core/principal";
import { env, exports } from "cloudflare:workers";
import { introspectWorkflow, introspectWorkflowInstance, reset } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { computeAlchemySignature } from "../src/alchemy";
import { bytesToHex, deriveDepositAddress } from "../src/derivation";
import { pendingTransfersKey, workflowInstanceId } from "../src/workflow";

const TEST_PRINCIPAL = Principal.fromUint8Array(new Uint8Array(29).fill(0x55)).toText();
const TEST_TX_HASH = `0x${"ab".repeat(32)}`;
const BASE_TX_HASH = `0x${"cd".repeat(32)}`;

async function signBody(body: string, signingKey: string): Promise<string> {
  const mac = await computeAlchemySignature(new TextEncoder().encode(body), signingKey);
  return bytesToHex(mac);
}

describe("deposit watcher worker and workflow", () => {
  beforeEach(async () => {
    await reset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("serves health and CORS preflight for /watch", async () => {
    const health = await exports.default.fetch("https://watcher.test/health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true });

    const preflight = await exports.default.fetch("https://watcher.test/watch", {
      method: "OPTIONS",
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe("*");
  });

  it("derives deposit address offline, registers Alchemy webhooks, and is idempotent", async () => {
    const expectedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    const expectedLower = expectedAddress.toLowerCase();

    const receivedWebhooks: Array<{
      url: string;
      method: string | undefined;
      webhook_id: string;
      addresses_to_add: string[];
      addresses_to_remove: string[];
      token: string | null;
    }> = [];

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      const parsed = JSON.parse(String(init?.body ?? "{}")) as {
        webhook_id: string;
        addresses_to_add: string[];
        addresses_to_remove: string[];
      };
      receivedWebhooks.push({
        url,
        method: init?.method,
        webhook_id: parsed.webhook_id,
        addresses_to_add: parsed.addresses_to_add,
        addresses_to_remove: parsed.addresses_to_remove,
        token: headers.get("X-Alchemy-Token"),
      });
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const first = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.1",
      },
      body: JSON.stringify({ principal: TEST_PRINCIPAL }),
    });
    expect(first.status).toBe(200);
    expect(await first.json()).toEqual({
      address: expectedAddress,
      principal: TEST_PRINCIPAL,
      watched: true,
    });
    expect(receivedWebhooks).toEqual([
      {
        url: "https://dashboard.alchemy.com/api/update-webhook-addresses",
        method: "PATCH",
        webhook_id: "wh_eth_test",
        addresses_to_add: [expectedLower],
        addresses_to_remove: [],
        token: "test-alchemy-notify-token",
      },
      {
        url: "https://dashboard.alchemy.com/api/update-webhook-addresses",
        method: "PATCH",
        webhook_id: "wh_base_test",
        addresses_to_add: [expectedLower],
        addresses_to_remove: [],
        token: "test-alchemy-notify-token",
      },
    ]);
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    const second = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.1",
      },
      body: JSON.stringify({ principal: TEST_PRINCIPAL }),
    });
    expect(second.status).toBe(200);
    expect(await second.json()).toEqual({
      address: expectedAddress,
      principal: TEST_PRINCIPAL,
      watched: true,
    });
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("rejects anonymous, malformed, oversized, and upstream-failing /watch requests cleanly", async () => {
    const anon = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.2" },
      body: JSON.stringify({ principal: "2vxsx-fae" }),
    });
    expect(anon.status).toBe(400);

    const invalid = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.2" },
      body: JSON.stringify({ principal: "not-a-principal" }),
    });
    expect(invalid.status).toBe(400);

    const oversized = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.2" },
      body: JSON.stringify({ principal: "a".repeat(8192) }),
    });
    expect(oversized.status).toBe(413);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("alchemy failure", { status: 500 }));

    const upstreamFail = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.2" },
      body: JSON.stringify({ principal: TEST_PRINCIPAL }),
    });
    expect(upstreamFail.status).toBe(502);
    const bodyText = await upstreamFail.text();
    expect(bodyText).not.toContain("test-alchemy-notify-token");
  });

  it("verifies X-Alchemy-Signature before JSON parsing and schedules idempotent workflows", async () => {
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    const derivedLower = derivedAddress.toLowerCase();

    await env.WATCHED_ADDRESSES.put(
      derivedLower,
      JSON.stringify({ principal: TEST_PRINCIPAL, webhooks: ["wh_eth_test", "wh_base_test"] }),
    );

    const badSig = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Alchemy-Signature": "0".repeat(64),
      },
      body: "{not valid json",
    });
    expect(badSig.status).toBe(401);

    const ethPayload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "ETH_MAINNET",
        activity: [
          {
            hash: TEST_TX_HASH,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x989680" },
            log: { removed: false },
          },
          {
            hash: `0x${"01".repeat(32)}`,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x2710" },
            log: { removed: false },
          },
          {
            hash: `0x${"11".repeat(32)}`,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x989680" },
            log: { removed: true },
          },
          {
            hash: `0x${"22".repeat(32)}`,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: `0x${"99".repeat(20)}`, rawValue: "0x989680" },
            log: { removed: false },
          },
          {
            hash: `0x${"33".repeat(32)}`,
            toAddress: `0x${"44".repeat(20)}`,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x989680" },
            log: { removed: false },
          },
        ],
      },
    });
    const ethSig = await signBody(ethPayload, env.ALCHEMY_ETH_SIGNING_KEY);

    await using workflow = await introspectWorkflow(env.DEPOSIT_CLAIM_WORKFLOW);
    await workflow.modifyAll(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const firstWebhook = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Alchemy-Signature": ethSig,
      },
      body: ethPayload,
    });
    expect(firstWebhook.status).toBe(200);
    expect(await firstWebhook.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0, queued: 0 });

    const instances = await workflow.get();
    expect(instances.length).toBe(1);
    const instance = instances[0]!;
    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "1000000000",
    });

    const replayWebhook = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Alchemy-Signature": ethSig,
      },
      body: ethPayload,
    });
    expect(replayWebhook.status).toBe(200);
    expect(await replayWebhook.json()).toEqual({ ok: true, scheduled: 0, deduplicated: 1, queued: 0 });
  });

  it("persists address mapping on partial /watch failure so deposits still match and retries only add missing webhooks", async () => {
    const partialPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x66)).toText();
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(partialPrincipal).toUint8Array(),
    );
    const derivedLower = derivedAddress.toLowerCase();

    const patchedWebhooks: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { webhook_id: string };
      patchedWebhooks.push(parsed.webhook_id);
      if (parsed.webhook_id === "wh_base_test" && patchedWebhooks.length === 2) {
        return new Response("base webhook failure", { status: 500 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const firstWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.30" },
      body: JSON.stringify({ principal: partialPrincipal }),
    });
    expect(firstWatch.status).toBe(502);
    expect(patchedWebhooks).toEqual(["wh_eth_test", "wh_base_test"]);

    const storedAfterPartial = await env.WATCHED_ADDRESSES.get<{ principal: string; webhooks: string[] }>(
      derivedLower,
      "json",
    );
    expect(storedAfterPartial).toEqual({
      principal: partialPrincipal,
      webhooks: ["wh_eth_test"],
    });

    const ethTx = `0x${"71".repeat(32)}`;
    const expectedId = await workflowInstanceId("Ethereum", [ethTx], partialPrincipal);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const payload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_partial_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "ETH_MAINNET",
        activity: [
          {
            hash: ethTx,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x989680" },
            log: { removed: false },
          },
        ],
      },
    });
    const sig = await signBody(payload, env.ALCHEMY_ETH_SIGNING_KEY);
    const webhookRes = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Alchemy-Signature": sig },
      body: payload,
    });
    expect(webhookRes.status).toBe(200);
    expect(await webhookRes.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0, queued: 0 });
    await instance.waitForStatus("complete");

    const retryWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.30" },
      body: JSON.stringify({ principal: partialPrincipal }),
    });
    expect(retryWatch.status).toBe(200);
    expect(patchedWebhooks).toEqual(["wh_eth_test", "wh_base_test", "wh_base_test"]);
  });

  it("accumulates below-minimum transfers per account and chain and batches them once they reach the minimum", async () => {
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(
      derivedAddress.toLowerCase(),
      JSON.stringify({ principal: TEST_PRINCIPAL, webhooks: ["wh_eth_test", "wh_base_test"] }),
    );

    const txA = `0x${"5a".repeat(32)}`;
    const txB = `0x${"5b".repeat(32)}`;

    const firstSmallPayload = JSON.stringify({
      webhookId: "wh_base_test",
      id: "whevt_small_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "BASE_MAINNET",
        activity: [
          {
            hash: txA,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.BASE_USDC_CONTRACT, rawValue: "0x4c4b40" },
            log: { removed: false },
          },
        ],
      },
    });
    const firstSmallSig = await signBody(firstSmallPayload, env.ALCHEMY_BASE_SIGNING_KEY);
    const firstRes = await exports.default.fetch("https://watcher.test/webhook/base", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Alchemy-Signature": firstSmallSig },
      body: firstSmallPayload,
    });
    expect(firstRes.status).toBe(200);
    expect(await firstRes.json()).toEqual({ ok: true, scheduled: 0, deduplicated: 0, queued: 1 });

    const expectedBatchId = await workflowInstanceId("Base", [txA, txB], TEST_PRINCIPAL);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedBatchId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const secondSmallPayload = JSON.stringify({
      webhookId: "wh_base_test",
      id: "whevt_small_2",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "BASE_MAINNET",
        activity: [
          {
            hash: txB,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.BASE_USDC_CONTRACT, rawValue: "0x4c4b40" },
            log: { removed: false },
          },
        ],
      },
    });
    const secondSmallSig = await signBody(secondSmallPayload, env.ALCHEMY_BASE_SIGNING_KEY);
    const secondRes = await exports.default.fetch("https://watcher.test/webhook/base", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Alchemy-Signature": secondSmallSig },
      body: secondSmallPayload,
    });
    expect(secondRes.status).toBe(200);
    expect(await secondRes.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0, queued: 0 });

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "1000000000",
    });
    expect(await env.WATCHED_ADDRESSES.get(pendingTransfersKey("Base", TEST_PRINCIPAL))).toBeNull();
  });

  it("handles Base webhook on shared /webhook route and retries late finality once", async () => {
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(
      derivedAddress.toLowerCase(),
      JSON.stringify({ principal: TEST_PRINCIPAL, webhooks: ["wh_eth_test", "wh_base_test"] }),
    );

    const expectedId = await workflowInstanceId("Base", [BASE_TX_HASH], TEST_PRINCIPAL);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "nothing_to_claim" });
      await m.mockStepResult(
        { name: "claim-deposits-for-on-1" },
        { status: "credited", credited: "2500000000" },
      );
    });

    const basePayload = JSON.stringify({
      webhookId: "wh_base_test",
      id: "whevt_base_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "BASE_MAINNET",
        activity: [
          {
            hash: BASE_TX_HASH,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.BASE_USDC_CONTRACT, rawValue: "0x5b8d80" },
            log: { removed: false },
          },
          {
            hash: BASE_TX_HASH,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.BASE_USDC_CONTRACT, rawValue: "0x5b8d80" },
            log: { removed: false },
          },
        ],
      },
    });
    const baseSig = await signBody(basePayload, env.ALCHEMY_BASE_SIGNING_KEY);

    const response = await exports.default.fetch("https://watcher.test/webhook", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Alchemy-Signature": baseSig,
      },
      body: basePayload,
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0, queued: 0 });

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "2500000000",
    });
  });

  it("enforces rate limiting on /watch per client IP and global registration cap", async () => {
    const rateLimitedIp = "198.51.100.99";
    let saw429 = false;
    for (let i = 0; i < 15; i += 1) {
      const response = await exports.default.fetch("https://watcher.test/watch", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": rateLimitedIp,
        },
        body: JSON.stringify({ principal: "2vxsx-fae" }),
      });
      if (response.status === 429) {
        saw429 = true;
        break;
      }
      expect(response.status).toBe(400);
    }
    expect(saw429).toBe(true);

    const existingAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(
      existingAddress.toLowerCase(),
      JSON.stringify({ principal: TEST_PRINCIPAL, webhooks: ["wh_eth_test", "wh_base_test"] }),
    );
    await env.WATCHED_ADDRESSES.put("__meta:watched_count", env.MAX_WATCHED_ADDRESSES);

    const repeatWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.101" },
      body: JSON.stringify({ principal: TEST_PRINCIPAL }),
    });
    expect(repeatWatch.status).toBe(200);

    const newPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x77)).toText();
    const cappedWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.102" },
      body: JSON.stringify({ principal: newPrincipal }),
    });
    expect(cappedWatch.status).toBe(429);
  });

  it("enforces global new-registration rate limit across rotating IPs", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));

    let sawGlobal429 = false;
    for (let i = 0; i < 35; i += 1) {
      const bytes = new Uint8Array(29).fill(0x10);
      bytes[0] = i + 1;
      const principal = Principal.fromUint8Array(bytes).toText();
      const response = await exports.default.fetch("https://watcher.test/watch", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": `203.0.113.${i + 1}`,
        },
        body: JSON.stringify({ principal }),
      });
      if (response.status === 429) {
        const body = (await response.json()) as { error?: string };
        expect(body.error).toContain("global");
        sawGlobal429 = true;
        break;
      }
      expect(response.status).toBe(200);
    }
    expect(sawGlobal429).toBe(true);
  });

  it("retries durably across rate-limit rejections and completes on below-minimum or terminal empty outcomes", async () => {
    const rateLimitedTx = `0x${"dd".repeat(32)}`;
    const rateLimitedId = await workflowInstanceId("Base", [rateLimitedTx], TEST_PRINCIPAL);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, rateLimitedId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult(
          { name: "claim-deposits-for-on" },
          { status: "rate_limited", message: "too many delegated claims; try again later" },
        );
        await m.mockStepResult(
          { name: "claim-deposits-for-on-1" },
          { status: "rate_limited", message: "too many delegated claims; try again later" },
        );
        await m.mockStepResult(
          { name: "claim-deposits-for-on-2" },
          { status: "credited", credited: "1500000000" },
        );
      });
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: rateLimitedId,
        params: { chain: "Base", principal: TEST_PRINCIPAL, txHashes: [rateLimitedTx] },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "credited",
        credited: "1500000000",
      });
    }

    const belowMinTx = `0x${"ef".repeat(32)}`;
    const belowMinId = await workflowInstanceId("Ethereum", [belowMinTx], TEST_PRINCIPAL);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, belowMinId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult(
          { name: "claim-deposits-for-on" },
          { status: "below_minimum", amount: "500000000" },
        );
      });
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: belowMinId,
        params: { chain: "Ethereum", principal: TEST_PRINCIPAL, txHashes: [belowMinTx] },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "below_minimum",
        amount: "500000000",
      });
      expect(
        await env.WATCHED_ADDRESSES.get(pendingTransfersKey("Ethereum", TEST_PRINCIPAL), "json"),
      ).toEqual({
        entries: [{ txHash: belowMinTx, amountBaseUnits: null }],
      });
    }

    const emptyTx = `0x${"fe".repeat(32)}`;
    const emptyId = await workflowInstanceId("Base", [emptyTx], TEST_PRINCIPAL);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, emptyId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "nothing_to_claim" });
        await m.mockStepResult({ name: "claim-deposits-for-on-1" }, { status: "nothing_to_claim" });
      });
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: emptyId,
        params: { chain: "Base", principal: TEST_PRINCIPAL, txHashes: [emptyTx] },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "nothing_to_claim",
      });
    }
  });
});
