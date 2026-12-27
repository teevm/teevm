import { Principal } from "@icp-sdk/core/principal";
import { env, exports } from "cloudflare:workers";
import { introspectWorkflow, introspectWorkflowInstance, reset } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { computeAlchemySignature } from "../src/alchemy";
import { bytesToHex, deriveDepositAddress } from "../src/derivation";
import { workflowInstanceId } from "../src/workflow";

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
            rawContract: { address: env.ETH_USDC_CONTRACT },
            log: { removed: false },
          },
          {
            hash: `0x${"11".repeat(32)}`,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT },
            log: { removed: true },
          },
          {
            hash: `0x${"22".repeat(32)}`,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: `0x${"99".repeat(20)}` },
            log: { removed: false },
          },
          {
            hash: `0x${"33".repeat(32)}`,
            toAddress: `0x${"44".repeat(20)}`,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT },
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
    expect(await firstWebhook.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0 });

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
    expect(await replayWebhook.json()).toEqual({ ok: true, scheduled: 0, deduplicated: 1 });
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

    const expectedId = await workflowInstanceId("Base", BASE_TX_HASH, TEST_PRINCIPAL);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "nothing_to_claim" });
      await m.mockStepResult(
        { name: "claim-deposits-for-on-retry" },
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
            rawContract: { address: env.BASE_USDC_CONTRACT },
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
    expect(await response.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0 });

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "2500000000",
    });
  });

  it("enforces rate limiting on /watch per client IP", async () => {
    const rateLimitedIp = "198.51.100.99";
    let saw429 = false;
    for (let i = 0; i < 35; i += 1) {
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
  });

  it("completes workflow cleanly on below-minimum and terminal nothing-to-claim outcomes", async () => {
    const belowMinTx = `0x${"ef".repeat(32)}`;
    const belowMinId = await workflowInstanceId("Ethereum", belowMinTx, TEST_PRINCIPAL);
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
        params: { chain: "Ethereum", principal: TEST_PRINCIPAL, txHash: belowMinTx },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "below_minimum",
        amount: "500000000",
      });
    }

    const emptyTx = `0x${"fe".repeat(32)}`;
    const emptyId = await workflowInstanceId("Base", emptyTx, TEST_PRINCIPAL);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, emptyId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "nothing_to_claim" });
        await m.mockStepResult({ name: "claim-deposits-for-on-retry" }, { status: "nothing_to_claim" });
      });
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: emptyId,
        params: { chain: "Base", principal: TEST_PRINCIPAL, txHash: emptyTx },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "nothing_to_claim",
      });
    }
  });
});
