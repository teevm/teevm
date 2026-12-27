import { env, exports } from "cloudflare:workers";
import { introspectWorkflow, introspectWorkflowInstance } from "cloudflare:test";
import { Principal } from "@icp-sdk/core/principal";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { computeAlchemySignature } from "../src/alchemy";
import { bytesToHex, deriveDepositAddress } from "../src/derivation";
import { addressPrincipalKey, watchRegistryStub } from "../src/index";
import { pendingDepositsStub, workflowInstanceId } from "../src/workflow";

const TEST_PRINCIPAL = Principal.fromUint8Array(new Uint8Array(29).fill(0x2a)).toText();
const ETH_TX_HASH = `0x${"ab".repeat(32)}`;
const BASE_TX_HASH = `0x${"cd".repeat(32)}`;

function configureTestEnv(): void {
  const rootPriv = new Uint8Array(32).fill(0x11);
  const rootPub = secp256k1.getPublicKey(rootPriv, true);
  const rootChainCode = new Uint8Array(32).fill(0x22);

  env.LEDGER_ROOT_PUBLIC_KEY = bytesToHex(rootPub);
  env.LEDGER_ROOT_CHAIN_CODE = bytesToHex(rootChainCode);
  env.ALCHEMY_NOTIFY_TOKEN = "test-notify-token";
  env.ALCHEMY_ETH_WEBHOOK_ID = "wh_eth_test";
  env.ALCHEMY_BASE_WEBHOOK_ID = "wh_base_test";
  env.ALCHEMY_ETH_SIGNING_KEY = "eth-signing-secret";
  env.ALCHEMY_BASE_SIGNING_KEY = "base-signing-secret";
  env.ETH_FINALITY_DELAY_SECONDS = "0";
  env.BASE_FINALITY_DELAY_SECONDS = "0";
  env.LATE_FINALITY_RETRY_DELAY_SECONDS = "1";
  env.RATE_LIMIT_RETRY_DELAY_SECONDS = "1";
  env.RATE_LIMIT_MAX_RETRIES = "3";
  env.MIN_DEPOSIT_BASE_UNITS = "10000000";
  env.MIN_PENDING_TRANSFER_BASE_UNITS = "500000";
  env.MAX_WATCHED_ADDRESSES = "10000";
}

async function signBody(body: string, signingKey: string): Promise<string> {
  const sig = await computeAlchemySignature(new TextEncoder().encode(body), signingKey);
  return bytesToHex(sig);
}

describe("deposit-watcher worker", () => {
  beforeEach(() => {
    configureTestEnv();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("watches a principal idempotently using write-once KV keys and schedules an idempotent workflow", async () => {
    const alchemyCalls: Array<{ url: string; token: string | null; body: unknown }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      alchemyCalls.push({
        url,
        token: headers.get("X-Alchemy-Token"),
        body: init?.body ? JSON.parse(String(init.body)) : null,
      });
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const firstWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ principal: TEST_PRINCIPAL }),
    });
    expect(firstWatch.status).toBe(200);
    const watchData = (await firstWatch.json()) as { address: string; principal: string; watched: boolean };
    expect(watchData.principal).toBe(TEST_PRINCIPAL);
    expect(watchData.watched).toBe(true);
    expect(watchData.address).toMatch(/^0x[0-9a-fA-F]{40}$/);

    const expectedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    expect(watchData.address).toBe(expectedAddress);
    expect(alchemyCalls).toHaveLength(2);
    expect(alchemyCalls[0]?.token).toBe("test-notify-token");
    expect(alchemyCalls.map((call) => (call.body as { webhook_id: string }).webhook_id)).toEqual([
      "wh_eth_test",
      "wh_base_test",
    ]);

    const secondWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
      body: JSON.stringify({ principal: TEST_PRINCIPAL }),
    });
    expect(secondWatch.status).toBe(200);
    expect(alchemyCalls).toHaveLength(2);

    const ethPayload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "ETH_MAINNET",
        activity: [
          {
            hash: ETH_TX_HASH,
            toAddress: expectedAddress,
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

  it("persists separate write-once KV keys on partial /watch failure so deposits still match and retries only add missing webhooks", async () => {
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

    const registry = watchRegistryStub(env);
    expect(await env.WATCHED_ADDRESSES.get(addressPrincipalKey(derivedLower))).toBe(partialPrincipal);
    expect(await registry.getPrincipal(derivedLower)).toBe(partialPrincipal);
    expect(await registry.getRegisteredWebhooks(derivedLower)).toEqual(["wh_eth_test"]);

    const ethTx = `0x${"71".repeat(32)}`;
    const expectedId = workflowInstanceId("Ethereum", [ethTx], partialPrincipal);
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
    expect(await registry.getRegisteredWebhooks(derivedLower)).toEqual(["wh_base_test", "wh_eth_test"]);
  });

  it("atomically merges concurrent $5 webhooks without lost updates and schedules their combined batch", async () => {
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), TEST_PRINCIPAL);

    const txA = `0x${"5a".repeat(32)}`;
    const txB = `0x${"5b".repeat(32)}`;
    const expectedBatchId = workflowInstanceId("Base", [txA, txB], TEST_PRINCIPAL);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedBatchId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const payloadA = JSON.stringify({
      webhookId: "wh_base_test",
      id: "whevt_concurrent_1",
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
    const payloadB = JSON.stringify({
      webhookId: "wh_base_test",
      id: "whevt_concurrent_2",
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
    const [sigA, sigB] = await Promise.all([
      signBody(payloadA, env.ALCHEMY_BASE_SIGNING_KEY),
      signBody(payloadB, env.ALCHEMY_BASE_SIGNING_KEY),
    ]);

    const [resA, resB] = await Promise.all([
      exports.default.fetch("https://watcher.test/webhook/base", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Alchemy-Signature": sigA },
        body: payloadA,
      }),
      exports.default.fetch("https://watcher.test/webhook/base", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Alchemy-Signature": sigB },
        body: payloadB,
      }),
    ]);

    expect(resA.status).toBe(200);
    expect(resB.status).toBe(200);
    const bodyA = (await resA.json()) as { scheduled: number; queued: number; deduplicated: number };
    const bodyB = (await resB.json()) as { scheduled: number; queued: number; deduplicated: number };
    expect(bodyA.scheduled + bodyB.scheduled).toBe(1);
    expect(bodyA.queued + bodyB.queued).toBe(1);

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "1000000000",
    });

    const stub = pendingDepositsStub(env, "Base", TEST_PRINCIPAL);
    expect(await stub.listPending()).toEqual([]);
  });

  it("splits 21 distinct $10 deposits into two batches without dropping any hash", async () => {
    const burstPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x77)).toText();
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(burstPrincipal).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), burstPrincipal);

    const hashes = Array.from({ length: 21 }, (_, idx) => {
      const hex = (idx + 1).toString(16).padStart(2, "0");
      return `0x${hex.repeat(32)}`;
    });

    await using workflow = await introspectWorkflow(env.DEPOSIT_CLAIM_WORKFLOW);
    await workflow.modifyAll(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "20000000000" },
      );
    });

    const payload = JSON.stringify({
      webhookId: "wh_base_test",
      id: "whevt_burst_21",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "BASE_MAINNET",
        activity: hashes.map((hash) => ({
          hash,
          toAddress: derivedAddress,
          category: "token",
          rawContract: { address: env.BASE_USDC_CONTRACT, rawValue: "0x989680" },
          log: { removed: false },
        })),
      },
    });
    const sig = await signBody(payload, env.ALCHEMY_BASE_SIGNING_KEY);
    const res = await exports.default.fetch("https://watcher.test/webhook/base", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Alchemy-Signature": sig },
      body: payload,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, scheduled: 2, deduplicated: 0, queued: 0 });

    const instances = await workflow.get();
    expect(instances).toHaveLength(2);
    for (const inst of instances) {
      await inst.waitForStatus("complete");
    }
    const stub = pendingDepositsStub(env, "Base", burstPrincipal);
    expect(await stub.listPending()).toEqual([]);
  });

  it("retains unfinalized $5 transfer after partial batch credit and sweeps it with a later $5 deposit", async () => {
    const partialBatchPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x88)).toText();
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(partialBatchPrincipal).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), partialBatchPrincipal);

    const txFinalized10 = `0x${"81".repeat(32)}`;
    const txUnfinalized5 = `0x${"82".repeat(32)}`;
    const txLater5 = `0x${"83".repeat(32)}`;

    const firstBatchId = workflowInstanceId("Ethereum", [txFinalized10, txUnfinalized5], partialBatchPrincipal);
    await using firstInstance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, firstBatchId);
    await firstInstance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
      await m.mockStepResult(
        { name: "claim-deposits-for-on-1" },
        { status: "below_minimum", amount: "500000000" },
      );
    });

    const firstPayload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_partial_credit_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "ETH_MAINNET",
        activity: [
          {
            hash: txFinalized10,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x989680" },
            log: { removed: false },
          },
          {
            hash: txUnfinalized5,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x4c4b40" },
            log: { removed: false },
          },
        ],
      },
    });
    const firstSig = await signBody(firstPayload, env.ALCHEMY_ETH_SIGNING_KEY);
    const firstRes = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Alchemy-Signature": firstSig },
      body: firstPayload,
    });
    expect(firstRes.status).toBe(200);
    await firstInstance.waitForStatus("complete");
    expect(await firstInstance.getOutput()).toEqual({
      status: "credited",
      credited: "1000000000",
    });

    const stub = pendingDepositsStub(env, "Ethereum", partialBatchPrincipal);
    const pendingAfterPartial = await stub.listPending();
    expect(pendingAfterPartial.map((e) => e.txHash).sort()).toEqual([txFinalized10, txUnfinalized5].sort());

    const secondBatchId = workflowInstanceId(
      "Ethereum",
      [txFinalized10, txUnfinalized5, txLater5],
      partialBatchPrincipal,
    );
    await using secondInstance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, secondBatchId);
    await secondInstance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const secondPayload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_partial_credit_2",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "ETH_MAINNET",
        activity: [
          {
            hash: txLater5,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x4c4b40" },
            log: { removed: false },
          },
        ],
      },
    });
    const secondSig = await signBody(secondPayload, env.ALCHEMY_ETH_SIGNING_KEY);
    const secondRes = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Alchemy-Signature": secondSig },
      body: secondPayload,
    });
    expect(secondRes.status).toBe(200);
    expect(await secondRes.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0, queued: 0 });

    await secondInstance.waitForStatus("complete");
    expect(await secondInstance.getOutput()).toEqual({
      status: "credited",
      credited: "1000000000",
    });
    expect(await stub.listPending()).toEqual([]);
  });

  it("handles Base webhook on shared /webhook route and retries late finality once", async () => {
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(TEST_PRINCIPAL).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), TEST_PRINCIPAL);

    const expectedId = workflowInstanceId("Base", [BASE_TX_HASH], TEST_PRINCIPAL);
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
      id: "whevt_2",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "BASE_MAINNET",
        activity: [
          {
            hash: BASE_TX_HASH,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.BASE_USDC_CONTRACT, rawValue: "0x17d7840" },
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

  it("retries rate-limited claims across multiple sleeps and handles below_minimum / nothing_to_claim", async () => {
    const rateLimitedTx = `0x${"dd".repeat(32)}`;
    const rateLimitedId = workflowInstanceId("Base", [rateLimitedTx], TEST_PRINCIPAL);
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
        params: {
          chain: "Base",
          principal: TEST_PRINCIPAL,
          entries: [{ txHash: rateLimitedTx, amountBaseUnits: "15000000" }],
        },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "credited",
        credited: "1500000000",
      });
    }

    const belowMinTx = `0x${"ef".repeat(32)}`;
    const belowMinId = workflowInstanceId("Ethereum", [belowMinTx], TEST_PRINCIPAL);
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
        params: {
          chain: "Ethereum",
          principal: TEST_PRINCIPAL,
          entries: [{ txHash: belowMinTx, amountBaseUnits: "5000000" }],
        },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "below_minimum",
        amount: "500000000",
      });
      const stub = pendingDepositsStub(env, "Ethereum", TEST_PRINCIPAL);
      expect(await stub.listPending()).toEqual([{ txHash: belowMinTx, amountBaseUnits: "5000000" }]);
    }

    const emptyTx = `0x${"fe".repeat(32)}`;
    const emptyId = workflowInstanceId("Base", [emptyTx], TEST_PRINCIPAL);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, emptyId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "nothing_to_claim" });
        await m.mockStepResult({ name: "claim-deposits-for-on-1" }, { status: "nothing_to_claim" });
      });
      await env.DEPOSIT_CLAIM_WORKFLOW.create({
        id: emptyId,
        params: {
          chain: "Base",
          principal: TEST_PRINCIPAL,
          entries: [{ txHash: emptyTx, amountBaseUnits: "10000000" }],
        },
      });
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({ status: "nothing_to_claim" });
    }
  });

  it("enforces MAX_WATCHED_ADDRESSES cap on new registrations while still allowing already-watched principals", async () => {
    const registry = watchRegistryStub(env);
    const existingCount = await registry.countWatched();
    env.MAX_WATCHED_ADDRESSES = String(existingCount + 2);
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(JSON.stringify({}), { status: 200 }));

    const p1 = Principal.fromUint8Array(new Uint8Array(29).fill(0x31)).toText();
    const p2 = Principal.fromUint8Array(new Uint8Array(29).fill(0x32)).toText();
    const p3 = Principal.fromUint8Array(new Uint8Array(29).fill(0x33)).toText();

    const r1 = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.21" },
      body: JSON.stringify({ principal: p1 }),
    });
    expect(r1.status).toBe(200);

    const r2 = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.22" },
      body: JSON.stringify({ principal: p2 }),
    });
    expect(r2.status).toBe(200);

    const repeatWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.23" },
      body: JSON.stringify({ principal: p1 }),
    });
    expect(repeatWatch.status).toBe(200);

    const cappedWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.24" },
      body: JSON.stringify({ principal: p3 }),
    });
    expect(cappedWatch.status).toBe(429);
  });

  it("rejects invalid webhook signatures, anonymous principal, and malformed watch requests", async () => {
    const anonResponse = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.11" },
      body: JSON.stringify({ principal: "2vxsx-fae" }),
    });
    expect(anonResponse.status).toBe(400);

    const missingSig = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(missingSig.status).toBe(401);

    const badSig = await exports.default.fetch("https://watcher.test/webhook/ethereum", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Alchemy-Signature": "00".repeat(32),
      },
      body: "{}",
    });
    expect(badSig.status).toBe(401);

    let chunksPulled = 0;
    const oversizedStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        if (chunksPulled > 20) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array(2048).fill(0x61));
      },
    });
    const oversizedWatch = await exports.default.fetch("https://watcher.test/watch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.12",
      },
      body: oversizedStream,
    });
    expect(oversizedWatch.status).toBe(413);
    expect(chunksPulled).toBeLessThan(10);
  });

  it("rate limits excessive /watch requests per client IP", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(JSON.stringify({}), { status: 200 }));

    let limited = false;
    for (let i = 0; i < 15; i += 1) {
      const response = await exports.default.fetch("https://watcher.test/watch", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.99" },
        body: JSON.stringify({ principal: TEST_PRINCIPAL }),
      });
      if (response.status === 429) {
        limited = true;
        break;
      }
      expect(response.status).toBe(200);
    }
    expect(limited).toBe(true);
  });
});
