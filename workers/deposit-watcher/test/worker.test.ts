import { env, exports } from "cloudflare:workers";
import { introspectWorkflow, introspectWorkflowInstance, runInDurableObject } from "cloudflare:test";
import { Principal } from "@icp-sdk/core/principal";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { computeAlchemySignature } from "../src/alchemy";
import { bytesToHex, deriveDepositAddress } from "../src/derivation";
import { addressPrincipalKey, watchRegistryStub } from "../src/index";
import { pendingDepositsStub, workflowRunnerId } from "../src/workflow";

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

  it("watches a principal idempotently and schedules an idempotent workflow", async () => {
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

  it("persists registration progress in WatchRegistry on partial /watch failure so deposits still match and retries only add missing webhooks", async () => {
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
    const expectedId = workflowRunnerId("Ethereum", partialPrincipal, 1);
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
    const concurrentPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x55)).toText();
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(concurrentPrincipal).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), concurrentPrincipal);

    const txA = `0x${"5a".repeat(32)}`;
    const txB = `0x${"5b".repeat(32)}`;
    const expectedId = workflowRunnerId("Base", concurrentPrincipal, 1);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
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

    const stub = pendingDepositsStub(env, "Base", concurrentPrincipal);
    expect(await stub.listPending()).toEqual([]);
  });

  it("drains 21 distinct $10 deposits across two sequential batches without dropping any hash", async () => {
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

    const expectedId = workflowRunnerId("Base", burstPrincipal, 1);
    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "20000000000" },
      );
      await m.mockStepResult(
        { name: "claim-deposits-for-on-batch-1" },
        { status: "credited", credited: "1000000000" },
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
    expect(await res.json()).toEqual({ ok: true, scheduled: 1, deduplicated: 0, queued: 0 });

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "21000000000",
    });
    const stub = pendingDepositsStub(env, "Base", burstPrincipal);
    expect(await stub.listPending()).toEqual([]);
  });

  it("evicts finished hashes on partial credit of a 20-hash batch so the lone unfinished $5 combines with a later $5", async () => {
    const partialBatchPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x88)).toText();
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(partialBatchPrincipal).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), partialBatchPrincipal);

    const finishedHashes = Array.from({ length: 19 }, (_, idx) => {
      const hex = (0xa0 + idx).toString(16).padStart(2, "0");
      return `0x${hex.repeat(32)}`;
    });
    const txUnfinalized5 = `0x${"f1".repeat(32)}`;
    const txLater5 = `0x${"f2".repeat(32)}`;

    const firstGenId = workflowRunnerId("Ethereum", partialBatchPrincipal, 1);
    await using firstInstance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, firstGenId);
    await firstInstance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "19000000000" },
      );
      await m.mockStepResult(
        { name: "claim-deposits-for-on-1" },
        { status: "below_minimum", amount: "500000000" },
      );
      await m.mockStepResult({ name: "query-credited-0" }, finishedHashes);
    });

    const firstPayload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_partial_20_1",
      type: "ADDRESS_ACTIVITY",
      event: {
        network: "ETH_MAINNET",
        activity: [
          ...finishedHashes.map((hash) => ({
            hash,
            toAddress: derivedAddress,
            category: "token",
            rawContract: { address: env.ETH_USDC_CONTRACT, rawValue: "0x989680" },
            log: { removed: false },
          })),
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
      credited: "19000000000",
    });

    const stub = pendingDepositsStub(env, "Ethereum", partialBatchPrincipal);
    const pendingAfterPartial = await stub.listPending();
    expect(pendingAfterPartial.map((e) => ({ txHash: e.txHash, amountBaseUnits: e.amountBaseUnits }))).toEqual([
      { txHash: txUnfinalized5, amountBaseUnits: "5000000" },
    ]);

    const secondGenId = workflowRunnerId("Ethereum", partialBatchPrincipal, 2);
    await using secondInstance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, secondGenId);
    await secondInstance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const secondPayload = JSON.stringify({
      webhookId: "wh_eth_test",
      id: "whevt_partial_20_2",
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

  it("recovers via Durable Object alarm when a pending deposit exists without a started workflow", async () => {
    const alarmPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x9a)).toText();
    const alarmTx = `0x${"9a".repeat(32)}`;
    const expectedId = workflowRunnerId("Ethereum", alarmPrincipal, 1);

    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const stub = pendingDepositsStub(env, "Ethereum", alarmPrincipal);
    await stub.recordDeposits(
      "Ethereum",
      alarmPrincipal,
      [{ txHash: alarmTx, amountBaseUnits: "10000000" }],
      "20000000",
    );
    expect(await stub.listPending()).toHaveLength(1);

    await runInDurableObject(stub, async (doInstance) => {
      await doInstance.alarm();
    });

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "1000000000",
    });
    expect(await stub.listPending()).toEqual([]);
  });

  it("continues claiming inside the same workflow when partial credit still leaves >= $10 remaining", async () => {
    const multiPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x9b)).toText();
    const tx1 = `0x${"b1".repeat(32)}`;
    const tx2 = `0x${"b2".repeat(32)}`;
    const tx3 = `0x${"b3".repeat(32)}`;
    const expectedId = workflowRunnerId("Base", multiPrincipal, 1);

    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, expectedId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
      await m.mockStepResult(
        { name: "claim-deposits-for-on-1" },
        { status: "credited", credited: "1000000000" },
      );
      await m.mockStepResult({ name: "query-credited-0" }, [tx1, tx2]);
      await m.mockStepResult(
        { name: "claim-deposits-for-on-batch-1" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const stub = pendingDepositsStub(env, "Base", multiPrincipal);
    await stub.recordDeposits(
      "Base",
      multiPrincipal,
      [
        { txHash: tx1, amountBaseUnits: "10000000" },
        { txHash: tx2, amountBaseUnits: "10000000" },
        { txHash: tx3, amountBaseUnits: "10000000" },
      ],
      "10000000",
    );

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "3000000000",
    });
    expect(await stub.listPending()).toEqual([]);
  });

  it("handles Base webhook on shared /webhook route and retries late finality once", async () => {
    const basePrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x44)).toText();
    const derivedAddress = deriveDepositAddress(
      env.LEDGER_ROOT_PUBLIC_KEY,
      env.LEDGER_ROOT_CHAIN_CODE,
      Principal.fromText(basePrincipal).toUint8Array(),
    );
    await env.WATCHED_ADDRESSES.put(addressPrincipalKey(derivedAddress.toLowerCase()), basePrincipal);

    const expectedId = workflowRunnerId("Base", basePrincipal, 1);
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
    const rlPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x91)).toText();
    const rateLimitedTx = `0x${"dd".repeat(32)}`;
    const rateLimitedId = workflowRunnerId("Base", rlPrincipal, 1);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, rateLimitedId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult(
          { name: "claim-deposits-for-on" },
          { status: "rate_limited", message: "too many delegated claims; try again later" },
        );
        await m.mockStepResult(
          { name: "claim-deposits-for-on-rl-1" },
          { status: "rate_limited", message: "too many delegated claims; try again later" },
        );
        await m.mockStepResult(
          { name: "claim-deposits-for-on-rl-2" },
          { status: "credited", credited: "1500000000" },
        );
      });
      const stub = pendingDepositsStub(env, "Base", rlPrincipal);
      await stub.recordDeposits(
        "Base",
        rlPrincipal,
        [{ txHash: rateLimitedTx, amountBaseUnits: "15000000" }],
        "10000000",
      );
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "credited",
        credited: "1500000000",
      });
    }

    const belowMinPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x92)).toText();
    const belowMinTx = `0x${"ef".repeat(32)}`;
    const belowMinId = workflowRunnerId("Ethereum", belowMinPrincipal, 1);
    {
      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, belowMinId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult(
          { name: "claim-deposits-for-on" },
          { status: "below_minimum", amount: "500000000" },
        );
        await m.mockStepResult(
          { name: "claim-deposits-for-on-1" },
          { status: "below_minimum", amount: "500000000" },
        );
        await m.mockStepResult({ name: "query-credited-0" }, []);
      });
      const stub = pendingDepositsStub(env, "Ethereum", belowMinPrincipal);
      await stub.recordDeposits(
        "Ethereum",
        belowMinPrincipal,
        [{ txHash: belowMinTx, amountBaseUnits: null }],
        "10000000",
      );
      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "below_minimum",
        amount: "500000000",
      });
      expect(
        (await stub.listPending()).map((e) => ({ txHash: e.txHash, amountBaseUnits: e.amountBaseUnits })),
      ).toEqual([{ txHash: belowMinTx, amountBaseUnits: "5000000" }]);
    }

    const emptyPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x93)).toText();
    const emptyTx = `0x${"fe".repeat(32)}`;
    const emptyId = workflowRunnerId("Base", emptyPrincipal, 1);
    {
      const prevRetries = env.UNFINALIZED_MAX_RETRIES;
      env.UNFINALIZED_MAX_RETRIES = "1";
      try {
        await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, emptyId);
        await instance.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "nothing_to_claim" });
          await m.mockStepResult({ name: "claim-deposits-for-on-1" }, { status: "nothing_to_claim" });
          await m.mockStepResult({ name: "query-credited-0" }, []);
        });
        const stub = pendingDepositsStub(env, "Base", emptyPrincipal);
        await stub.recordDeposits(
          "Base",
          emptyPrincipal,
          [{ txHash: emptyTx, amountBaseUnits: "10000000" }],
          "10000000",
        );
        await instance.waitForStatus("complete");
        expect(await instance.getOutput()).toEqual({ status: "nothing_to_claim" });
      } finally {
        env.UNFINALIZED_MAX_RETRIES = prevRetries;
      }
    }
  });

  it("keeps unfinalized deposits pending on partial credit and credits them once finalized", async () => {
    const latePrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x94)).toText();
    const tx1 = `0x${"11".repeat(32)}`;
    const tx2 = `0x${"22".repeat(32)}`;
    const tx3 = `0x${"33".repeat(32)}`;
    const runnerId = workflowRunnerId("Ethereum", latePrincipal, 1);

    await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId);
    await instance.modify(async (m) => {
      await m.disableSleeps();
      await m.mockStepResult(
        { name: "claim-deposits-for-on" },
        { status: "credited", credited: "1000000000" },
      );
      await m.mockStepResult(
        { name: "claim-deposits-for-on-1" },
        { status: "below_minimum", amount: "500000000" },
      );
      await m.mockStepResult({ name: "query-credited-0" }, [tx1]);
      await m.mockStepResult(
        { name: "claim-deposits-for-on-batch-1" },
        { status: "credited", credited: "1000000000" },
      );
    });

    const stub = pendingDepositsStub(env, "Ethereum", latePrincipal);
    await stub.recordDeposits(
      "Ethereum",
      latePrincipal,
      [
        { txHash: tx1, amountBaseUnits: "10000000" },
        { txHash: tx2, amountBaseUnits: "5000000" },
        { txHash: tx3, amountBaseUnits: "5000000" },
      ],
      "10000000",
    );

    await instance.waitForStatus("complete");
    expect(await instance.getOutput()).toEqual({
      status: "credited",
      credited: "2000000000",
    });
    expect(await stub.listPending()).toEqual([]);
  });

  it("stops below-minimum deposits without infinite restarts even when MIN_DEPOSIT_BASE_UNITS is 0", async () => {
    const zeroMinPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x95)).toText();
    const smallTx1 = `0x${"41".repeat(32)}`;
    const smallTx2 = `0x${"42".repeat(32)}`;
    const runnerId1 = workflowRunnerId("Ethereum", zeroMinPrincipal, 1);
    const runnerId2 = workflowRunnerId("Ethereum", zeroMinPrincipal, 2);
    const prevMin = env.MIN_DEPOSIT_BASE_UNITS;
    env.MIN_DEPOSIT_BASE_UNITS = "0";
    try {
      const stub = pendingDepositsStub(env, "Ethereum", zeroMinPrincipal);
      {
        await using instance1 = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId1);
        await instance1.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult(
            { name: "claim-deposits-for-on" },
            { status: "below_minimum", amount: "500000000" },
          );
          await m.mockStepResult({ name: "query-credited-0" }, []);
        });

        await stub.recordDeposits(
          "Ethereum",
          zeroMinPrincipal,
          [{ txHash: smallTx1, amountBaseUnits: "5000000" }],
          "0",
        );

        await instance1.waitForStatus("complete");
        expect(await instance1.getOutput()).toEqual({
          status: "below_minimum",
          amount: "500000000",
        });
        expect(await stub.getActiveWorkflowId()).toBeNull();
      }

      {
        await using instance2 = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId2);
        await instance2.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult(
            { name: "claim-deposits-for-on" },
            { status: "credited", credited: "1000000000" },
          );
        });

        await stub.recordDeposits(
          "Ethereum",
          zeroMinPrincipal,
          [{ txHash: smallTx2, amountBaseUnits: "5000000" }],
          "0",
        );

        await instance2.waitForStatus("complete");
        expect(await instance2.getOutput()).toEqual({
          status: "credited",
          credited: "1000000000",
        });
        expect(await stub.listPending()).toEqual([]);
      }
    } finally {
      env.MIN_DEPOSIT_BASE_UNITS = prevMin;
    }
  });

  it("makes handoffContinuation idempotent on retries and fences stale workflows out of nextBatch", async () => {
    const handoffPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x96)).toText();
    const txHash = `0x${"55".repeat(32)}`;
    const parentId = workflowRunnerId("Base", handoffPrincipal, 1);
    const childId = workflowRunnerId("Base", handoffPrincipal, 2);
    const prevDelay = env.BASE_FINALITY_DELAY_SECONDS;
    env.BASE_FINALITY_DELAY_SECONDS = "600";
    try {
      const stub = pendingDepositsStub(env, "Base", handoffPrincipal);
      await using parentInstance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, parentId);
      await using childInstance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, childId);
      await parentInstance.modify(async (m) => {
        await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "credited", credited: "1000000000" });
      });
      await childInstance.modify(async (m) => {
        await m.mockStepResult({ name: "claim-deposits-for-on" }, { status: "credited", credited: "1000000000" });
      });

      await stub.recordDeposits(
        "Base",
        handoffPrincipal,
        [{ txHash, amountBaseUnits: "10000000" }],
        "10000000",
      );
      expect(await stub.getActiveWorkflowId()).toBe(parentId);

      const firstChild = await stub.handoffContinuation(parentId, "Base", handoffPrincipal, "10000000");
      const retriedChild = await stub.handoffContinuation(parentId, "Base", handoffPrincipal, "10000000");
      expect(firstChild).toBe(childId);
      expect(retriedChild).toBe(childId);
      expect(await stub.getActiveWorkflowId()).toBe(childId);

      expect(await stub.nextBatch(parentId, 0, "10000000")).toEqual({ action: "done" });
      const childBatch = await stub.nextBatch(childId, 0, "10000000");
      expect(childBatch.action).toBe("claim");
      expect(await stub.getActiveWorkflowId()).toBe(childId);
    } finally {
      env.BASE_FINALITY_DELAY_SECONDS = prevDelay;
    }
  });

  it("forms a qualifying 20-hash batch across chunk boundaries when MIN_DEPOSIT_BASE_UNITS is raised", async () => {
    const highMinPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x97)).toText();
    const smallHashes = Array.from({ length: 20 }, (_, i) => {
      const hex = (i + 1).toString(16).padStart(2, "0");
      return `0x${hex.repeat(32)}`;
    });
    const bigHash = `0x${"ab".repeat(32)}`;
    const runnerId = workflowRunnerId("Ethereum", highMinPrincipal, 1);
    const prevMin = env.MIN_DEPOSIT_BASE_UNITS;
    env.MIN_DEPOSIT_BASE_UNITS = "20000000";
    try {
      const stub = pendingDepositsStub(env, "Ethereum", highMinPrincipal);
      const firstResult = await stub.recordDeposits(
        "Ethereum",
        highMinPrincipal,
        smallHashes.map((txHash) => ({ txHash, amountBaseUnits: "500000" })),
        "20000000",
      );
      expect(firstResult).toEqual({ scheduled: 0, queued: 1, deduplicated: 0 });
      expect(await stub.getActiveWorkflowId()).toBeNull();

      await using instance = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId);
      await instance.modify(async (m) => {
        await m.disableSleeps();
        await m.mockStepResult(
          { name: "claim-deposits-for-on" },
          { status: "credited", credited: "2050000000" },
        );
      });

      const secondResult = await stub.recordDeposits(
        "Ethereum",
        highMinPrincipal,
        [{ txHash: bigHash, amountBaseUnits: "11000000" }],
        "20000000",
      );
      expect(secondResult).toEqual({ scheduled: 1, queued: 0, deduplicated: 0 });

      await instance.waitForStatus("complete");
      expect(await instance.getOutput()).toEqual({
        status: "credited",
        credited: "2050000000",
      });
      const remaining = await stub.listPending();
      expect(remaining).toHaveLength(1);
      expect(remaining[0]?.amountBaseUnits).toBe("500000");
    } finally {
      env.MIN_DEPOSIT_BASE_UNITS = prevMin;
    }
  });

  it("claims a qualifying group of new small deposits before using older waiting rows as fillers", async () => {
    const waitingPrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x98)).toText();
    const deadHashes = Array.from({ length: 19 }, (_, i) => {
      const hex = (0x10 + i).toString(16).padStart(2, "0");
      return `0x${hex.repeat(32)}`;
    });
    const oldSmallHash = `0x${"70".repeat(32)}`;
    const newSmallHashes = Array.from({ length: 20 }, (_, i) => {
      const hex = (0x80 + i).toString(16).padStart(2, "0");
      return `0x${hex.repeat(32)}`;
    });
    const runnerId1 = workflowRunnerId("Ethereum", waitingPrincipal, 1);
    const runnerId2 = workflowRunnerId("Ethereum", waitingPrincipal, 2);
    const prevRetries = env.UNFINALIZED_MAX_RETRIES;
    env.UNFINALIZED_MAX_RETRIES = "1";
    try {
      const stub = pendingDepositsStub(env, "Ethereum", waitingPrincipal);
      {
        await using instance1 = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId1);
        await instance1.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult(
            { name: "claim-deposits-for-on" },
            { status: "below_minimum", amount: "50000000" },
          );
          await m.mockStepResult(
            { name: "claim-deposits-for-on-1" },
            { status: "below_minimum", amount: "50000000" },
          );
          await m.mockStepResult({ name: "query-credited-0" }, []);
        });

        await stub.recordDeposits(
          "Ethereum",
          waitingPrincipal,
          [
            ...deadHashes.map((txHash) => ({ txHash, amountBaseUnits: "10000000" })),
            { txHash: oldSmallHash, amountBaseUnits: "500000" },
          ],
          "10000000",
        );
        await instance1.waitForStatus("complete");
        expect(await instance1.getOutput()).toEqual({
          status: "below_minimum",
          amount: "50000000",
        });
      }

      {
        await using instance2 = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId2);
        await instance2.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult(
            { name: "claim-deposits-for-on" },
            { status: "credited", credited: "1000000000" },
          );
          await m.mockStepResult(
            { name: "claim-deposits-for-on-batch-1" },
            { status: "below_minimum", amount: "50000000" },
          );
          await m.mockStepResult(
            { name: "claim-deposits-for-on-batch-1-1" },
            { status: "below_minimum", amount: "50000000" },
          );
          await m.mockStepResult({ name: "query-credited-1" }, []);
        });

        const second = await stub.recordDeposits(
          "Ethereum",
          waitingPrincipal,
          newSmallHashes.map((txHash) => ({ txHash, amountBaseUnits: "500000" })),
          "10000000",
        );
        expect(second).toEqual({ scheduled: 1, queued: 0, deduplicated: 0 });
        await instance2.waitForStatus("complete");
        expect(await instance2.getOutput()).toEqual({
          status: "credited",
          credited: "1000000000",
        });
        const remaining = await stub.listPending();
        expect(remaining.map((entry) => entry.txHash).sort()).toEqual(
          [...deadHashes, oldSmallHash].sort(),
        );
      }
    } finally {
      env.UNFINALIZED_MAX_RETRIES = prevRetries;
    }
  });

  it("claims new deposits first and still rechecks older woken deposits when new funds arrive", async () => {
    const revivePrincipal = Principal.fromUint8Array(new Uint8Array(29).fill(0x99)).toText();
    const oldTx1 = `0x${"61".repeat(32)}`;
    const oldTx2 = `0x${"62".repeat(32)}`;
    const newTx = `0x${"63".repeat(32)}`;
    const runnerId1 = workflowRunnerId("Ethereum", revivePrincipal, 1);
    const runnerId2 = workflowRunnerId("Ethereum", revivePrincipal, 2);
    const prevRetries = env.UNFINALIZED_MAX_RETRIES;
    env.UNFINALIZED_MAX_RETRIES = "1";
    try {
      const stub = pendingDepositsStub(env, "Ethereum", revivePrincipal);
      {
        await using instance1 = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId1);
        await instance1.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult(
            { name: "claim-deposits-for-on" },
            { status: "below_minimum", amount: "500000000" },
          );
          await m.mockStepResult(
            { name: "claim-deposits-for-on-1" },
            { status: "below_minimum", amount: "500000000" },
          );
          await m.mockStepResult({ name: "query-credited-0" }, []);
        });

        await stub.recordDeposits(
          "Ethereum",
          revivePrincipal,
          [
            { txHash: oldTx1, amountBaseUnits: "5000000" },
            { txHash: oldTx2, amountBaseUnits: "5000000" },
          ],
          "10000000",
        );
        await instance1.waitForStatus("complete");
        expect(await instance1.getOutput()).toEqual({
          status: "below_minimum",
          amount: "500000000",
        });
      }

      {
        await using instance2 = await introspectWorkflowInstance(env.DEPOSIT_CLAIM_WORKFLOW, runnerId2);
        await instance2.modify(async (m) => {
          await m.disableSleeps();
          await m.mockStepResult(
            { name: "claim-deposits-for-on" },
            { status: "credited", credited: "1000000000" },
          );
          await m.mockStepResult(
            { name: "claim-deposits-for-on-batch-1" },
            { status: "credited", credited: "1000000000" },
          );
        });

        const second = await stub.recordDeposits(
          "Ethereum",
          revivePrincipal,
          [{ txHash: newTx, amountBaseUnits: "10000000" }],
          "10000000",
        );
        expect(second).toEqual({ scheduled: 1, queued: 0, deduplicated: 0 });
        await instance2.waitForStatus("complete");
        expect(await instance2.getOutput()).toEqual({
          status: "credited",
          credited: "2000000000",
        });
        expect(await stub.listPending()).toEqual([]);
      }
    } finally {
      env.UNFINALIZED_MAX_RETRIES = prevRetries;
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

  it("rejects invalid webhook signatures, anonymous principal, oversized streams, and malformed watch requests", async () => {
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
