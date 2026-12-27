import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const TEST_ROOT_PUBLIC_KEY =
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TEST_ROOT_CHAIN_CODE =
  "1111111111111111111111111111111111111111111111111111111111111111";
const TEST_ED25519_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MC4CAQAwBQYDK2VwBCIEIFFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR",
  "-----END PRIVATE KEY-----",
].join("\n");

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          LEDGER_ROOT_PUBLIC_KEY: TEST_ROOT_PUBLIC_KEY,
          LEDGER_ROOT_CHAIN_CODE: TEST_ROOT_CHAIN_CODE,
          ALCHEMY_ETH_WEBHOOK_ID: "wh_eth_test",
          ALCHEMY_BASE_WEBHOOK_ID: "wh_base_test",
          ALCHEMY_NOTIFY_TOKEN: "test-alchemy-notify-token",
          ALCHEMY_ETH_SIGNING_KEY: "whsec_eth_test_signing_key",
          ALCHEMY_BASE_SIGNING_KEY: "whsec_base_test_signing_key",
          CLAIMER_IDENTITY_PEM: TEST_ED25519_PEM,
        },
      },
    }),
  ],
});
