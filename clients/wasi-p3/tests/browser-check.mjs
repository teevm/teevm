import { build } from "esbuild";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = process.env.TEEVM_JCO_DIR;
const out = mkdtempSync(join(tmpdir(), "teevm-browser-"));
await build({
  entryPoints: [`${dir}/teevm.js`],
  bundle: true,
  format: "esm",
  platform: "browser",
  outfile: join(out, "teevm.js"),
  nodePaths: [new URL("../node_modules", import.meta.url).pathname],
  logLevel: "silent",
});
writeFileSync(
  join(out, "check.ts"),
  `import { api } from ${JSON.stringify(join(dir, "teevm.js"))};\n` +
    `import type { Config, RunRequest } from ${JSON.stringify(new URL("../js/client.d.ts", import.meta.url).pathname)};\n` +
    `const config: Config = {\n` +
    `  url: "http://127.0.0.1:8000",\n` +
    `  canisterId: "aaaaa-aa",\n` +
    `  identity: { tag: "anonymous" },\n` +
    `  rootKey: new Uint8Array(),\n` +
    `};\n` +
    `const request: RunRequest = {\n` +
    `  vk: new Uint8Array(32),\n` +
    `  nonce: new Uint8Array(32),\n` +
    `  signingNonce: new Uint8Array(32),\n` +
    `  plaintext: new Uint8Array(),\n` +
    `  schemes: ["ed25519"],\n` +
    `};\n` +
    `void api;\n` +
    `void config;\n` +
    `void request;\n`,
);
console.log(`browser bundle ${join(out, "teevm.js")}`);
