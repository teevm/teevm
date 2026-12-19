import { spawnSync } from "node:child_process";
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

const check = join(out, "check.ts");
const declarations = new URL("../js/client.d.ts", import.meta.url).pathname;
writeFileSync(
  check,
  `import { api } from ${JSON.stringify(`${dir}/teevm.js`)};\n` +
    `import type { Config, RunRequest } from ${JSON.stringify(declarations)};\n` +
    `const config: Config = {\n` +
    `  url: "http://127.0.0.1:8000",\n` +
    `  canisterId: "aaaaa-aa",\n` +
    `  identity: { tag: "anonymous" },\n` +
    `  rootKey: new Uint8Array(),\n` +
    `};\n` +
    `api.open(config);\n` +
    `const request: RunRequest = {\n` +
    `  vk: new Uint8Array(32),\n` +
    `  nonce: new Uint8Array(32),\n` +
    `  signingNonce: new Uint8Array(32),\n` +
    `  plaintext: new Uint8Array(),\n` +
    `  schemes: ["ed25519"],\n` +
    `};\n` +
    `void api.run(request);\n`,
);

const tsc = new URL("../node_modules/.bin/tsc", import.meta.url).pathname;
const typed = spawnSync(
  tsc,
  [
    "--strict",
    "--noEmit",
    "--target",
    "es2022",
    "--lib",
    "es2022,dom,esnext.disposable",
    "--module",
    "nodenext",
    "--moduleResolution",
    "nodenext",
    check,
  ],
  { stdio: "inherit" },
);
if (typed.status !== 0) {
  process.exit(typed.status ?? 1);
}
console.log(`browser bundle ${join(out, "teevm.js")}`);
