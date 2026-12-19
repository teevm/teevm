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
    `import type { Identity, RunOptions } from ${JSON.stringify(declarations)};\n` +
    `const identity: Identity = { tag: "anonymous" };\n` +
    `api.open(identity);\n` +
    `const options: RunOptions = {\n` +
    `  schemes: ["fn-dsa-1024-v0-4-0"],\n` +
    `};\n` +
    `void api.run(new Uint8Array(32), new Uint8Array(), options);\n`,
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
