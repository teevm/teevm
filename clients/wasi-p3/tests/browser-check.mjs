import { spawnSync } from "node:child_process";
import { build } from "esbuild";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = process.env.TEEVM_JCO_DIR;
const verifyDir = process.env.TEEVM_VERIFY_JCO_DIR;
if (!dir || !verifyDir) {
  throw new Error("TEEVM_JCO_DIR and TEEVM_VERIFY_JCO_DIR must name the jco outputs");
}
const out = mkdtempSync(join(tmpdir(), "teevm-browser-"));

async function bundle(entry, name) {
  const result = await build({
    entryPoints: [entry],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: join(out, name),
    nodePaths: [new URL("../node_modules", import.meta.url).pathname],
    metafile: true,
    logLevel: "silent",
  });
  return Object.keys(result.metafile.inputs);
}

await bundle(`${dir}/teevm.js`, "teevm.js");
const verifyInputs = await bundle(`${verifyDir}/teevm-verify.js`, "teevm-verify.js");
const shims = verifyInputs.filter((input) => input.includes("@bytecodealliance"));
if (shims.length > 0) {
  throw new Error(`verify-only bundle pulls in host shims: ${shims.join(", ")}`);
}

const check = join(out, "check.ts");
const declarations = new URL("../js/client.d.ts", import.meta.url).pathname;
const verifyDeclarations = new URL("../js/verify.d.ts", import.meta.url).pathname;
writeFileSync(
  check,
  `import { api } from ${JSON.stringify(`${dir}/teevm.js`)};\n` +
    `import { verify } from ${JSON.stringify(`${verifyDir}/teevm-verify.js`)};\n` +
    `import type { Identity, RunOptions, VerifyPinnedProofRequest, VerifyProofRequest } from ${JSON.stringify(declarations)};\n` +
    `import type * as Verify from ${JSON.stringify(verifyDeclarations)};\n` +
    `const identity: Identity = { tag: "anonymous" };\n` +
    `api.open(identity);\n` +
    `const pinnedKey: Uint8Array = api.pinnedAttestationKey();\n` +
    `api.setPinnedAttestationKeys([pinnedKey]);\n` +
    `api.useIcCertificateAttestation();\n` +
    `const options: RunOptions = {\n` +
    `  schemes: ["fn-dsa-1024-v0-4-0"],\n` +
    `};\n` +
    `void api.run(new Uint8Array(32), new Uint8Array(), options);\n` +
    `const request: VerifyProofRequest = {\n` +
    `  attestationKey: new Uint8Array(),\n` +
    `  certificate: new Uint8Array(),\n` +
    `  canisterId: "aaaaa-aa",\n` +
    `  rootKey: new Uint8Array(),\n` +
    `  nowNs: 0n,\n` +
    `  vk: new Uint8Array(32),\n` +
    `  signingNonce: new Uint8Array(32),\n` +
    `  publicKeys: [{ scheme: "ed25519", bytes: new Uint8Array(32) }],\n` +
    `  attestation: new Uint8Array(),\n` +
    `  committed: new Uint8Array(),\n` +
    `  signatures: [{ scheme: "ed25519", bytes: new Uint8Array(64) }],\n` +
    `};\n` +
    `api.verifyProof(request);\n` +
    `const pinnedRequest: VerifyPinnedProofRequest = {\n` +
    `  vk: new Uint8Array(32),\n` +
    `  signingNonce: new Uint8Array(32),\n` +
    `  publicKeys: [{ scheme: "ed25519", bytes: new Uint8Array(32) }],\n` +
    `  attestation: new Uint8Array(),\n` +
    `  committed: new Uint8Array(),\n` +
    `  signatures: [{ scheme: "ed25519", bytes: new Uint8Array(64) }],\n` +
    `};\n` +
    `api.verifyPinnedProof(pinnedRequest);\n` +
    `const verifyRequest: Verify.VerifyPinnedProofRequest = pinnedRequest;\n` +
    `verify.verifyPinnedProof(verifyRequest);\n` +
    `const verifyKey: Uint8Array = verify.pinnedAttestationKey();\n` +
    `void verifyKey;\n` +
    `const declared: typeof Verify = verify;\n` +
    `const transpiled: typeof verify = declared;\n` +
    `void transpiled;\n`,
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
console.log(`browser bundles ${join(out, "teevm.js")} ${join(out, "teevm-verify.js")}`);
