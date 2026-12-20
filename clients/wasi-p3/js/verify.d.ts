/**
 * Documented JS/TS surface for the transpiled verify-only `teevm:verify` component.
 *
 * Build the crate for `wasm32-unknown-unknown` without the `prove` feature, wrap the
 * module with `jco new`, then run `jco transpile`. Import `verify` from that module.
 * The component imports nothing from the host, so every function is synchronous and
 * runs in a browser or Node without JSPI or a WASI shim.
 */

import type {
  VerifyAttestationRequest,
  VerifyProofRequest,
  VerifyPublicKeysRequest,
  VerifyRunRequest,
} from "./client.js";

export type {
  SchemeBytes,
  SignatureScheme,
  VerifyAttestationRequest,
  VerifyProofRequest,
  VerifyPublicKeysRequest,
  VerifyRunRequest,
} from "./client.js";

/**
 * Checks the IC certificate that binds an attestation key.
 * @returns The verified public key.
 * @throws Error when the certificate or key binding fails.
 */
export function verifyAttestationKey(request: VerifyAttestationRequest): Uint8Array;

/**
 * Checks the Falcon attestation of scheme public keys.
 * @throws Error when the attestation does not verify.
 */
export function verifyPublicKeys(request: VerifyPublicKeysRequest): void;

/**
 * Checks stdout signatures under scheme public keys.
 * @throws Error when a signature does not verify.
 */
export function verifyRun(request: VerifyRunRequest): void;

/**
 * Checks a whole run: certificate, attestation, then every stdout signature.
 * @throws Error naming the first check that fails.
 */
export function verifyProof(request: VerifyProofRequest): void;
