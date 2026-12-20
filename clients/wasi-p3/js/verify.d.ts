/**
 * Documented JS/TS surface for the transpiled verify-only `teevm:verify` component.
 *
 * Build the crate for `wasm32-unknown-unknown` without the `prove` feature, wrap the
 * module with `jco new`, then run `jco transpile`. Import `verify` from that module.
 * The component imports nothing from the host and excludes IC certificate / BLS / CBOR
 * verification, so every function is synchronous and runs in a browser or Node without
 * JSPI or a WASI shim.
 */

import type {
  VerifyPinnedProofRequest,
  VerifyPublicKeysRequest,
  VerifyRunRequest,
} from "./client.js";

export type {
  SchemeBytes,
  SignatureScheme,
  VerifyPinnedProofRequest,
  VerifyPublicKeysRequest,
  VerifyRunRequest,
} from "./client.js";

/**
 * Returns the pinned Falcon-1024 attestation verifying key (1793 bytes).
 */
export function pinnedAttestationKey(): Uint8Array;

/**
 * Checks the Falcon attestation of scheme public keys.
 * Empty `attestationKey` selects the pinned mainnet attestation key.
 * Empty `canisterId` selects the mainnet teeVM canister id.
 * @throws Error when the attestation does not verify.
 */
export function verifyPublicKeys(request: VerifyPublicKeysRequest): void;

/**
 * Checks stdout signatures under scheme public keys.
 * @throws Error when a signature does not verify.
 */
export function verifyRun(request: VerifyRunRequest): void;

/**
 * Checks a whole run offline under pinned attestation key(s): attestation,
 * then every stdout signature. Needs no IC certificate, IC root key, or wall clock.
 * @throws Error naming the first check that fails.
 */
export function verifyPinnedProof(request: VerifyPinnedProofRequest): void;
