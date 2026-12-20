/**
 * Documented JS/TS surface for the transpiled `teevm:client` component.
 *
 * The runtime module is produced by `jco transpile`. Import `api` from that
 * module, or import this declaration file beside it. Browser and Node only.
 */

/** Signature scheme requested from `publicKeys` and `run`. */
export type SignatureScheme =
  | "ecdsa-secp256k1"
  | "schnorr-secp256k1"
  | "ed25519"
  | "fn-dsa-1024-v0-4-0";

/** One scheme and its public key or signature bytes. */
export interface SchemeBytes {
  /** Scheme that owns `bytes`. */
  scheme: SignatureScheme;
  /** Public key or signature. */
  bytes: Uint8Array;
}

/** Caller identity used to sign IC HTTP requests. */
export type Identity =
  | {
      /** Unsigned requests. Paid methods reject this principal. */
      tag: "anonymous";
    }
  | {
      /** 32-byte Ed25519 seed. */
      tag: "ed25519";
      /** Seed bytes. */
      val: Uint8Array;
    }
  | {
      /** 32-byte secp256k1 secret. */
      tag: "secp256k1";
      /** Secret bytes. */
      val: Uint8Array;
    };

/** Paid-method prices in microcents. */
export interface PricesResult {
  /** Fixed deploy charge. */
  deployBase: bigint;
  /** Extra deploy charge per Wasm byte. */
  deployPerByte: bigint;
  /** Fixed prepare charge. */
  prepare: bigint;
  /** Fixed charge for one public-key scheme. */
  publicKey: bigint;
  /** Fixed run charge. */
  runBase: bigint;
  /** Numerator of the per-instruction run price. */
  runInstructionNumerator: bigint;
  /** Denominator of the per-instruction run price. */
  runInstructionDenominator: bigint;
}

/** Attestation key after the IC certificate check. */
export interface AttestationKeyResult {
  /** 1793-byte Falcon-1024 verifying key. */
  publicKey: Uint8Array;
  /** CBOR IC certificate. */
  certificate: Uint8Array;
}

/** Scheme public keys after the Falcon attestation check. */
export interface PublicKeysResult {
  /** Requested keys. */
  keys: SchemeBytes[];
  /** Falcon attestation. */
  attestation: Uint8Array;
}

/** Optional fields for a sealed run. */
export interface RunOptions {
  /** 32-byte prepare nonce. Absent draws a fresh nonce. */
  nonce?: Uint8Array;
  /** 32-byte signing nonce. Absent is 32 zero bytes. */
  signingNonce?: Uint8Array;
  /** Scheme list. Absent selects Falcon-1024. */
  schemes?: SignatureScheme[];
  /** Expected stdout. Required when `schemes` includes ECDSA. When set, stdout must equal these bytes. */
  expectedStdout?: Uint8Array;
}

/** Run output after signature verification. */
export interface RunOutput {
  /** Guest stdout. */
  committed: Uint8Array;
  /** Signatures over `committed`. */
  signatures: SchemeBytes[];
  /** Attested public keys. */
  publicKeys: SchemeBytes[];
  /** Falcon attestation of `publicKeys`. */
  attestation: Uint8Array;
}

/** Offline attestation-key check. */
export interface VerifyAttestationRequest {
  /** Candidate public key. */
  publicKey: Uint8Array;
  /** CBOR certificate. */
  certificate: Uint8Array;
  /** Canister principal. */
  canisterId: string;
  /** DER root key. Empty selects mainnet. */
  rootKey: Uint8Array;
  /** Unix time in nanoseconds. */
  nowNs: bigint;
}

/** Offline public-keys attestation check. */
export interface VerifyPublicKeysRequest {
  /** Attestation verifying key. Empty selects the pinned mainnet attestation key. */
  attestationKey: Uint8Array;
  /** 32-byte VK. */
  vk: Uint8Array;
  /** 32-byte signing nonce. */
  signingNonce: Uint8Array;
  /** Canister principal. Empty selects the mainnet teeVM canister id. */
  canisterId: string;
  /** Keys to check. */
  keys: SchemeBytes[];
  /** Falcon attestation. */
  attestation: Uint8Array;
}

/** Offline stdout signature check. */
export interface VerifyRunRequest {
  /** Stdout bytes. */
  committed: Uint8Array;
  /** Signatures over `committed`. */
  signatures: SchemeBytes[];
  /** Public keys for those schemes. */
  publicKeys: SchemeBytes[];
}

/** Offline check of a run under pinned attestation key(s): attestation, then stdout signatures. */
export interface VerifyPinnedProofRequest {
  /** Canister principal. Absent or empty selects the mainnet teeVM canister id. */
  canisterId?: string;
  /** Trusted 1793-byte Falcon-1024 attestation keys (supports key rotation). Absent selects the pinned default key. */
  attestationKeys?: Uint8Array[];
  /** 32-byte VK the scheme keys were derived for. */
  vk: Uint8Array;
  /** 32-byte signing nonce the scheme keys were derived for. */
  signingNonce: Uint8Array;
  /** Scheme public keys from `publicKeys()`. */
  publicKeys: SchemeBytes[];
  /** Falcon attestation from `publicKeys()`. */
  attestation: Uint8Array;
  /** Guest stdout from `run()`. */
  committed: Uint8Array;
  /** Signatures over `committed` from `run()`. One per scheme in `publicKeys`. */
  signatures: SchemeBytes[];
}

/** Offline check of a whole run: certificate, attestation, then stdout signatures. */
export interface VerifyProofRequest {
  /** 1793-byte Falcon-1024 attestation key from `attestationKey()`. */
  attestationKey: Uint8Array;
  /** CBOR certificate from `attestationKey()`. */
  certificate: Uint8Array;
  /** Canister principal. */
  canisterId: string;
  /** DER root key. Empty selects mainnet. */
  rootKey: Uint8Array;
  /** Unix time in nanoseconds. */
  nowNs: bigint;
  /** 32-byte VK the scheme keys were derived for. */
  vk: Uint8Array;
  /** 32-byte signing nonce the scheme keys were derived for. */
  signingNonce: Uint8Array;
  /** Scheme public keys from `publicKeys()`. */
  publicKeys: SchemeBytes[];
  /** Falcon attestation from `publicKeys()`. */
  attestation: Uint8Array;
  /** Guest stdout from `run()`. */
  committed: Uint8Array;
  /** Signatures over `committed` from `run()`. One per scheme in `publicKeys`. */
  signatures: SchemeBytes[];
}

/**
 * Opens a mainnet session pinned to the mainnet attestation key. Returns the caller principal.
 * @throws Error when the identity is invalid.
 */
export function open(identity: Identity): string;

/**
 * Overrides the open session's pinned attestation keys (supports key rotation).
 * @throws Error when no session is open or a key is malformed.
 */
export function setPinnedAttestationKeys(keys: Uint8Array[]): void;

/**
 * Switches the open session to IC-certificate attestation verification.
 * @throws Error when no session is open.
 */
export function useIcCertificateAttestation(): void;

/**
 * Returns the pinned Falcon-1024 attestation verifying key (1793 bytes). Does not open a session.
 */
export function pinnedAttestationKey(): Uint8Array;

/**
 * Fetches the attestation key and checks its IC certificate.
 * @throws Error when the certificate or key binding fails.
 */
export function attestationKey(): Promise<AttestationKeyResult>;

/**
 * Fetches scheme public keys and checks the Falcon attestation.
 * Empty `schemes` selects Falcon-1024. Empty `signingNonce` is 32 zero bytes.
 * @throws Error when the attestation fails.
 */
export function publicKeys(
  vk: Uint8Array,
  signingNonce: Uint8Array,
  schemes: SignatureScheme[],
): Promise<PublicKeysResult>;

/**
 * Reads the uncertified prices query.
 * @throws Error when the query fails.
 */
export function prices(): Promise<PricesResult>;

/**
 * Returns the caller's ledger balance in microcents.
 * @throws Error when the query fails.
 */
export function ledgerBalance(): Promise<bigint>;

/**
 * Calls `prepare` and returns the HPKE public key.
 * @throws Error when the update fails.
 */
export function prepare(vk: Uint8Array, nonce: Uint8Array): Promise<Uint8Array>;

/**
 * Deploys an immutable module and returns the VK.
 * @param gzip Whether to gzip the module on the wire.
 */
export function deploy(wasm: Uint8Array, gzip: boolean): Promise<Uint8Array>;

/**
 * Seals `plaintext`, runs the guest, and verifies stdout signatures.
 * @throws Error when sealing, the call, or verification fails.
 */
export function run(
  vk: Uint8Array,
  plaintext: Uint8Array,
  options?: RunOptions,
): Promise<RunOutput>;

/**
 * Offline attestation-key check.
 * @returns The verified public key.
 */
export function verifyAttestationKey(request: VerifyAttestationRequest): Uint8Array;

/**
 * Offline public-keys attestation check.
 * @throws Error when the attestation does not verify.
 */
export function verifyPublicKeys(request: VerifyPublicKeysRequest): void;

/**
 * Offline stdout signature check.
 * @throws Error when a signature does not verify.
 */
export function verifyRun(request: VerifyRunRequest): void;

/**
 * Offline check of a whole run: certificate, attestation, then every stdout signature.
 * @throws Error naming the first check that fails.
 */
export function verifyProof(request: VerifyProofRequest): void;

/**
 * Offline check of a run under pinned attestation key(s): attestation, then every stdout signature.
 * @throws Error naming the first check that fails.
 */
export function verifyPinnedProof(request: VerifyPinnedProofRequest): void;
