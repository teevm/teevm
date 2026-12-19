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

/** Connection settings for one teeVM canister. */
export interface Config {
  /** IC HTTP boundary URL. */
  url: string;
  /** teeVM canister principal. */
  canisterId: string;
  /** Request-signing identity. */
  identity: Identity;
  /** 133-byte DER root key. Empty selects the mainnet root key. */
  rootKey: Uint8Array;
}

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

/** Arguments for a sealed run. */
export interface RunRequest {
  /** 32-byte VK. */
  vk: Uint8Array;
  /** 32-byte prepare nonce. */
  nonce: Uint8Array;
  /** 32-byte signing nonce. */
  signingNonce: Uint8Array;
  /** Private guest input. */
  plaintext: Uint8Array;
  /** Non-empty scheme list. */
  schemes: SignatureScheme[];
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
  /** Attestation verifying key. */
  attestationKey: Uint8Array;
  /** 32-byte VK. */
  vk: Uint8Array;
  /** 32-byte signing nonce. */
  signingNonce: Uint8Array;
  /** Canister principal. */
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

/**
 * Opens a session. Returns the caller principal.
 * @throws Error when the config is invalid.
 */
export function open(config: Config): string;

/**
 * Fetches the attestation key and checks its IC certificate.
 * @throws Error when the certificate or key binding fails.
 */
export function attestationKey(): Promise<AttestationKeyResult>;

/**
 * Fetches scheme public keys and checks the Falcon attestation.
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
 * Calls `prepare` and returns the HPKE public key.
 * @throws Error when the update fails.
 */
export function prepare(vk: Uint8Array, nonce: Uint8Array): Promise<Uint8Array>;

/**
 * Starts an immutable deploy upload.
 * @param wasmLen Uncompressed Wasm length.
 * @param gzip Whether `deployFinish` gzips the module.
 */
export function deployBegin(wasmLen: number, gzip: boolean): Promise<void>;

/**
 * Appends the next Wasm chunk.
 * @throws Error when no upload is open or the chunk is too large.
 */
export function deployChunk(chunk: Uint8Array): Promise<void>;

/**
 * Finishes the upload and returns the deployed VK.
 * @throws Error when the upload is incomplete or the deploy fails.
 */
export function deployFinish(): Promise<Uint8Array>;

/**
 * Seals `plaintext`, runs the guest, and verifies stdout signatures.
 * @throws Error when sealing, the call, or verification fails.
 */
export function run(request: RunRequest): Promise<RunOutput>;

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
