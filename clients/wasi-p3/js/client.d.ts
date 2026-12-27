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
  /** Minimum public-keys charge floor. */
  publicKey: bigint;
  /** Fixed run charge. */
  runBase: bigint;
  /** Guest instructions included in runBase before per-instruction billing starts. */
  runIncludedInstructions: bigint;
  /** Numerator of the per-instruction run price. */
  runInstructionNumerator: bigint;
  /** Denominator of the per-instruction run price, in instructions. */
  runInstructionDenominator: bigint;
  /** Upfront ledger reservation for run, in microcents. */
  runReservation: bigint;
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

/** Offline public-keys attestation check against this build's pinned attestation key. */
export interface VerifyPublicKeysRequest {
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

/** Offline check of a run under this build's pinned attestation key: attestation, then stdout signatures. */
export interface VerifyPinnedProofRequest {
  /** Canister principal. Absent or empty selects the mainnet teeVM canister id. */
  canisterId?: string;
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

/** Summary of a guest Wasm module that passed offline validation and canister transformation. */
export interface GuestInfo {
  /** 32-byte immutable VK (BLAKE3 of the decompressed Wasm bytes). */
  vk: Uint8Array;
  /** Decompressed guest Wasm length in bytes. */
  decompressedBytes: bigint;
  /** Transformed program-canister Wasm length in bytes. */
  transformedBytes: bigint;
  /** Initial linear memory pages (64 KiB each) of the transformed program canister. */
  initialPages: number;
}

/** Credited amount and resulting balance from `claimDeposits`, in microcents. */
export interface Purchase {
  /** Microcents added to the caller's balance. */
  credited: bigint;
  /** Caller's balance in microcents afterwards. */
  balance: bigint;
}

/**
 * Opens a mainnet session verified against this build's pinned attestation key. Returns the caller principal.
 * @throws Error when the identity is invalid.
 */
export function open(identity: Identity): string;

/**
 * Returns this build's pinned Falcon-1024 attestation verifying key (1793 bytes). Does not open a session.
 */
export function pinnedAttestationKey(): Uint8Array;

/**
 * Fetches scheme public keys and checks the Falcon attestation against this build's pinned key.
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
 * Returns the caller's Ethereum deposit address for USDC and USDT credits.
 * @throws Error when the update fails.
 */
export function depositAddress(): Promise<string>;

/**
 * Claims finalized USDC and USDT transfers sent to the caller's deposit address.
 * Uncredited finalized transfers must total at least $10 (1_000_000_000 microcents).
 * The ledger keeps a $0.25 (25_000_000 microcents) fee whenever a claim adds no credit,
 * including below-minimum transfers, repeated or unfinalized transactions, and failed
 * network reads, so retrying errors can spend credits.
 * @throws Error when the transaction hashes are invalid or the update fails.
 */
export function claimDeposits(txHashes: string[]): Promise<Purchase>;

/**
 * Calls `prepare` and returns the HPKE public key.
 * @throws Error when the update fails.
 */
export function prepare(vk: Uint8Array, nonce: Uint8Array): Promise<Uint8Array>;

/**
 * Deploys an immutable module (raw, gzip, or xz) and returns the VK.
 * @param gzip Whether to gzip the module on the wire.
 */
export function deploy(wasm: Uint8Array, gzip: boolean): Promise<Uint8Array>;

/**
 * Deploys an immutable module (raw, gzip, or xz) with xz wire compression and returns the VK.
 */
export function deployXz(wasm: Uint8Array): Promise<Uint8Array>;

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
 * Offline public-keys attestation check against this build's pinned key.
 * @throws Error when the attestation does not verify.
 */
export function verifyPublicKeys(request: VerifyPublicKeysRequest): void;

/**
 * Offline stdout signature check.
 * @throws Error when a signature does not verify.
 */
export function verifyRun(request: VerifyRunRequest): void;

/**
 * Offline check of a run under this build's pinned attestation key: attestation, then every stdout signature.
 * @throws Error naming the first check that fails.
 */
export function verifyPinnedProof(request: VerifyPinnedProofRequest): void;

/**
 * Offline guest Wasm validation and canister transformation check (raw, gzipped, or xz-compressed). Does not open a session.
 * @throws Error when decompression, validation, or transformation fails.
 */
export function checkGuest(wasm: Uint8Array): GuestInfo;
