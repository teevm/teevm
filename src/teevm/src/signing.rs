//! Module-bound signing keys: one hedged vetKey seed per module, mixed locally with
//! `signing_nonce` and `scheme` to derive each scheme key pair.

use std::{collections::BTreeMap, fmt};

use ed25519_dalek::Signer as _;
use fn_dsa::{
    DOMAIN_NONE, DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024,
    SigningKey as _, SigningKey1024, VerifyingKey as _, VerifyingKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use ic_vetkeys::VetKey;
use k256::{
    NonZeroScalar,
    ecdsa::{
        self,
        signature::hazmat::{PrehashSigner as _, PrehashVerifier as _},
    },
    elliptic_curve::{Curve, bigint::ArrayEncoding},
    schnorr,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use teevm_hedge::ZeroizingChaCha20;

use crate::{api::SignatureScheme, store::Vk};

pub const SIGNING_AUX_DOMAIN: &str = "teevm/v0/signing-aux";
/// fn-dsa release bound into the signing salt.
///
/// Two signatures of one GPV hash point leak the secret (ePrint 2007/432). fn-dsa turns the 40
/// bytes it reads from this RNG into `SHAKE256(hashed signing key ‖ mu ‖ seed40)`, so the salt
/// and the Gaussian sampler move together.
pub const FN_DSA_IMPL_TAG: &str = "fn-dsa-0.4.0";
pub const FALCON_SIGNING_SEED_CONTEXT: &str = "teevm/v0/fn-dsa-0.4.0/signing-seed";
/// `fn-dsa-1024-v0-4-0` domain for run stdout and for an updatable deploy or update.
///
/// Both are [`DOMAIN_NONE`] (`b""`). fn-dsa hashes these bytes into `mu`. The canister
/// `public_keys` attestation uses [`FN_DSA_PUBLIC_KEYS_CONTEXT`] instead.
pub const FN_DSA_SIGNING_CONTEXT: &[u8] = DOMAIN_NONE.0;
/// Same bytes as [`FN_DSA_SIGNING_CONTEXT`]. Deploy signs and verifies under this domain.
pub const FN_DSA_PROGRAM_CONTEXT: &[u8] = DOMAIN_NONE.0;
/// Domain separation for `public_keys` attestations signed by the canister's Falcon-1024
/// attestation key. Distinct from [`DOMAIN_NONE`], so a stdout or approval signature cannot
/// verify as an attestation, and an attestation cannot verify as stdout.
pub const FN_DSA_PUBLIC_KEYS_CONTEXT: &[u8] = b"teevm/v0/public-keys";
const FN_DSA_PUBLIC_KEYS_DOMAIN: DomainContext<'static> = DomainContext(FN_DSA_PUBLIC_KEYS_CONTEXT);
const SECP256K1_SCALAR_CONTEXT: &str = "teevm/v0/secp256k1-scalar";
const VETKEY_SEED_DOMAIN: &str = "teevm/v0/signing-seed";
/// Domain for taking the raw canister attestation seed `AS₀` from the existing canister
/// decryption vetKey (`teevm:decryption-key`, `v0`), separate from `DK₀` (`teevm/v0/decryption-key`).
pub const ATTESTATION_VETKEY_DOMAIN: &str = "teevm/v0/attestation-key";
const SIGNING_NONCE_DOMAIN: &str = "teevm/v0/signing-nonce";

/// At-rest sealing path for the canister-wide Falcon-1024 attestation secret key.
/// Distinct from every module path (`v0/<64 hex chars>`).
pub const ATTESTATION_KEY_PATH: &str = "v0/attestation";
/// Domain prefix for the 32-byte IC `certified_data` commitment to the canister's attestation
/// verifying key: `SHA-256(CERTIFIED_ATTESTATION_KEY_DOMAIN || public_key)`.
pub const CERTIFIED_ATTESTATION_KEY_DOMAIN: &[u8] = b"teevm/v0/certified-attestation-key";

/// Exact message length required by [`SignatureScheme::Ecdsa_Secp256k1`] (a raw 32-byte prehash).
pub const ECDSA_MESSAGE_LEN: usize = 32;

/// Whether `prehash` is the secp256k1 scalar 0.
///
/// ECDSA reduces a 32-byte digest modulo the group order. The all-zero digest and the 32-byte
/// encoding of that order are both that scalar. A signature on either can be produced from the
/// public key alone.
pub fn ecdsa_prehash_is_zero(prehash: &[u8]) -> bool {
    let order = k256::Secp256k1::ORDER.to_be_byte_array();
    prehash == [0u8; ECDSA_MESSAGE_LEN] || prehash == order.as_slice()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// The message does not meet the scheme's input requirements (e.g. ECDSA requires 32 bytes).
    InvalidOutput(String),
    /// The secret key was malformed or the underlying signing primitive failed.
    SigningFailed(String),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOutput(reason) | Self::SigningFailed(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for SignError {}

pub struct SigningKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// The vetKD input and at-rest sealing path for the hedged signing seed of module `vk`.
pub fn seed_path(vk: &Vk) -> String {
    format!("v0/{}", hex::encode(vk))
}

/// The 32-byte seed [`derive`] expands into a scheme-specific key pair: the vetKey's seed
/// `SS₀` hedged with S by [`hedge_seed`].
pub fn seed_from_vetkey(vetkey: &VetKey, hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let seed = teevm_hedge::symmetric_key(vetkey, VETKEY_SEED_DOMAIN);
    teevm_hedge::kdf(VETKEY_SEED_DOMAIN, &seed, hedge)
}

/// The 32-byte raw canister attestation seed `AS₀` derived from the canister decryption vetKey
/// (`teevm:decryption-key`, `v0`) under [`ATTESTATION_VETKEY_DOMAIN`]. Must be hedged with `S`
/// via [`hedge_seed`] before deriving the Falcon-1024 attestation key pair.
pub fn raw_attestation_seed_from_vetkey(vetkey: &VetKey) -> Zeroizing<[u8; 32]> {
    teevm_hedge::symmetric_key(vetkey, ATTESTATION_VETKEY_DOMAIN)
}

/// `SS' = BLAKE3-KDF("teevm/v0/signing-seed", SS₀ || S)`.
pub fn hedge_seed(seed: &[u8; 32], hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    teevm_hedge::kdf(VETKEY_SEED_DOMAIN, seed, hedge)
}

/// `SK = BLAKE3-KDF("teevm/v0/signing-nonce", SS' || signing_nonce || scheme.id())`.
///
/// `SS'` is the module's hedged signing seed. Mixing `signing_nonce` and `scheme` here makes each
/// scheme key depend on the caller-supplied nonce and separates the four schemes locally without
/// per-call vetKD. The fixed 32-byte `seed` and `signing_nonce` precede the scheme name, so the
/// concatenation is unambiguous. The same seed, scheme, and nonce always yield the same `SK`; a
/// different scheme or nonce yields a different one.
pub fn mix_signing_nonce(seed: &[u8; 32], scheme: SignatureScheme, signing_nonce: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SIGNING_NONCE_DOMAIN);
    hasher.update(seed);
    hasher.update(signing_nonce);
    hasher.update(scheme.id().as_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

pub fn signing_aux(raw_rand: &[u8; 32], scheme: SignatureScheme) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SIGNING_AUX_DOMAIN);
    hasher.update(raw_rand);
    hasher.update(scheme.id().as_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn fn_dsa_rng_seed(secret_key: &[u8], message: &[u8], aux_rand: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let digest: [u8; 32] = blake3::Hasher::new_derive_key(FALCON_SIGNING_SEED_CONTEXT)
        .update(secret_key)
        .update(message)
        .update(aux_rand)
        .update(domain)
        .finalize()
        .into();
    Zeroizing::new(digest)
}

pub fn derive(scheme: SignatureScheme, seed: &[u8; 32]) -> SigningKeyPair {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = ecdsa::SigningKey::from(secret);
            SigningKeyPair {
                public_key: key.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
                secret_key: Zeroizing::new(secret.to_bytes().to_vec()),
            }
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let secret = secp256k1_scalar(seed);
            let key = schnorr::SigningKey::from_bytes(&secret.to_bytes())
                .expect("a non-zero scalar is a valid BIP-340 secret key");
            SigningKeyPair {
                public_key: key.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(key.to_bytes().to_vec()),
            }
        }
        SignatureScheme::Ed25519 => {
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            SigningKeyPair {
                public_key: key.verifying_key().to_bytes().to_vec(),
                secret_key: Zeroizing::new(seed.to_vec()),
            }
        }
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
            let mut secret_key = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_1024)]);
            let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
            let mut rng = ZeroizingChaCha20::from_seed(seed);
            KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret_key, &mut public_key);
            SigningKeyPair { public_key, secret_key }
        }
    }
}

/// Maps a seed to a secp256k1 secret scalar, rehashing in the negligible case it is out of range.
fn secp256k1_scalar(seed: &[u8; 32]) -> NonZeroScalar {
    let mut candidate = *seed;
    loop {
        if let Some(scalar) = Option::from(NonZeroScalar::from_repr(candidate.into())) {
            return scalar;
        }
        candidate = blake3::derive_key(SECP256K1_SCALAR_CONTEXT, &candidate);
    }
}

/// The length, in bytes, of a public key [`derive`] returns for `scheme`.
pub const fn public_key_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => 33,
        SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => 32,
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => 1793,
    }
}

/// Whether `bytes` is a public key [`derive`] could return for `scheme`.
pub fn public_key_decodes(scheme: SignatureScheme, bytes: &[u8]) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => ecdsa::VerifyingKey::from_sec1_bytes(bytes).is_ok(),
        SignatureScheme::Schnorr_Secp256k1 => schnorr::VerifyingKey::from_slice(bytes).is_ok(),
        SignatureScheme::Ed25519 => <[u8; 32]>::try_from(bytes)
            .ok()
            .and_then(|key| ed25519_dalek::VerifyingKey::from_bytes(&key).ok())
            .is_some(),
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => VerifyingKey1024::decode(bytes).is_some(),
    }
}

/// Signs a deploy approval. `message` is the 32-byte [`crate::program::signed_message`].
///
/// Every scheme signs those bytes. `ecdsa-secp256k1` treats them as its prehash.
/// `fn-dsa-1024-v0-4-0` signs them under [`DOMAIN_NONE`], the same domain as run stdout.
/// An external authorizing key should be dedicated to approvals. A dedicated `signing_nonce` does
/// not isolate the approval key, because the caller chooses the nonce after the guest finishes
/// and the guest cannot see it. The guest must treat every successful output as an approval, or
/// use a separate approval-only program.
pub fn sign_deploy(
    scheme: SignatureScheme,
    secret_key: &[u8],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> Result<Vec<u8>, SignError> {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => {
            sign(scheme, secret_key, message, aux_rand)
        }
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => sign_program(secret_key, message, aux_rand),
    }
}

/// Verifies a signature produced by [`sign_deploy`].
pub fn verify_deploy(scheme: SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => {
            verify(scheme, public_key, message, signature)
        }
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => verify_program(public_key, message, signature),
    }
}

/// The length, in bytes, of a signature [`sign`] returns for `scheme`.
pub const fn signature_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Ed25519 => 64,
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => 1280,
    }
}

/// Signs raw `message` with a secret key produced by [`derive`].
///
/// `aux_rand` hedges Falcon and BIP-340. The same `aux_rand` yields the same signature. ECDSA
/// ignores it and uses RFC 6979 with empty additional data. Ed25519 ignores it and stays RFC 8032.
///
/// ECDSA signs `message` directly as a 32-byte prehash (no extra SHA-256; low-S, 64-byte
/// `r || s`) and returns [`SignError::InvalidOutput`] if `message.len() != 32`. BIP-340,
/// Ed25519, and `fn-dsa-1024-v0-4-0` sign raw `message` of any length. `fn-dsa-1024-v0-4-0`
/// uses [`DOMAIN_NONE`] and `HASH_ID_RAW`. A signature is returned only after
/// `sign` succeeds and the signature verifies under the signing key's public key.
///
/// The parsed key is `ZeroizeOnDrop` and does not outlive this call.
pub fn sign(
    scheme: SignatureScheme,
    secret_key: &[u8],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> Result<Vec<u8>, SignError> {
    let invalid = || SignError::SigningFailed(format!("stored {} secret key is malformed", scheme.id()));
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            if message.len() != ECDSA_MESSAGE_LEN {
                return Err(SignError::InvalidOutput(format!(
                    "ecdsa-secp256k1 requires a {ECDSA_MESSAGE_LEN}-byte output, got {}",
                    message.len()
                )));
            }
            let key = ecdsa::SigningKey::from_slice(secret_key).map_err(|_| invalid())?;
            let signature: ecdsa::Signature = key
                .sign_prehash(message)
                .map_err(|e| SignError::SigningFailed(e.to_string()))?;
            Ok(signature.normalize_s().to_bytes().to_vec())
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let key = schnorr::SigningKey::from_slice(secret_key).map_err(|_| invalid())?;
            let signature = key
                .sign_raw(message, aux_rand)
                .map_err(|e| SignError::SigningFailed(e.to_string()))?;
            Ok(signature.to_bytes().to_vec())
        }
        SignatureScheme::Ed25519 => {
            let seed: &[u8; 32] = secret_key.try_into().map_err(|_| invalid())?;
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(key.sign(message).to_bytes().to_vec())
        }
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
            sign_fn_dsa_with(secret_key, &DOMAIN_NONE, message, aux_rand, |key, rng, signature| {
                key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, message, signature)
            })
        }
    }
}

/// Computes the 32-byte IC `certified_data` commitment for the canister's attestation verifying
/// key: `SHA-256("teevm/v0/certified-attestation-key" || public_key)`.
///
/// Verifiers check that `/canister/<canister_id>/certified_data` in the IC state-tree certificate
/// returned by `attestation_key` equals this digest before trusting `public_key`.
pub fn certified_attestation_key_hash(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CERTIFIED_ATTESTATION_KEY_DOMAIN);
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Encodes the signed message for a `public_keys` attestation:
///
/// ```text
/// vk (32) || signing_nonce (32) || u8(canister_id.len()) || canister_id || u8(key_count)
///   || for each (scheme, key) in ascending UTF-8 byte order of `scheme_id`:
///        u8(scheme_id.len()) || scheme_id || u16be(key_len) || key_bytes
/// ```
///
/// `canister_id` is the canister principal's canonical bytes (`Principal::as_slice()`).
/// `scheme_id` is the UTF-8 bytes of [`SignatureScheme::id`]. Because [`SignatureScheme`] orders
/// by `id()` in ascending UTF-8 byte order (`ecdsa-secp256k1` < `ed25519` < `fn-dsa-1024-v0-4-0`
/// < `schnorr-secp256k1`), iterating `keys` directly emits entries in canonical order. Returns
/// `None` if `canister_id.len() > u8::MAX`, if `keys.len() > u8::MAX`, if any scheme id exceeds
/// `u8::MAX` bytes, or if any key exceeds `u16::MAX` bytes.
pub fn public_keys_attestation_message<K: AsRef<[u8]>>(
    vk: &Vk,
    signing_nonce: &[u8; 32],
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
) -> Option<Vec<u8>> {
    let canister_id_len = u8::try_from(canister_id.len()).ok()?;
    let key_count = u8::try_from(keys.len()).ok()?;
    let entries_len = keys.iter().try_fold(0usize, |acc, (&scheme, key)| {
        let scheme_len = u8::try_from(scheme.id().len()).ok()?;
        let key_len = u16::try_from(key.as_ref().len()).ok()?;
        acc.checked_add(1 + usize::from(scheme_len) + 2 + usize::from(key_len))
    })?;
    let mut msg = Vec::with_capacity(32 + 32 + 1 + canister_id.len() + 1 + entries_len);
    msg.extend_from_slice(vk);
    msg.extend_from_slice(signing_nonce);
    msg.push(canister_id_len);
    msg.extend_from_slice(canister_id);
    msg.push(key_count);
    for (&scheme, key) in keys {
        let scheme_id = scheme.id().as_bytes();
        let scheme_len = u8::try_from(scheme_id.len()).ok()?;
        let key = key.as_ref();
        let key_len = u16::try_from(key.len()).ok()?;
        msg.push(scheme_len);
        msg.extend_from_slice(scheme_id);
        msg.extend_from_slice(&key_len.to_be_bytes());
        msg.extend_from_slice(key);
    }
    Some(msg)
}

/// Signs an encoded `public_keys` attestation message with the canister's Falcon-1024
/// (`fn-dsa-1024-v0-4-0`) attestation secret key under [`FN_DSA_PUBLIC_KEYS_CONTEXT`]
/// (`teevm/v0/public-keys`) and `HASH_ID_RAW`.
///
/// Returns the 1280-byte signature only after `sign` succeeds and the signature verifies under
/// the signing key's public key and [`FN_DSA_PUBLIC_KEYS_CONTEXT`].
pub fn sign_public_keys_attestation(
    secret_key: &[u8],
    message: &[u8],
    aux_rand: &[u8; 32],
) -> Result<Vec<u8>, SignError> {
    sign_fn_dsa_with(
        secret_key,
        &FN_DSA_PUBLIC_KEYS_DOMAIN,
        message,
        aux_rand,
        |key, rng, signature| key.sign(rng, &FN_DSA_PUBLIC_KEYS_DOMAIN, &HASH_ID_RAW, message, signature),
    )
}

/// Verifies a `public_keys` attestation signature over an already-encoded `message` under
/// [`FN_DSA_PUBLIC_KEYS_CONTEXT`] (`teevm/v0/public-keys`).
pub fn verify_public_keys_attestation_message(attestation_key: &[u8], message: &[u8], attestation: &[u8]) -> bool {
    verify_fn_dsa_with_domain(attestation_key, &FN_DSA_PUBLIC_KEYS_DOMAIN, message, attestation)
}

/// Verifies a `public_keys` attestation signature for `(vk, signing_nonce, canister_id, keys)`
/// against the pinned canister `attestation_key` returned by `attestation_key()`.
///
/// Verifiers must supply their own expected `canister_id`, `vk`, and `signing_nonce`
/// rather than accepting them from an untrusted response, and verify that `keys` contains the
/// schemes they expect. Returns `false` if `keys` is empty or if any key's length does not match
/// [`public_key_len`] for its `scheme_id`.
pub fn verify_public_keys_attestation<K: AsRef<[u8]>>(
    attestation_key: &[u8],
    vk: &Vk,
    signing_nonce: &[u8; 32],
    canister_id: &[u8],
    keys: &BTreeMap<SignatureScheme, K>,
    attestation: &[u8],
) -> bool {
    if keys.is_empty() {
        return false;
    }
    if keys
        .iter()
        .any(|(&scheme, key)| key.as_ref().len() != public_key_len(scheme))
    {
        return false;
    }
    let Some(message) = public_keys_attestation_message(vk, signing_nonce, canister_id, keys) else {
        return false;
    };
    verify_public_keys_attestation_message(attestation_key, &message, attestation)
}

/// Signs `message` under [`DOMAIN_NONE`] and `HASH_ID_RAW`.
///
/// This is the signature [`sign`] produces for `fn-dsa-1024-v0-4-0`. `aux_rand` is the fn-dsa
/// salt input. The same key, message, and aux produce the same signature.
pub fn sign_program(secret_key: &[u8], message: &[u8], aux_rand: &[u8; 32]) -> Result<Vec<u8>, SignError> {
    sign(SignatureScheme::Fn_Dsa_1024_V0_4_0, secret_key, message, aux_rand)
}

/// Verifies a program signature over `message` under [`DOMAIN_NONE`].
pub fn verify_program(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify(SignatureScheme::Fn_Dsa_1024_V0_4_0, public_key, message, signature)
}

fn verify_fn_dsa_with_domain(public_key: &[u8], domain: &DomainContext<'_>, message: &[u8], signature: &[u8]) -> bool {
    VerifyingKey1024::decode(public_key).is_some_and(|key| key.verify(signature, domain, &HASH_ID_RAW, message))
}

fn sign_fn_dsa_with(
    secret_key: &[u8],
    domain: &DomainContext<'_>,
    message: &[u8],
    aux_rand: &[u8; 32],
    signer: impl FnOnce(&mut SigningKey1024, &mut ZeroizingChaCha20, &mut [u8]) -> Option<()>,
) -> Result<Vec<u8>, SignError> {
    let id = SignatureScheme::Fn_Dsa_1024_V0_4_0.id();
    let mut key = SigningKey1024::decode(secret_key)
        .ok_or_else(|| SignError::SigningFailed(format!("stored {id} secret key is malformed")))?;
    let rng_seed = fn_dsa_rng_seed(secret_key, message, aux_rand, domain.0);
    let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
    let mut rng = ZeroizingChaCha20::from_seed(&rng_seed);
    signer(&mut key, &mut rng, &mut signature)
        .ok_or_else(|| SignError::SigningFailed(format!("{id} signing failed")))?;
    let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    key.to_verifying_key(&mut public_key);
    if !verify_fn_dsa_with_domain(&public_key, domain, message, &signature) {
        return Err(SignError::SigningFailed(format!(
            "{id} signature did not verify against its public key"
        )));
    }
    Ok(signature)
}

pub const FINGERPRINT_RAW_RAND: [u8; 32] = [0x58; 32];

/// SHA-256 of each scheme's signature over `SHA-256(b"committed stdout")`.
///
/// The signing seed for each scheme is
/// `BLAKE3-KDF("teevm/v0/signing-nonce", [0x42; 32] || [0x24; 32] || scheme)`: the fixed seed
/// mixed locally with a fixed signing nonce and scheme, the same step a canister key takes after
/// the vetKD hedge. Order is [`SignatureScheme::ALL`]. Replicas must agree on every signature
/// byte: fn-dsa signing uses floating point (native on x86_64 and emulated on wasm32), and these
/// values must match on native and `wasm32-wasip1`. The fn-dsa value is for
/// [`FN_DSA_IMPL_TAG`] and [`DOMAIN_NONE`].
pub const DETERMINISTIC_SIGNING_FINGERPRINTS: [&str; 4] = [
    "02a6a665d4d36342520a67090813bbca4412c8b681fc907857420ab0be043e3a",
    "4f6f7a7b67302997207c2172ab0ccfb64f1aa7e977fff17900c83f29afbe09d8",
    "04edc1a79f3bf9fb42e393c58fd2cea38f6dd46b3f673044078739ac5a49afdd",
    "d7a92a92adc3c0536551c204d8ca26d11f27c4bcd7ecad01f12b2406c3603611",
];

/// The signing nonce mixed into [`deterministic_signing_fingerprints`].
pub const FINGERPRINT_SIGNING_NONCE: [u8; 32] = [0x24; 32];

/// Computes [`DETERMINISTIC_SIGNING_FINGERPRINTS`]. The wasm32 job calls this so it signs with
/// the same function the canister uses.
pub fn deterministic_signing_fingerprints() -> [String; 4] {
    const SEED: [u8; 32] = [0x42; 32];
    let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
    SignatureScheme::ALL.map(|scheme| {
        let mixed = mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE);
        let pair = derive(scheme, &mixed);
        let aux = signing_aux(&FINGERPRINT_RAW_RAND, scheme);
        hex::encode(Sha256::digest(
            sign(scheme, &pair.secret_key, &message, &aux).expect("derived key signs"),
        ))
    })
}

pub const DETERMINISTIC_ATTESTATION_FINGERPRINT: &str =
    "e97d32b75104c4ec0e52f3c941b7d6b7c2e4cf622852bf76f132ff93c0e6e82d";

/// Computes [`DETERMINISTIC_ATTESTATION_FINGERPRINT`]. The wasm32 job calls this so attestation
/// signing determinism is verified across x86_64 and wasm32.
pub fn deterministic_attestation_fingerprint() -> String {
    const SEED: [u8; 32] = [0x42; 32];
    const HEDGE: [u8; 32] = [0x11; 32];
    const VK: Vk = [0xaa; 32];
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];
    let att_seed = hedge_seed(&SEED, &HEDGE);
    let att_pair = derive(SignatureScheme::Fn_Dsa_1024_V0_4_0, &att_seed);
    let keys: BTreeMap<SignatureScheme, Vec<u8>> = SignatureScheme::ALL
        .into_iter()
        .map(|scheme| {
            let mixed = mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE);
            (scheme, derive(scheme, &mixed).public_key)
        })
        .collect();
    let message = public_keys_attestation_message(&VK, &FINGERPRINT_SIGNING_NONCE, &CANISTER_ID, &keys)
        .expect("four schemes fit");
    let aux = signing_aux(&FINGERPRINT_RAW_RAND, SignatureScheme::Fn_Dsa_1024_V0_4_0);
    let signature = sign_public_keys_attestation(&att_pair.secret_key, &message, &aux).expect("attestation signs");
    assert!(verify_public_keys_attestation(
        &att_pair.public_key,
        &VK,
        &FINGERPRINT_SIGNING_NONCE,
        &CANISTER_ID,
        &keys,
        &signature,
    ));
    hex::encode(Sha256::digest(signature))
}

/// Verifies a signature produced by [`sign`]. Intended for clients and tests.
///
/// For [`SignatureScheme::Ecdsa_Secp256k1`], this verifies against a raw 32-byte prehash with no
/// extra SHA-256. Verifiers must check against a digest they computed themselves.
pub fn verify(scheme: SignatureScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        SignatureScheme::Ecdsa_Secp256k1 => {
            // Verifiers must check against a digest they computed themselves.
            if message.len() != ECDSA_MESSAGE_LEN {
                return false;
            }
            let (Ok(key), Ok(signature)) = (
                ecdsa::VerifyingKey::from_sec1_bytes(public_key),
                ecdsa::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify_prehash(message, &signature).is_ok()
        }
        SignatureScheme::Schnorr_Secp256k1 => {
            let (Ok(key), Ok(signature)) = (
                schnorr::VerifyingKey::from_slice(public_key),
                schnorr::Signature::try_from(signature),
            ) else {
                return false;
            };
            key.verify_raw(message, &signature).is_ok()
        }
        SignatureScheme::Ed25519 => {
            let (Ok(key), Ok(signature)) = (
                <[u8; 32]>::try_from(public_key)
                    .map_err(|_| ())
                    .and_then(|bytes| ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| ())),
                ed25519_dalek::Signature::from_slice(signature),
            ) else {
                return false;
            };
            key.verify_strict(message, &signature).is_ok()
        }
        SignatureScheme::Fn_Dsa_1024_V0_4_0 => verify_fn_dsa_with_domain(public_key, &DOMAIN_NONE, message, signature),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::{self, Message, PublicKey as SecpPublicKey, ecdsa::Signature as SecpSignature};
    use fn_dsa::DOMAIN_NONE;
    use sha2::{Digest, Sha256};

    use super::*;

    const SEED: [u8; 32] = [0x42; 32];
    const FIXED_AUX: [u8; 32] = [0; 32];
    /// Aux in `testdata/fn-dsa-1024-v0-4-0.txt`. Not [`FIXED_AUX`]: those vectors record
    /// `DOMAIN_NONE` signatures under this aux, and the signing-seed label stays unchanged.
    const GOLDEN_AUX: [u8; 32] = [0x01; 32];

    fn sign_fixed(scheme: SignatureScheme, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
        sign(scheme, secret_key, message, &FIXED_AUX)
    }

    fn attest_fixed(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, SignError> {
        sign_public_keys_attestation(secret_key, message, &FIXED_AUX)
    }

    /// floor(n / 2) for secp256k1, where n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141.
    const SECP256K1_HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57,
        0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
    ];

    #[test]
    fn seed_path_names_module() {
        let vk = [0xab; 32];
        assert_eq!(seed_path(&vk), format!("v0/{}", "ab".repeat(32)));
    }

    #[test]
    fn key_derivation_is_stable() {
        let fingerprint = |scheme| {
            let mixed = mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE);
            let pair = derive(scheme, &mixed);
            assert_eq!(pair.public_key, derive(scheme, &mixed).public_key);
            assert_eq!(*pair.secret_key, *derive(scheme, &mixed).secret_key);
            hex::encode(Sha256::digest(&pair.public_key))
        };

        // Golden values, identical on x86_64 and wasm32. The seed is mixed with
        // `FINGERPRINT_SIGNING_NONCE` and `scheme` before `derive`, the same step a canister key
        // takes, so a change here means nonce-derived keys would move.
        assert_eq!(
            SignatureScheme::ALL.map(fingerprint),
            [
                "b90e5d89bef278e4cb9419ec6ed67369ad0c10c03dfa3fdbd5dc1d4a75728af1",
                "8db8f46d9ffaf26196104e17a5e8a861cb307f2a19e441700930966807d48d64",
                "db0052e48692c68d784c4959127ff8b56d4cc91e31e644020bb0684fedc794c2",
                "921383fa4b39f97a57561e8d04339c96e31260d200cb1b54c68f68634d69a5f1",
            ]
        );
    }

    #[test]
    fn signing_nonce_is_stable_and_separates_keys_and_schemes() {
        let mixed_all = SignatureScheme::ALL.map(|scheme| mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE));
        for (i, scheme) in SignatureScheme::ALL.into_iter().enumerate() {
            let mixed = &mixed_all[i];
            assert_eq!(**mixed, *mix_signing_nonce(&SEED, scheme, &FINGERPRINT_SIGNING_NONCE));
            assert_ne!(**mixed, *mix_signing_nonce(&SEED, scheme, &[0x25; 32]));
            assert_ne!(
                **mixed,
                *mix_signing_nonce(&[0x43; 32], scheme, &FINGERPRINT_SIGNING_NONCE)
            );
            assert_ne!(**mixed, SEED);
            for (j, other_scheme) in SignatureScheme::ALL.into_iter().enumerate() {
                if i != j {
                    assert_ne!(
                        **mixed, *mixed_all[j],
                        "{scheme:?} and {other_scheme:?} must get separate seeds"
                    );
                }
            }
            let key = derive(scheme, mixed).public_key;
            let other = derive(scheme, &mix_signing_nonce(&SEED, scheme, &[0x25; 32])).public_key;
            assert_ne!(key, other, "{scheme:?}");
            assert_eq!(key, derive(scheme, mixed).public_key, "{scheme:?}");
        }
        // ECDSA and BIP-340 Schnorr both use secp256k1 and must not share a secret scalar.
        let ecdsa = derive(SignatureScheme::Ecdsa_Secp256k1, &mixed_all[0]);
        let schnorr = derive(SignatureScheme::Schnorr_Secp256k1, &mixed_all[1]);
        assert_ne!(*ecdsa.secret_key, *schnorr.secret_key);

        // `Fn_Dsa_1024_V0_4_0` uses its official scheme id (`fn-dsa-1024-v0-4-0`), not `falcon-1024`.
        let mut by_id = blake3::Hasher::new_derive_key(SIGNING_NONCE_DOMAIN);
        by_id.update(&SEED);
        by_id.update(&FINGERPRINT_SIGNING_NONCE);
        by_id.update(SignatureScheme::Fn_Dsa_1024_V0_4_0.id().as_bytes());
        assert_eq!(*mixed_all[3], *by_id.finalize().as_bytes());
        let mut legacy = blake3::Hasher::new_derive_key(SIGNING_NONCE_DOMAIN);
        legacy.update(&SEED);
        legacy.update(&FINGERPRINT_SIGNING_NONCE);
        legacy.update(b"falcon-1024");
        assert_ne!(*mixed_all[3], *legacy.finalize().as_bytes());
    }

    #[test]
    fn out_of_range_secp256k1_seed_is_rehashed() {
        // All-ones is above the group order, so this key comes from the rehash.
        let pair = derive(SignatureScheme::Ecdsa_Secp256k1, &[0xff; 32]);
        assert_eq!(
            hex::encode(Sha256::digest(&pair.public_key)),
            "121eb6568723c3c831433005ce8dd6784407fc181f88abdea53e7f3d56eb4c33"
        );
    }

    #[test]
    fn signing_is_deterministic() {
        assert_eq!(
            deterministic_signing_fingerprints().each_ref().map(String::as_str),
            DETERMINISTIC_SIGNING_FINGERPRINTS
        );
        assert_eq!(
            deterministic_attestation_fingerprint(),
            DETERMINISTIC_ATTESTATION_FINGERPRINT
        );
    }

    #[test]
    fn hedged_public_keys_match_bytes_pinned_before_the_refactor() {
        const S: [u8; 32] = [0x11; 32];
        let hedged = hedge_seed(&SEED, &S);
        assert_eq!(
            hex::encode(hedged.as_slice()),
            "7bac03dfcf6d787f30ebc96045de1b1b29b501d5cf79800152c77a8dfa143246"
        );
        let keys = SignatureScheme::ALL.map(|scheme| hex::encode(derive(scheme, &hedged).public_key));
        assert_eq!(
            keys,
            [
                "03b3c0915fa23903221df7b6fee8e9ca3d5bf455e9216d5f7274d5093136ed089d",
                "b3c0915fa23903221df7b6fee8e9ca3d5bf455e9216d5f7274d5093136ed089d",
                "dbb7fa5feebcf83b9b861a2549778de9d6d413afd9a3514001f5de940bc62d25",
                "0a96c874e9bd505efbc3dae01ce18ed312c967d56d5d110f2415f1f2bbb517ba70953d50d64162a9eda293e2a844f09600a3fed041d3306a190cd4029506e43b3b1fd8114f501c850d0331cb392623a058449bc88d360bc978fa41399aa00ad237c2b60961c2391b7966cbd5de7244454363a55e00fdec74a6cb8781d9d51511c4b0aaa6be82169a2527b96535d0de5b90c1989b091125d6feb850c41c1c7755aa9599c65e77e78d8e85d55824f1113311974de106024e1086be7293700aa5a27b7611b642f8874da594e4b6c2d1b861ef5963a4ebe300251c7386cbabbb45614ac6d2968ac4ba13b5a881ea27ec2ef2018085f860b012656122d9e422596b82faaf3c3d35cf8773cf366a9f4de3f3983e192098e287403d82f660c7d139f83f522f01065911278413831570f931fd1eb631341a9e409e617175ed889914c05a17acb4ac2c70a9b7ed2b108c2313744a1a408e02a45cf951832e57f61ee612d45dbbcb3898b9ee0134d766fe329a61611454002a4398e2f117798a5f1e93eaaff64e04187bd5052128171af485c3615dd153b708d56c0171e4253234e10c90ada6c0f35480ae251dc8346d73b3afc4d7214c4e97535ee8187dafc8c112068f99b3ce875ec20c95963a128b7998316590c987a839f014be8fd1cbbc8a0175847786921801b200e1d0d16d61e42bd7f839f206abe3d5717375856c4e550780a4593aa1816bd1269eb667397047129d1b058ea3be3e9d97e9bdb34c4c0991233519e1589e039878f2428e14e75328750161b8c555597478aab3b295a9b4e2ae97f74b2ecb2dba1ca510e678c8fab7e7a42f10d1208e6445349bc6512930cf655679016e79136cb13c1208a40d99903630a04f5b538bff3058c0823648f39d4af16dc503d82576ca22a209154277f450861117e48a1c4cb1c2fbe4a5f1c5dd95c8fd54ef64d796863097e80ba96363ed4bfa19860454fd6475cd0e8aa40614a9a6e167a3800013ac62d3c8f975f85eaee8dee81ecfef236afbcd63520d2766adb9318705fe98b694a33194906324cd821e8c4b30b43d5e94063a20df00a8485a86a4a9d04eebeeec646a943807426a99aaa94c74a9ca7684d92dfe9ca8c64de9683ed67a03973699a356c1a1b0c066ed2e4ce12eb12f27afffbba73d5fc5cce7f1776295b9453885069e7a84a708f068695c0c65982bfff8bbe40bf7710d026d60c68821c60a10728a5d1180ddb6708e5c92c93d94c5e00e5543040b96a8a58029298c4e16ac87ce857f60698c8b563122c0abe8058bc511d24844852304b1399a0fc4a6766494e2a7a7f116aca8db9dc0208665c8e77f85051a4852869cf5939eb03229cf9748c6b7a0d246a2ee687973c7295746b539fc85d818cdc47f7d9687f4ba1d59589ec166cb79270caaa1a15a6676895a4075c4f506e36babd668517f73157ec0f4b22c61d29bd8f3aa2cf0d28846a722ad13c71a16df8a75a8901d14513a46341753cb966086659744a4c6269eb2654e8184b8ada908c2675af602f4a1e69858f5112348142339b8a69d4727d6a61520cc2a44a3a40a58279a9e419c8d613d698f85a8c990f9d51c1665106267d912cb0c096594cceab5b55d2febdd4daa5e650fd25e4bc7b9589a6c6a2a61f091a6375b44f485fa194a69fe33fa8ca375d79759915c95ace6246b2f6e48798d9a101f9c3c4c6c2db4aaec82dbc53ff5a409a0f8ee0504520e63324f58f876a48c226c2977aa3a443d2a61e42b527946c6943657e23b31aee36a307aacd01634f3ce328a074af735a201b199c2558381ed2bf6aa6c75f540811f241b32f6fd4a5ed9656baa29698b8a9519f0a1184e8887dbde8495628b5850a484104d8b8ca4481977592cc54b835c6df26a3064b34041f198ef2525647b71e844f74f32b6e3c7a356afd9bf99dc4990e896222c698f6420dab71f8c76e5962a124e86e732d83e1cf05238ba6b8698934c7f37a552af78633a6b68adb8b419fed85ea462874da0a083fa031442d5c08de2be420fb9654d5671865c6f280f7d42355df314c1164b95a67153883c7dc7a99f451a82b2acc588b05c5d77dd00f19717a825660785d5bc687bb92e90a4cad500cf5d85d21cdc4e2d6e1f04496055562adde65f582b20a3b851c759a42213f80bf25a458c83ce81afd604304976e975229719e845689308101fe6ed4134fc44ffcd9026830cbf2c41446bb20e83f810ffe6cc86bc532c4f311da2301d2228e7474d6c29035ce0a57d41449269b7bef01ced6360678bd66adbe27e296dd6238b18f55784c18d351223b8c7561648956423dd5d0c12a293c32adcaaa483f1550f1c268c1de0816ba191b9873e6afffc68954dae74dc5cac199433cbc08d7d3a97026a9e215cf59c93d04e383aa995dec289be4422465571580025e7ee1999b9012c6c4fa1d88ea83170e89205a5841fe05712a5f7ba74db4bf57088fd8aa88a46d28eedbd06e31cf2a1743ed6115c8bc21418c949fb77a98c601da903839e8287f68ce1989b19aa",
            ]
        );
    }

    #[test]
    fn hedged_keys_and_signatures_match_the_pinned_vectors() {
        const S: [u8; 32] = [0x11; 32];
        let hedged = hedge_seed(&SEED, &S);
        assert_eq!(
            hex::encode(*hedged),
            "7bac03dfcf6d787f30ebc96045de1b1b29b501d5cf79800152c77a8dfa143246"
        );
        assert_ne!(*hedge_seed(&SEED, &[0x12; 32]), *hedged);
        assert_ne!(*hedge_seed(&[0x43; 32], &S), *hedged);

        let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
        let pins = SignatureScheme::ALL.map(|scheme| {
            let mixed = mix_signing_nonce(&hedged, scheme, &FINGERPRINT_SIGNING_NONCE);
            assert_ne!(*mixed, *hedged);
            let pair = derive(scheme, &mixed);
            let signature = sign_fixed(scheme, &pair.secret_key, &message).unwrap();
            (
                hex::encode(Sha256::digest(&pair.public_key)),
                hex::encode(Sha256::digest(&signature)),
            )
        });
        assert_eq!(
            pins.each_ref().map(|(public_key, _)| public_key.as_str()),
            [
                "99b11742bc6956c6390f6516343d6d9be3377b49ccae5840f8c997a4047bc74e",
                "5bf3ab67a8c287fe294d7c5dd6d206bd47bea9b05c9efae04da651e17cad72b9",
                "86f0e6295292fbf0ab0b65d2308ea082b1a18312f8d8e9a1f5f1eb6bb7fa6615",
                "8fd9e215548ecbc69b0ecc6bfdd7e555f1d3f6158ec7bd182f4546f0d04090cb",
            ]
        );
        assert_eq!(
            pins.each_ref().map(|(_, signature)| signature.as_str()),
            [
                "152aade9e99ca41ae3f2e809771f4752d1fccb88de7589f3e0c00ac792c5f308",
                "9a7e3a4e9cc8091281f4f3a34c197955cd88a8c3749b1b951419734715f39cf3",
                "35e1b7377121d6d19f30853c41d14c7ce1a7e08888f294a79e836ad4cdb17589",
                "502722a119cd11ddc005e07c3d695b61c4d0c0dab4a7a3f26eb5fd7e7a67d7cd",
            ]
        );
    }

    #[test]
    fn different_seeds_give_different_keys() {
        for scheme in SignatureScheme::ALL {
            assert_ne!(
                derive(scheme, &SEED).public_key,
                derive(scheme, &[0x43; 32]).public_key,
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn ecdsa_signs_prehash_matches_rfc6979_bip143_vectors() {
        // Official BIP-143 Native P2WPKH and Native P2WSH RFC 6979 vectors.
        let vectors = [
            (
                "619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9",
                "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357",
                "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670",
                "3609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee",
            ),
            (
                "8e02b539b1500aa7c81cf3fed177448a546f19d2be416c0c61ff28e577d8d0cd",
                "026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880ae",
                "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391",
                "27dc95ad6b740fe5129e7e62a75dd00f291a2aeb1200b84b09d9e3789406b6c01a9ecd315dd6a0e632ab20bbb98948bc0c6fb204f2c286963bb48517a7058e27",
            ),
        ];

        let secp = secp256k1::Secp256k1::verification_only();
        for (secret_hex, pubkey_hex, sighash_hex, expected_sig_hex) in vectors {
            let secret = hex::decode(secret_hex).unwrap();
            let pubkey = hex::decode(pubkey_hex).unwrap();
            let sighash: [u8; 32] = hex::decode(sighash_hex).unwrap().try_into().unwrap();

            let sig = sign_fixed(SignatureScheme::Ecdsa_Secp256k1, &secret, &sighash).unwrap();
            assert_eq!(hex::encode(&sig), expected_sig_hex);
            assert!(verify(SignatureScheme::Ecdsa_Secp256k1, &pubkey, &sighash, &sig));

            // Cross-check with rust-bitcoin/secp256k1: verifies against raw 32 bytes, NOT SHA-256(msg).
            let secp_pk = SecpPublicKey::from_slice(&pubkey).unwrap();
            let secp_sig = SecpSignature::from_compact(&sig).unwrap();
            let raw_msg = Message::from_digest(sighash);
            assert!(secp.verify_ecdsa(&raw_msg, &secp_sig, &secp_pk).is_ok());

            let hashed_msg = Message::from_digest(Sha256::digest(sighash).into());
            assert!(
                secp.verify_ecdsa(&hashed_msg, &secp_sig, &secp_pk).is_err(),
                "ECDSA must sign the raw 32-byte prehash, not SHA-256(prehash)"
            );
        }
    }

    #[test]
    fn ecdsa_signatures_always_have_low_s() {
        let pair = derive(SignatureScheme::Ecdsa_Secp256k1, &SEED);
        let secp = secp256k1::Secp256k1::verification_only();
        let secp_pk = SecpPublicKey::from_slice(&pair.public_key).unwrap();

        for i in 0u32..128 {
            let prehash: [u8; 32] = Sha256::digest(i.to_le_bytes()).into();
            let sig = sign_fixed(SignatureScheme::Ecdsa_Secp256k1, &pair.secret_key, &prehash).unwrap();
            let s = &sig[32..64];
            assert!(
                s <= SECP256K1_HALF_ORDER.as_slice(),
                "message {i}: s = {} exceeds n/2",
                hex::encode(s)
            );
            let secp_sig = SecpSignature::from_compact(&sig).unwrap();
            assert!(
                secp.verify_ecdsa(&Message::from_digest(prehash), &secp_sig, &secp_pk)
                    .is_ok()
            );
            assert!(
                secp.verify_ecdsa(
                    &Message::from_digest(Sha256::digest(prehash).into()),
                    &secp_sig,
                    &secp_pk
                )
                .is_err()
            );
        }
    }

    #[test]
    fn ecdsa_rejects_non_32_byte_messages_while_other_schemes_sign_them() {
        let ecdsa_pair = derive(SignatureScheme::Ecdsa_Secp256k1, &SEED);
        let valid_32 = [0x11u8; 32];
        let valid_sig = sign_fixed(SignatureScheme::Ecdsa_Secp256k1, &ecdsa_pair.secret_key, &valid_32).unwrap();

        let bad_payloads: [&[u8]; 3] = [&[], &[0x11u8; 31], &[0x11u8; 33]];
        for payload in bad_payloads {
            assert!(
                matches!(
                    sign_fixed(SignatureScheme::Ecdsa_Secp256k1, &ecdsa_pair.secret_key, payload),
                    Err(SignError::InvalidOutput(_))
                ),
                "ECDSA must reject {}-byte message",
                payload.len()
            );
            assert!(
                !verify(
                    SignatureScheme::Ecdsa_Secp256k1,
                    &ecdsa_pair.public_key,
                    payload,
                    &valid_sig
                ),
                "ECDSA verify must reject {}-byte message",
                payload.len()
            );
        }

        for scheme in [
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ed25519,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
        ] {
            let pair = derive(scheme, &SEED);
            for payload in bad_payloads {
                let sig = sign_fixed(scheme, &pair.secret_key, payload)
                    .unwrap_or_else(|e| panic!("{scheme:?} failed on {}-byte payload: {e}", payload.len()));
                assert!(
                    verify(scheme, &pair.public_key, payload, &sig),
                    "{scheme:?} failed to verify {}-byte payload",
                    payload.len()
                );
            }
        }
    }

    #[test]
    fn bip340_matches_official_test_vectors() {
        // BIP-340 vectors with aux_rand = 00..00 (index 0: 32-byte message; indices 15-17: variable lengths).
        let zero_aux_vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000003",
                "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
            ),
            (
                "0340034003400340034003400340034003400340034003400340034003400340",
                "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
                "",
                "71535db165ecd9fbbc046e5ffaea61186bb6ad436732fccc25291a55895464cf6069ce26bf03466228f19a3a62db8a649f2d560fac652827d1af0574e427ab63",
            ),
            (
                "0340034003400340034003400340034003400340034003400340034003400340",
                "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
                "11",
                "08a20a0afef64124649232e0693c583ab1b9934ae63b4c3511f3ae1134c6a303ea3173bfea6683bd101fa5aa5dbc1996fe7cacfc5a577d33ec14564cec2bacbf",
            ),
            (
                "0340034003400340034003400340034003400340034003400340034003400340",
                "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
                "0102030405060708090a0b0c0d0e0f1011",
                "5130f39a4059b43bc7cac09a19ece52b5d8699d1a71e3c52da9afdb6b50ac370c4a482b77bf960f8681540e25b6771ece1e5a37fd80e5a51897c5566a97ea5a5",
            ),
        ];

        for (secret_hex, pubkey_hex, msg_hex, expected_sig_hex) in zero_aux_vectors {
            let secret = hex::decode(secret_hex).unwrap();
            let pubkey = hex::decode(pubkey_hex).unwrap();
            let msg = hex::decode(msg_hex).unwrap();
            let sig = sign_fixed(SignatureScheme::Schnorr_Secp256k1, &secret, &msg).unwrap();
            assert_eq!(hex::encode(&sig), expected_sig_hex);
            assert!(verify(SignatureScheme::Schnorr_Secp256k1, &pubkey, &msg, &sig));
        }

        // Additional official BIP-340 32-byte verify vectors (indices 1 and 3 valid; indices 7 and 14 invalid).
        let verify_vectors = [
            (
                "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
                true,
            ),
            (
                "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3",
                true,
            ),
            (
                "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd",
                false,
            ),
            (
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
                false,
            ),
        ];

        for (pubkey_hex, msg_hex, sig_hex, expected) in verify_vectors {
            assert_eq!(
                verify(
                    SignatureScheme::Schnorr_Secp256k1,
                    &hex::decode(pubkey_hex).unwrap(),
                    &hex::decode(msg_hex).unwrap(),
                    &hex::decode(sig_hex).unwrap(),
                ),
                expected
            );
        }
    }

    #[test]
    fn signatures_verify_and_bind_the_message() {
        let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
        let other: [u8; 32] = Sha256::digest(b"other stdout").into();
        for scheme in SignatureScheme::ALL {
            let pair = derive(scheme, &SEED);
            let signature = sign_fixed(scheme, &pair.secret_key, &message).unwrap();

            assert!(verify(scheme, &pair.public_key, &message, &signature), "{scheme:?}");
            assert!(!verify(scheme, &pair.public_key, &other, &signature), "{scheme:?}");
            assert_eq!(
                signature,
                sign_fixed(scheme, &pair.secret_key, &message).unwrap(),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn aux_rand_is_per_scheme_and_hedges_falcon_and_bip340() {
        let tape_a = [0x58; 32];
        let tape_b = [0x59; 32];
        let mut derived = Vec::new();
        for scheme in SignatureScheme::ALL {
            let aux = signing_aux(&tape_a, scheme);
            assert_eq!(*aux, *signing_aux(&tape_a, scheme), "{scheme:?}");
            assert_ne!(*aux, *signing_aux(&tape_b, scheme), "{scheme:?}");
            assert_ne!(*aux, tape_a);
            derived.push(*aux);
        }
        assert_eq!(
            derived.len(),
            derived.iter().collect::<std::collections::BTreeSet<_>>().len(),
            "each scheme gets its own aux_rand"
        );

        let message: [u8; 32] = Sha256::digest(b"committed stdout").into();
        let other_aux = [0x22; 32];
        for scheme in SignatureScheme::ALL {
            let pair = derive(scheme, &SEED);
            let first = sign(scheme, &pair.secret_key, &message, &FIXED_AUX).unwrap();
            let again = sign(scheme, &pair.secret_key, &message, &FIXED_AUX).unwrap();
            let other = sign(scheme, &pair.secret_key, &message, &other_aux).unwrap();
            assert_eq!(first, again, "{scheme:?} is deterministic for a fixed aux_rand");
            assert!(verify(scheme, &pair.public_key, &message, &first), "{scheme:?}");
            assert!(verify(scheme, &pair.public_key, &message, &other), "{scheme:?}");
            match scheme {
                SignatureScheme::Schnorr_Secp256k1 | SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
                    assert_ne!(first, other, "{scheme:?} must change with aux_rand");
                }
                SignatureScheme::Ecdsa_Secp256k1 | SignatureScheme::Ed25519 => {
                    assert_eq!(first, other, "{scheme:?} does not take aux_rand");
                }
            }
        }

        let pair = derive(SignatureScheme::Fn_Dsa_1024_V0_4_0, &SEED);
        let stdout_seed = fn_dsa_rng_seed(&pair.secret_key, &message, &FIXED_AUX, FN_DSA_SIGNING_CONTEXT);
        assert_eq!(
            *stdout_seed,
            *fn_dsa_rng_seed(&pair.secret_key, &message, &FIXED_AUX, FN_DSA_SIGNING_CONTEXT)
        );
        assert_ne!(
            *stdout_seed,
            *fn_dsa_rng_seed(&pair.secret_key, &message, &other_aux, FN_DSA_SIGNING_CONTEXT)
        );
        assert_eq!(
            *stdout_seed,
            *fn_dsa_rng_seed(&pair.secret_key, &message, &FIXED_AUX, FN_DSA_PROGRAM_CONTEXT)
        );
        assert_ne!(
            *stdout_seed,
            *fn_dsa_rng_seed(&pair.secret_key, &message, &FIXED_AUX, FN_DSA_PUBLIC_KEYS_CONTEXT)
        );
        assert_ne!(
            *stdout_seed,
            *fn_dsa_rng_seed(&pair.secret_key, b"other", &FIXED_AUX, FN_DSA_SIGNING_CONTEXT)
        );
        let attestation = attest_fixed(&pair.secret_key, &message).unwrap();
        let stdout = sign_fixed(SignatureScheme::Fn_Dsa_1024_V0_4_0, &pair.secret_key, &message).unwrap();
        assert_ne!(attestation, stdout);
    }

    #[test]
    fn key_and_signature_sizes() {
        let message = [0xaa; 32];
        let sizes = |scheme| {
            let pair = derive(scheme, &SEED);
            let signature = sign_fixed(scheme, &pair.secret_key, &message).unwrap();
            (pair.public_key.len(), signature.len())
        };
        assert_eq!(sizes(SignatureScheme::Ecdsa_Secp256k1), (33, 64));
        assert_eq!(sizes(SignatureScheme::Schnorr_Secp256k1), (32, 64));
        assert_eq!(sizes(SignatureScheme::Ed25519), (32, 64));
        assert_eq!(sizes(SignatureScheme::Fn_Dsa_1024_V0_4_0), (1793, 1280));
        for scheme in SignatureScheme::ALL {
            let (pk_len, sig_len) = sizes(scheme);
            assert_eq!(pk_len, public_key_len(scheme), "{scheme:?}");
            assert_eq!(sig_len, signature_len(scheme), "{scheme:?}");
        }
    }

    #[test]
    fn fn_dsa_tag_is_the_pinned_crate_and_the_signing_salt() {
        let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let pin = manifest
            .lines()
            .find(|line| line.trim_start().starts_with("fn-dsa "))
            .expect("fn-dsa pin");
        assert_eq!(pin.trim(), "fn-dsa = \"=0.4.0\"");
        assert_eq!(FN_DSA_IMPL_TAG, "fn-dsa-0.4.0");
        assert_eq!(
            FALCON_SIGNING_SEED_CONTEXT,
            format!("teevm/v0/{FN_DSA_IMPL_TAG}/signing-seed")
        );
        assert_eq!(FN_DSA_SIGNING_CONTEXT, DOMAIN_NONE.0);
        assert_eq!(FN_DSA_SIGNING_CONTEXT, b"");
        assert_eq!(FN_DSA_PROGRAM_CONTEXT, FN_DSA_SIGNING_CONTEXT);
        assert_eq!(FN_DSA_PUBLIC_KEYS_CONTEXT, b"teevm/v0/public-keys");
        assert_eq!(ATTESTATION_VETKEY_DOMAIN, "teevm/v0/attestation-key");
        assert_eq!(CERTIFIED_ATTESTATION_KEY_DOMAIN, b"teevm/v0/certified-attestation-key");
        assert_eq!(ATTESTATION_KEY_PATH, "v0/attestation");
        assert_ne!(ATTESTATION_KEY_PATH, seed_path(&[0u8; 32]));

        let contexts = [
            crate::secrets::VETKEY_DOMAIN,
            VETKEY_SEED_DOMAIN,
            ATTESTATION_VETKEY_DOMAIN,
            std::str::from_utf8(CERTIFIED_ATTESTATION_KEY_DOMAIN).unwrap(),
            SIGNING_NONCE_DOMAIN,
            SECP256K1_SCALAR_CONTEXT,
            FALCON_SIGNING_SEED_CONTEXT,
            SIGNING_AUX_DOMAIN,
            std::str::from_utf8(FN_DSA_SIGNING_CONTEXT).unwrap(),
            std::str::from_utf8(FN_DSA_PUBLIC_KEYS_CONTEXT).unwrap(),
        ];
        let unique: std::collections::BTreeSet<&str> = contexts.into_iter().collect();
        assert_eq!(unique.len(), contexts.len(), "signing KDF contexts must not collide");

        // Same vetKey output under the two domains yields distinct 32-byte roots (AS₀ != DK₀).
        let g1_generator = hex::decode(
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
        )
        .unwrap();
        let vetkey = VetKey::deserialize(&g1_generator).expect("BLS12-381 G1 generator is a valid VetKey");
        let dk0 = crate::secrets::RawDecryptionKey::from_vetkey(&vetkey);
        let as0 = raw_attestation_seed_from_vetkey(&vetkey);
        assert_ne!(
            *as0,
            *dk0.as_bytes(),
            "AS₀ and DK₀ from the same vetKey must be domain-separated"
        );

        let lock = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));
        let mut locked_fn_dsa: Vec<(&str, &str, &str)> = Vec::new();
        for block in lock.split("[[package]]").skip(1) {
            let mut name = None;
            let mut version = None;
            let mut checksum = None;
            for line in block.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("name = ") {
                    name = Some(rest.trim_matches('"'));
                } else if let Some(rest) = line.strip_prefix("version = ") {
                    version = Some(rest.trim_matches('"'));
                } else if let Some(rest) = line.strip_prefix("checksum = ") {
                    checksum = Some(rest.trim_matches('"'));
                }
            }
            if let Some(pkg) = name
                && pkg.starts_with("fn-dsa")
            {
                locked_fn_dsa.push((
                    pkg,
                    version.expect("fn-dsa version"),
                    checksum.expect("fn-dsa checksum"),
                ));
            }
        }
        locked_fn_dsa.sort_unstable();
        assert_eq!(
            locked_fn_dsa,
            [
                (
                    "fn-dsa",
                    "0.4.0",
                    "13662b90285f1d8d0cf7bc600808b036a52802eeadbd9912992bc9a357fbdfd0",
                ),
                (
                    "fn-dsa-comm",
                    "0.4.0",
                    "1635e68ba9d301da36ab5fb4a78e5dc006c3b0faa8ea07f2acb986d880512579",
                ),
                (
                    "fn-dsa-kgen",
                    "0.4.0",
                    "d1dcea5794c0cd70a7b084851a6ab8b070c956b332d8b91760d569e5a6778218",
                ),
                (
                    "fn-dsa-sign",
                    "0.4.0",
                    "01a64adea5213c0f5d5f77d862b5d06b56a47dc317f19d7e3b164830c92f4693",
                ),
                (
                    "fn-dsa-vrfy",
                    "0.4.0",
                    "1028459ccd32c695ce0ca44ae5d59ea7046a04bc145004cc1b8aabd91d3457a7",
                ),
            ]
        );
    }

    #[test]
    fn falcon_signing_failure_does_not_release_bytes() {
        let scheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;
        let nonce = [0x91; 32];
        let mixed = mix_signing_nonce(&SEED, scheme, &nonce);
        let pair = derive(scheme, &mixed);
        let message = b"committed stdout";
        let signature = sign_fixed(scheme, &pair.secret_key, message).unwrap();
        assert_eq!(signature.len(), 1280);
        assert_ne!(signature, vec![0u8; 1280]);
        assert!(verify(scheme, &pair.public_key, message, &signature));
        assert!(
            VerifyingKey1024::decode(&pair.public_key)
                .unwrap()
                .verify(&signature, &DOMAIN_NONE, &HASH_ID_RAW, message),
            "nonce-derived fn-dsa signature uses DOMAIN_NONE"
        );
        assert!(!VerifyingKey1024::decode(&pair.public_key).unwrap().verify(
            &signature,
            &DomainContext(b"teevm/v0/stdout"),
            &HASH_ID_RAW,
            message
        ));

        // Flipping a bit in the trailing 64-byte `hashed_vrfy_key` passes `SigningKey1024::decode`
        // and `SigningKey1024::sign` (`Some(())`), producing a signature over the wrong `mu`.
        // Calling `sign` directly proves the verify-after-sign check runs on the real code path.
        let mut wrong_hvk = pair.secret_key.to_vec();
        *wrong_hvk.last_mut().unwrap() ^= 0x01;
        assert!(
            SigningKey1024::decode(&wrong_hvk).is_some(),
            "corrupted hashed_vrfy_key must still decode so sign() reaches verify-after-sign"
        );
        match sign_fixed(scheme, &wrong_hvk, message) {
            Err(SignError::SigningFailed(reason)) => assert!(reason.contains("did not verify"), "{reason}"),
            other => panic!("expected verify-after-sign failure, got {other:?}"),
        }

        // Single code path: `sign()` delegates to `sign_fn_dsa_with`, which rejects both `None`
        // (leaving the 1280-byte buffer zeroed) and a corrupted signature buffer.
        assert!(matches!(
            sign_fn_dsa_with(&pair.secret_key, &DOMAIN_NONE, message, &FIXED_AUX, |_, _, _| None),
            Err(SignError::SigningFailed(_))
        ));
        assert!(matches!(
            sign_fn_dsa_with(&pair.secret_key, &DOMAIN_NONE, message, &FIXED_AUX, |_, _, _| Some(())),
            Err(SignError::SigningFailed(_))
        ));
        assert!(matches!(
            sign_fn_dsa_with(&pair.secret_key, &DOMAIN_NONE, message, &FIXED_AUX, |key, rng, sig| {
                key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, message, sig)?;
                sig[1] ^= 0x01;
                Some(())
            }),
            Err(SignError::SigningFailed(_))
        ));
        assert!(matches!(
            attest_fixed(&wrong_hvk, message),
            Err(SignError::SigningFailed(reason)) if reason.contains("did not verify")
        ));
        assert!(matches!(
            sign_fn_dsa_with(
                &pair.secret_key,
                &FN_DSA_PUBLIC_KEYS_DOMAIN,
                message,
                &FIXED_AUX,
                |key, rng, sig| {
                    // Wrong domain: a DOMAIN_NONE signature must fail verify-after-sign for public-keys.
                    key.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, message, sig)
                }
            ),
            Err(SignError::SigningFailed(_))
        ));

        let malformed = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
        assert!(matches!(
            sign_fixed(scheme, &malformed, message),
            Err(SignError::SigningFailed(_))
        ));
    }

    // The vectors are for `FN_DSA_IMPL_TAG`. Bumping fn-dsa requires bumping that tag.
    // This fails when the signature bytes change and the vectors still name the old tag.
    #[test]
    fn falcon_golden_vectors_are_bound_to_the_implementation_tag() {
        let raw = include_str!("../testdata/fn-dsa-1024-v0-4-0.txt");
        let mut blocks = raw.split("\n\n").filter(|block| !block.trim().is_empty());
        let header = golden_fields(blocks.next().expect("golden header"));
        assert_eq!(header["implementation"], FN_DSA_IMPL_TAG);
        assert_eq!(header["scheme"], SignatureScheme::Fn_Dsa_1024_V0_4_0.id());
        assert_eq!(header["context"], std::str::from_utf8(FN_DSA_SIGNING_CONTEXT).unwrap());
        assert_eq!(header["salt-context"], FALCON_SIGNING_SEED_CONTEXT);
        assert_eq!(header["aux-rand"], hex::encode(GOLDEN_AUX));
        assert!(FALCON_SIGNING_SEED_CONTEXT.contains(FN_DSA_IMPL_TAG));
        let aux: [u8; 32] = decode_hex(header["aux-rand"]).try_into().unwrap();

        let scheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;
        let vectors: Vec<_> = blocks.map(golden_fields).collect();
        assert!(vectors.len() >= 4, "expected at least 4 golden vectors");

        let mut lengths = Vec::new();
        for fields in vectors {
            let name = fields["name"];
            let seed: [u8; 32] = decode_hex(fields["seed"]).try_into().unwrap();
            let message = decode_hex(fields["message"]);
            lengths.push(message.len());
            let pair = derive(scheme, &seed);
            let signature = sign(scheme, &pair.secret_key, &message, &aux).unwrap();
            assert_eq!(hex::encode(&pair.public_key), fields["vk"], "{name}");
            assert_eq!(hex::encode(&signature), fields["sig"], "{name}");
            assert_eq!(signature.len(), 1280, "{name}");
            assert_eq!(signature[0], 0x3A, "{name}");
            assert_eq!(pair.public_key[0], 0x0A, "{name}");
            assert!(verify(scheme, &pair.public_key, &message, &signature), "{name}");
            let key = VerifyingKey1024::decode(&pair.public_key).unwrap();
            assert!(
                key.verify(&signature, &DOMAIN_NONE, &HASH_ID_RAW, &message),
                "{name}: must verify under DOMAIN_NONE"
            );
            assert!(
                !key.verify(&signature, &DomainContext(b"teevm/v0/stdout"), &HASH_ID_RAW, &message),
                "{name}: must not verify under teevm/v0/stdout"
            );
        }
        assert!(lengths.contains(&0), "must cover empty message");
        assert!(lengths.iter().any(|&n| n > 0 && n < 32), "must cover short message");
        assert!(lengths.contains(&32), "must cover 32-byte message");
        assert!(lengths.iter().any(|&n| n > 136), "must cover multi-block message");
    }

    fn golden_fields(text: &str) -> std::collections::BTreeMap<&str, &str> {
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| line.split_once('=').expect("golden field"))
            .collect()
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("hex")
    }

    #[test]
    fn public_keys_attestation_encoding_matches_wire_format() {
        let vk = [0x12u8; 32];
        let nonce = [0x34u8; 32];
        let canister_id = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];
        let ecdsa_key = vec![0x99; 33];
        let ed_key = vec![0xaa; 32];
        let falcon_key = vec![0xbb; 1793];
        let schnorr_key = vec![0xcc; 32];
        let keys = BTreeMap::from([
            (SignatureScheme::Schnorr_Secp256k1, schnorr_key.clone()),
            (SignatureScheme::Fn_Dsa_1024_V0_4_0, falcon_key.clone()),
            (SignatureScheme::Ed25519, ed_key.clone()),
            (SignatureScheme::Ecdsa_Secp256k1, ecdsa_key.clone()),
        ]);

        let encoded = public_keys_attestation_message(&vk, &nonce, &canister_id, &keys).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&vk);
        expected.extend_from_slice(&nonce);
        expected.push(10u8);
        expected.extend_from_slice(&canister_id);
        expected.push(4u8);
        for (scheme_id, key) in [
            (b"ecdsa-secp256k1".as_slice(), ecdsa_key.as_slice()),
            (b"ed25519".as_slice(), ed_key.as_slice()),
            (b"fn-dsa-1024-v0-4-0".as_slice(), falcon_key.as_slice()),
            (b"schnorr-secp256k1".as_slice(), schnorr_key.as_slice()),
        ] {
            expected.push(u8::try_from(scheme_id.len()).unwrap());
            expected.extend_from_slice(scheme_id);
            expected.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(key);
        }
        assert_eq!(encoded, expected);

        // Oversized fields are rejected cleanly.
        assert_eq!(public_keys_attestation_message(&vk, &nonce, &[0u8; 256], &keys), None);
        assert_eq!(
            public_keys_attestation_message(
                &vk,
                &nonce,
                &canister_id,
                &BTreeMap::from([(SignatureScheme::Ed25519, vec![0u8; 65_536])]),
            ),
            None
        );
    }

    #[test]
    fn stdout_signature_approves_the_same_bytes() {
        let message = crate::program::signed_message(1, &[0x44; 32]);
        for scheme in SignatureScheme::ALL {
            let pair = derive(scheme, &SEED);
            let signature = sign(scheme, &pair.secret_key, &message, &FIXED_AUX).unwrap();
            assert!(
                verify_deploy(scheme, &pair.public_key, &message, &signature),
                "{scheme:?} stdout signature must approve the same bytes"
            );
        }

        let scheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;
        let pair = derive(scheme, &SEED);
        let approval = sign_program(&pair.secret_key, &message, &FIXED_AUX).unwrap();
        let stdout = sign(scheme, &pair.secret_key, &message, &FIXED_AUX).unwrap();
        assert_eq!(approval, stdout);
        assert!(verify_program(&pair.public_key, &message, &stdout));
        assert!(verify(scheme, &pair.public_key, &message, &approval));
        assert!(!verify_program(
            &pair.public_key,
            &crate::program::signed_message(2, &[0x44; 32]),
            &stdout
        ));
        let key = VerifyingKey1024::decode(&pair.public_key).unwrap();
        assert!(!key.verify(&stdout, &DomainContext(b"teevm/v0/stdout"), &HASH_ID_RAW, &message));
        assert!(!key.verify(&stdout, &DomainContext(b"teevm/v0/program"), &HASH_ID_RAW, &message));
        assert!(!verify_public_keys_attestation_message(
            &pair.public_key,
            &message,
            &stdout
        ));
    }

    #[test]
    fn public_keys_attestation_binds_every_byte_and_separates_from_stdout() {
        let att_pair = derive(SignatureScheme::Fn_Dsa_1024_V0_4_0, &hedge_seed(&SEED, &[0x11; 32]));
        let other_pair = derive(SignatureScheme::Fn_Dsa_1024_V0_4_0, &hedge_seed(&SEED, &[0x22; 32]));
        let vk = [0xab; 32];
        let nonce = [0xcd; 32];
        let canister_id = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];
        let keys: BTreeMap<SignatureScheme, Vec<u8>> = [
            SignatureScheme::Ed25519,
            SignatureScheme::Schnorr_Secp256k1,
            SignatureScheme::Ecdsa_Secp256k1,
        ]
        .into_iter()
        .map(|scheme| {
            (
                scheme,
                derive(scheme, &mix_signing_nonce(&SEED, scheme, &nonce)).public_key,
            )
        })
        .collect();

        let message = public_keys_attestation_message(&vk, &nonce, &canister_id, &keys).unwrap();
        let attestation = attest_fixed(&att_pair.secret_key, &message).unwrap();
        assert_eq!(attestation.len(), 1280);
        assert_eq!(attestation[0], 0x3A);
        assert_eq!(att_pair.public_key.len(), 1793);
        assert_eq!(att_pair.public_key[0], 0x0A);

        assert!(verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &attestation
        ));
        assert!(verify_public_keys_attestation_message(
            &att_pair.public_key,
            &message,
            &attestation
        ));
        assert!(!verify_public_keys_attestation(
            &other_pair.public_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &attestation
        ));

        // Different or truncated canister principal fails verification.
        let mut other_canister = canister_id;
        other_canister[9] ^= 0x01;
        assert!(!verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &other_canister,
            &keys,
            &attestation
        ));
        assert!(!verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &canister_id[..9],
            &keys,
            &attestation
        ));

        // Every single byte of the encoded message (vk, nonce, canister_id_len, canister_id, count,
        // scheme_id, key_len, key_bytes) is bound.
        for i in 0..message.len() {
            let mut mutated = message.clone();
            mutated[i] ^= 0x01;
            assert!(
                !verify_public_keys_attestation_message(&att_pair.public_key, &mutated, &attestation),
                "mutating byte {i} must fail attestation verification"
            );
        }

        // Swapping keys between two 32-byte schemes or dropping a scheme fails verification.
        let mut swapped_keys = keys.clone();
        let ed = swapped_keys[&SignatureScheme::Ed25519].clone();
        let schnorr = swapped_keys[&SignatureScheme::Schnorr_Secp256k1].clone();
        swapped_keys.insert(SignatureScheme::Ed25519, schnorr);
        swapped_keys.insert(SignatureScheme::Schnorr_Secp256k1, ed);
        assert!(!verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &canister_id,
            &swapped_keys,
            &attestation
        ));
        let mut subset_keys = keys.clone();
        subset_keys.remove(&SignatureScheme::Ecdsa_Secp256k1);
        assert!(!verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &canister_id,
            &subset_keys,
            &attestation
        ));

        // Flipping a byte in the attestation signature fails.
        let mut bad_sig = attestation.clone();
        bad_sig[10] ^= 0x01;
        assert!(!verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &canister_id,
            &keys,
            &bad_sig
        ));

        // L3: `verify_public_keys_attestation` rejects wrong key lengths for a scheme and an empty
        // map, even if a signature over those raw encoded bytes is cryptographically valid.
        for (scheme, bad_len) in [
            (SignatureScheme::Ecdsa_Secp256k1, 32usize),
            (SignatureScheme::Schnorr_Secp256k1, 33),
            (SignatureScheme::Ed25519, 31),
            (SignatureScheme::Fn_Dsa_1024_V0_4_0, 1792),
        ] {
            let bad_keys = BTreeMap::from([(scheme, vec![0x55; bad_len])]);
            let bad_msg = public_keys_attestation_message(&vk, &nonce, &canister_id, &bad_keys).unwrap();
            let valid_raw_sig = attest_fixed(&att_pair.secret_key, &bad_msg).unwrap();
            assert!(verify_public_keys_attestation_message(
                &att_pair.public_key,
                &bad_msg,
                &valid_raw_sig
            ));
            assert!(
                !verify_public_keys_attestation(
                    &att_pair.public_key,
                    &vk,
                    &nonce,
                    &canister_id,
                    &bad_keys,
                    &valid_raw_sig
                ),
                "{scheme:?} with {bad_len}-byte key must be rejected by verify_public_keys_attestation"
            );
        }
        let empty_keys: BTreeMap<SignatureScheme, Vec<u8>> = BTreeMap::new();
        let empty_msg = public_keys_attestation_message(&vk, &nonce, &canister_id, &empty_keys).unwrap();
        let empty_sig = attest_fixed(&att_pair.secret_key, &empty_msg).unwrap();
        assert!(!verify_public_keys_attestation(
            &att_pair.public_key,
            &vk,
            &nonce,
            &canister_id,
            &empty_keys,
            &empty_sig
        ));

        // Same Falcon-1024 key and same message bytes. Stdout uses DOMAIN_NONE and verifies as
        // an approval. It never verifies as an attestation. An attestation never verifies as
        // stdout or under DOMAIN_NONE.
        let stdout_sig = sign_fixed(SignatureScheme::Fn_Dsa_1024_V0_4_0, &att_pair.secret_key, &message).unwrap();
        assert_ne!(stdout_sig, attestation);
        assert!(verify_program(&att_pair.public_key, &message, &stdout_sig));
        assert!(VerifyingKey1024::decode(&att_pair.public_key).unwrap().verify(
            &stdout_sig,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            &message
        ));
        assert!(verify(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &att_pair.public_key,
            &message,
            &stdout_sig
        ));
        assert!(!verify_public_keys_attestation_message(
            &att_pair.public_key,
            &message,
            &stdout_sig
        ));
        assert!(!verify(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &att_pair.public_key,
            &message,
            &attestation
        ));
        assert!(!VerifyingKey1024::decode(&att_pair.public_key).unwrap().verify(
            &attestation,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            &message
        ));
    }
}
