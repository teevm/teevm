use std::collections::BTreeMap;

use crate::types::SignatureScheme;

/// Falcon-1024 attestation verifying key whose IC certificate bound `certified_data` to
/// [`crate::attestation_key_hash`] of this key.
#[cfg(feature = "ic-cert")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAttestationKey {
    public_key: Vec<u8>,
    certificate: Vec<u8>,
}

#[cfg(feature = "ic-cert")]
impl VerifiedAttestationKey {
    pub(crate) fn new(public_key: Vec<u8>, certificate: Vec<u8>) -> Self {
        Self {
            public_key,
            certificate,
        }
    }

    /// Certified Falcon-1024 verifying key, 1793 bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// CBOR IC certificate from the same `attestation_key` reply.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }
}

/// Scheme public keys whose Falcon attestation verified under the canister attestation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPublicKeys {
    keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: Vec<u8>,
}

impl VerifiedPublicKeys {
    #[cfg(feature = "prove")]
    pub(crate) fn new(keys: BTreeMap<SignatureScheme, Vec<u8>>, attestation: Vec<u8>) -> Self {
        Self { keys, attestation }
    }

    /// Attested scheme public keys, ordered by [`SignatureScheme::id`].
    pub fn keys(&self) -> &BTreeMap<SignatureScheme, Vec<u8>> {
        &self.keys
    }

    /// Falcon-1024 attestation bytes from the `public_keys` reply.
    pub fn attestation(&self) -> &[u8] {
        &self.attestation
    }
}

/// Stdout whose requested signatures verified under attested keys.
///
/// The signed bytes are `committed` alone. `signing_nonce` selects the keys and is not part of
/// the message. When the caller supplied `expected_stdout`, `committed` equals those bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRun {
    committed: Vec<u8>,
    signatures: BTreeMap<SignatureScheme, Vec<u8>>,
    public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
    attestation: Vec<u8>,
}

impl VerifiedRun {
    pub(crate) fn new(
        committed: Vec<u8>,
        signatures: BTreeMap<SignatureScheme, Vec<u8>>,
        public_keys: BTreeMap<SignatureScheme, Vec<u8>>,
        attestation: Vec<u8>,
    ) -> Self {
        Self {
            committed,
            signatures,
            public_keys,
            attestation,
        }
    }

    /// Guest stdout. Equals `expected_stdout` when that field was `Some`.
    pub fn committed(&self) -> &[u8] {
        &self.committed
    }

    /// Stdout signatures, ordered by [`SignatureScheme::id`].
    pub fn signatures(&self) -> &BTreeMap<SignatureScheme, Vec<u8>> {
        &self.signatures
    }

    /// Attested scheme public keys used to check [`Self::signatures`].
    pub fn public_keys(&self) -> &BTreeMap<SignatureScheme, Vec<u8>> {
        &self.public_keys
    }

    /// Falcon-1024 attestation of [`Self::public_keys`] from the `public_keys` reply.
    pub fn attestation(&self) -> &[u8] {
        &self.attestation
    }
}
