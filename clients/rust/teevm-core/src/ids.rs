use crate::error::ArgumentError;

/// 32-byte module identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Vk([u8; 32]);

/// 32-byte prepare nonce. Selects the HPKE input key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Nonce([u8; 32]);

/// 32-byte public label mixed into signing-key derivation.
///
/// Stdout signatures do not cover it, and it is not derived from the caller.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SigningNonce([u8; 32]);

impl Vk {
    /// Wraps 32 bytes as a VK. This constructor does not check the hash.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a VK from a byte slice.
    ///
    /// Returns [`ArgumentError::Length`] when `bytes` is not 32 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse("vk", bytes).map(Self)
    }

    /// VK bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Nonce {
    /// Wraps 32 bytes as a prepare nonce.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a prepare nonce from a byte slice.
    ///
    /// Returns [`ArgumentError::Length`] when `bytes` is not 32 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse("nonce", bytes).map(Self)
    }

    /// Nonce bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl SigningNonce {
    /// Wraps 32 bytes as a signing nonce.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a signing nonce from a byte slice.
    ///
    /// Returns [`ArgumentError::Length`] when `bytes` is not 32 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse("signing_nonce", bytes).map(Self)
    }

    /// Signing-nonce bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn parse(field: &'static str, bytes: &[u8]) -> Result<[u8; 32], ArgumentError> {
    bytes.try_into().map_err(|_| ArgumentError::Length {
        field,
        expected: 32,
        got: bytes.len(),
    })
}
