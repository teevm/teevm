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
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse("vk", bytes).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Nonce {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse("nonce", bytes).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl SigningNonce {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse("signing_nonce", bytes).map(Self)
    }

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
