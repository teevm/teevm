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

/// A 32-byte identifier supplied as bytes or as 64 hex characters.
pub trait IdBytes {
    /// Parses this value as 32 bytes for `field`.
    fn id_bytes(&self, field: &'static str) -> Result<[u8; 32], ArgumentError>;
}

impl<T: IdBytes + ?Sized> IdBytes for &T {
    fn id_bytes(&self, field: &'static str) -> Result<[u8; 32], ArgumentError> {
        (*self).id_bytes(field)
    }
}

impl IdBytes for [u8; 32] {
    fn id_bytes(&self, _field: &'static str) -> Result<[u8; 32], ArgumentError> {
        Ok(*self)
    }
}

impl IdBytes for [u8] {
    fn id_bytes(&self, field: &'static str) -> Result<[u8; 32], ArgumentError> {
        parse_bytes(field, self)
    }
}

impl IdBytes for Vec<u8> {
    fn id_bytes(&self, field: &'static str) -> Result<[u8; 32], ArgumentError> {
        parse_bytes(field, self)
    }
}

impl IdBytes for str {
    fn id_bytes(&self, field: &'static str) -> Result<[u8; 32], ArgumentError> {
        parse_hex(field, self)
    }
}

impl IdBytes for String {
    fn id_bytes(&self, field: &'static str) -> Result<[u8; 32], ArgumentError> {
        parse_hex(field, self)
    }
}

impl IdBytes for Vk {
    fn id_bytes(&self, _field: &'static str) -> Result<[u8; 32], ArgumentError> {
        Ok(self.0)
    }
}

impl IdBytes for Nonce {
    fn id_bytes(&self, _field: &'static str) -> Result<[u8; 32], ArgumentError> {
        Ok(self.0)
    }
}

impl IdBytes for SigningNonce {
    fn id_bytes(&self, _field: &'static str) -> Result<[u8; 32], ArgumentError> {
        Ok(self.0)
    }
}

impl Vk {
    /// Wraps 32 bytes as a VK. This constructor does not check the hash.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a VK from a byte slice.
    ///
    /// Returns [`ArgumentError::Length`] when `bytes` is not 32 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ArgumentError> {
        parse_bytes("vk", bytes).map(Self)
    }

    /// Parses a VK from bytes or 64 hex characters.
    pub fn parse_id(value: impl IdBytes) -> Result<Self, ArgumentError> {
        value.id_bytes("vk").map(Self)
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
        parse_bytes("nonce", bytes).map(Self)
    }

    /// Parses a prepare nonce from bytes or 64 hex characters.
    pub fn parse_id(value: impl IdBytes) -> Result<Self, ArgumentError> {
        value.id_bytes("nonce").map(Self)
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
        parse_bytes("signing_nonce", bytes).map(Self)
    }

    /// Parses a signing nonce from bytes or 64 hex characters.
    pub fn parse_id(value: impl IdBytes) -> Result<Self, ArgumentError> {
        value.id_bytes("signing_nonce").map(Self)
    }

    /// Signing-nonce bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The default signing nonce: 32 zero bytes.
    pub const fn zeros() -> Self {
        Self([0; 32])
    }
}

fn parse_bytes(field: &'static str, bytes: &[u8]) -> Result<[u8; 32], ArgumentError> {
    bytes.try_into().map_err(|_| ArgumentError::Length {
        field,
        expected: 32,
        got: bytes.len(),
    })
}

fn parse_hex(field: &'static str, text: &str) -> Result<[u8; 32], ArgumentError> {
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ArgumentError::Hex { field });
    }
    let mut out = [0u8; 32];
    for (index, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or(ArgumentError::Hex { field })?;
        let lo = hex_nibble(chunk[1]).ok_or(ArgumentError::Hex { field })?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_parse_bytes_and_hex() {
        let raw = [0xabu8; 32];
        let hex = "ab".repeat(32);
        assert_eq!(Vk::parse_id(raw).unwrap().as_bytes(), &raw);
        assert_eq!(Vk::parse_id(raw.as_slice()).unwrap().as_bytes(), &raw);
        assert_eq!(Vk::parse_id(hex.as_str()).unwrap().as_bytes(), &raw);
        assert_eq!(Nonce::parse_id(hex.as_str()).unwrap().as_bytes(), &raw);
        assert_eq!(SigningNonce::parse_id(&hex).unwrap().as_bytes(), &raw);
        assert_eq!(SigningNonce::zeros().as_bytes(), &[0; 32]);
        assert!(matches!(
            Vk::parse_id("zz").unwrap_err(),
            ArgumentError::Hex { field: "vk" }
        ));
        assert!(matches!(
            Nonce::parse_id([0u8; 31].as_slice()).unwrap_err(),
            ArgumentError::Length {
                field: "nonce",
                expected: 32,
                got: 31
            }
        ));
    }
}
