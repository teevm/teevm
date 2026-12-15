use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SECRET_LEN: usize = 32;
pub const UNSET_TAG: u8 = 0;
pub const PROVISIONED_TAG: u8 = 1;

const CHECK_DOMAIN: &str = "teevm/v0/hedge-check";

pub struct HedgeSecret(Zeroizing<[u8; SECRET_LEN]>);

impl HedgeSecret {
    pub fn new(bytes: [u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_zeroizing(bytes: Zeroizing<[u8; SECRET_LEN]>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }

    pub fn check_value(&self) -> [u8; 32] {
        check_value(self.as_bytes())
    }
}

impl fmt::Debug for HedgeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HedgeSecret([REDACTED])")
    }
}

/// `BLAKE3-KDF("teevm/v0/hedge-check", S)`.
pub fn check_value(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    blake3::derive_key(CHECK_DOMAIN, secret)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Accept<'a> {
    Store,
    Already(&'a [u8; SECRET_LEN]),
}

impl fmt::Debug for Accept<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store => f.write_str("Accept::Store"),
            Self::Already(_) => f.write_str("Accept::Already(<redacted>)"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DifferentSecret;

pub fn accept<'a>(
    stored: Option<&'a [u8; SECRET_LEN]>,
    secret: &[u8; SECRET_LEN],
) -> Result<Accept<'a>, DifferentSecret> {
    match stored {
        None => Ok(Accept::Store),
        Some(stored) => {
            if bool::from(secret.ct_eq(stored)) {
                Ok(Accept::Already(stored))
            } else {
                Err(DifferentSecret)
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecordBytes {
    bytes: [u8; 33],
    len: u8,
}

impl RecordBytes {
    pub fn unset() -> Self {
        let mut bytes = [0u8; 33];
        bytes[0] = UNSET_TAG;
        Self { bytes, len: 1 }
    }

    pub fn provisioned(secret: &[u8; SECRET_LEN]) -> Self {
        let mut bytes = [0u8; 33];
        bytes[0] = PROVISIONED_TAG;
        bytes[1..33].copy_from_slice(secret);
        Self { bytes, len: 33 }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub fn decode(bytes: &[u8]) -> Decoded {
        match bytes {
            [] | [UNSET_TAG] => Decoded::Unset,
            [PROVISIONED_TAG, rest @ ..] => {
                if rest.len() != SECRET_LEN {
                    panic!("a provisioned hedge record holds 32 bytes");
                }
                let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
                secret.copy_from_slice(rest);
                Decoded::Secret(HedgeSecret::from_zeroizing(secret))
            }
            _ => panic!("stable memory holds a hedge record this canister encoded"),
        }
    }
}

pub enum Decoded {
    Unset,
    Secret(HedgeSecret),
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: [u8; 32] = [0x11; 32];

    #[test]
    fn check_value_matches_the_pinned_vector() {
        assert_eq!(
            hex::encode(check_value(&S)),
            "9d5eafac1c55ca76d5e2bdf178d9d57be3e678c18dce73367b4a0cb326ee6d4e"
        );
        assert_ne!(check_value(&[0x12; 32]), check_value(&S));
        assert_eq!(HedgeSecret::new(S).check_value(), check_value(&S));
    }

    #[test]
    fn debug_redacts_the_secret() {
        assert_eq!(format!("{:?}", HedgeSecret::new(S)), "HedgeSecret([REDACTED])");
        let shown = format!("{:?}", accept(Some(&S), &S).unwrap());
        assert_eq!(shown, "Accept::Already(<redacted>)");
        assert!(!shown.contains("17"));
        assert_eq!(format!("{:?}", Accept::Store), "Accept::Store");
    }

    #[test]
    fn accept_is_write_once() {
        assert_eq!(accept(None, &S).unwrap(), Accept::Store);
        assert_eq!(accept(Some(&S), &S).unwrap(), Accept::Already(&S));
        assert_eq!(accept(Some(&S), &[0x12; 32]), Err(DifferentSecret));
    }

    #[test]
    fn record_bytes_match_the_stable_payload() {
        let unset = RecordBytes::unset();
        assert_eq!(unset.as_slice(), &[UNSET_TAG]);
        assert!(matches!(RecordBytes::decode(unset.as_slice()), Decoded::Unset));
        assert!(matches!(RecordBytes::decode(&[]), Decoded::Unset));

        let stored = RecordBytes::provisioned(&S);
        assert_eq!(stored.as_slice(), [&[PROVISIONED_TAG][..], &S[..]].concat());
        let Decoded::Secret(secret) = RecordBytes::decode(stored.as_slice()) else {
            panic!("provisioned record");
        };
        assert_eq!(secret.as_bytes(), &S);
    }
}
