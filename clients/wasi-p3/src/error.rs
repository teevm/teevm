/// Client error returned across the WIT and CLI boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    message: String,
}

impl Error {
    /// Builds an error from a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<teevm_core::ClientError> for Error {
    fn from(error: teevm_core::ClientError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<teevm_core::ArgumentError> for Error {
    fn from(error: teevm_core::ArgumentError) -> Self {
        Self::new(error.to_string())
    }
}

#[cfg(feature = "prove")]
impl From<teevm_core::SealError> for Error {
    fn from(error: teevm_core::SealError) -> Self {
        Self::new(error.to_string())
    }
}

#[cfg(feature = "prove")]
impl From<crate::identity::IdentityError> for Error {
    fn from(error: crate::identity::IdentityError) -> Self {
        Self::new(error.to_string())
    }
}
