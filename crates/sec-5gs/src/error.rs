//! Errors of `sec-5gs`.

/// Errors of the 5G key derivation and procedure functions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An input outside the range the clause allows.
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    /// A serving network name that does not follow TS 24.501 clause 9.12.1.
    #[error("invalid serving network name: {0}")]
    InvalidSnn(&'static str),
    /// An error of the shared KDF layer.
    #[error(transparent)]
    Core(#[from] sec_core::Error),
}
