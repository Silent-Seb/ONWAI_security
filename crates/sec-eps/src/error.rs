//! Errors of `sec-eps`.

/// Errors of the EPS key derivation and procedure functions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An input outside the range the clause allows.
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    /// An error of the shared KDF layer.
    #[error(transparent)]
    Core(#[from] sec_core::Error),
}
