//! Error type shared by the crates of the workspace.

/// Errors of `sec-core`. Other crates wrap or extend it with their own variants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A KDF input parameter is longer than 65535 octets, so its length does not fit the 2-octet `Li` field (TS 33.220 B.2.0).
    #[error("KDF parameter {index} is {len} octets long; the maximum is 65535")]
    ParameterTooLong {
        /// Position of the parameter (0-based, P0 first).
        index: usize,
        /// Its length in octets.
        len: usize,
    },
    /// Hex text with an odd number of digits.
    #[error("hex string has an odd number of digits ({0})")]
    OddHexLength(usize),
    /// Hex text with a character that is not a hex digit.
    #[error("invalid hex digit {0:?}")]
    InvalidHexDigit(char),
    /// A value of the wrong length.
    #[error("{what} must be {expected} octets, got {got}")]
    Length {
        /// What was being decoded.
        what: &'static str,
        /// Required length in octets.
        expected: usize,
        /// Actual length in octets.
        got: usize,
    },
    /// An invalid MCC/MNC.
    #[error("invalid PLMN: {0}")]
    InvalidPlmn(&'static str),
    /// A parameter outside the allowed set (the message says which).
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    /// A forbidden FC value (the first octet 0xFF must be followed by the second FC octet).
    #[error("invalid FC: {0}")]
    InvalidFc(&'static str),
}
