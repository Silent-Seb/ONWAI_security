//! Errors of `sec-ciphers`.

/// Errors of the cipher and integrity functions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The BEARER input is a 5-bit value (0..=31).
    #[error("BEARER must be 0..=31, got {0}")]
    InvalidBearer(u8),
    /// The data length does not match the bit length: it must be exactly `ceil(bits / 8)` octets.
    #[error("{bits} bits need {expected} octets of data, got {got}")]
    Length {
        /// Declared length in bits.
        bits: usize,
        /// Octets required for it.
        expected: usize,
        /// Octets supplied.
        got: usize,
    },
    /// The algorithm number is not 0..=3.
    #[error("unknown algorithm number {0} (0..=3)")]
    UnknownAlgorithm(u8),
}
