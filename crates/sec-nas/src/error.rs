//! Errors of `sec-nas`.

/// What can go wrong when parsing, protecting or unprotecting a NAS message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The message is shorter than its header.
    #[error("message too short: {0}")]
    TooShort(&'static str),
    /// A header that does not fit the generation (wrong EPD or PD, reserved security header type).
    #[error("malformed header: {0}")]
    Malformed(&'static str),
    /// The MAC does not verify.
    #[error("NAS MAC verification failed")]
    MacMismatch,
    /// The message was not integrity protected where protection is required.
    #[error("message is not security protected")]
    NotProtected,
    /// The NAS COUNT would wrap around (TS 24.501 4.4.3.5): a new KAMF is needed, or the connection must be released.
    #[error("NAS COUNT wrap-around")]
    CountWrap,
    /// A parameter outside its range.
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    /// An error of the cipher layer (a BEARER above 31 or a data length that does not match its bit length).
    #[error(transparent)]
    Cipher(#[from] sec_ciphers::Error),
}
