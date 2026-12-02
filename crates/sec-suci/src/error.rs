//! Errors of `sec-suci`.

/// Everything that can go wrong when building, parsing, concealing or de-concealing a SUCI.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A caller-supplied value is outside what the specification allows (the message says which).
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// A SUCI (binary, SBI text or NAI) that does not parse.
    #[error("malformed SUCI: {0}")]
    Malformed(&'static str),
    /// The protection scheme identifier is reserved (0x3-0xB) or proprietary (0xC-0xF) and so cannot be processed here.
    #[error("protection scheme {0:#x} is not supported (reserved or operator specific)")]
    UnsupportedScheme(u8),
    /// A public key that is not a valid point of the curve, or (X25519) a low-order point that gives an all-zero secret.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),
    /// A private key that is not a valid scalar (for profile B it must be in 1..n-1).
    #[error("invalid private key")]
    InvalidPrivateKey,
    /// The MAC tag of the scheme output does not verify: wrong key, corrupted or forged SUCI.
    #[error("MAC verification failed")]
    MacMismatch,
    /// A decoded SUPI that is not valid (for example a non-digit in the MSIN).
    #[error("decrypted scheme input is not a valid SUPI: {0}")]
    InvalidScheme(&'static str),
}

impl From<sec_core::Error> for Error {
    fn from(e: sec_core::Error) -> Self {
        match e {
            sec_core::Error::InvalidPlmn(m) => Self::InvalidInput(m),
            sec_core::Error::InvalidParameter(m) => Self::InvalidInput(m),
            _ => Self::InvalidInput("invalid value"),
        }
    }
}
