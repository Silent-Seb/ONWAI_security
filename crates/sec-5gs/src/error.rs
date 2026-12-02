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
    /// A NAS transparent container or mobility parameter that does not parse.
    #[error("malformed container: {0}")]
    Malformed(&'static str),
    /// The NAS MAC of a transparent container does not verify (TS 33.501 6.9.2.3.4, TS 24.501 4.4.2.3).
    #[error("NAS MAC verification failed")]
    NasMacFailure,
    /// A MAC of a protected container (SoR-MAC-IAUSF, UPU-MAC-IAUSF) that does not verify.
    #[error("{0} verification failed")]
    ProtectionMacFailure(&'static str),
    /// A counter that must grow did not (NAS COUNT, CounterSoR, CounterUPU): a replay or a stale message.
    #[error("{0} is not fresh")]
    NotFresh(&'static str),
    /// A protection counter reached the end of its range, so the service is suspended until a fresh KAUSF exists
    /// (TS 33.501 6.14.2.3, 6.15.2.2).
    #[error("{0} is exhausted; a fresh KAUSF is needed")]
    CounterExhausted(&'static str),
    /// A step that the procedure does not allow in the current state.
    #[error("not allowed here: {0}")]
    Procedure(&'static str),
    /// An error of the cipher / integrity layer.
    #[error(transparent)]
    Cipher(#[from] sec_ciphers::Error),
    /// An error of the shared KDF layer.
    #[error(transparent)]
    Core(#[from] sec_core::Error),
}
