//! The SUPI as the input P0 of the KAMF derivation (TS 33.501 A.7).

use crate::Error;

/// A subscription permanent identifier in the two forms A.7 distinguishes.
///
/// P0 is "represented as a character string as specified in B.2.1.2 of TS 33.220": UTF-8 octets after NFKC normalisation. For the
/// IMSI (digits) and for ASCII network specific identifiers NFKC leaves the text unchanged; non-ASCII NAIs are rejected here
/// rather than normalised wrongly (the forms are those of TS 23.003 clauses 2.2, 28.7.2, 28.15.2 and 28.16.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Supi {
    /// An IMSI: 6 to 15 decimal digits (MCC, MNC, MSIN), as in TS 23.003 clause 2.2.
    Imsi(String),
    /// A network specific identifier, GLI or GCI in NAI format (`username@realm`).
    Nai(String),
}

impl Supi {
    /// An IMSI from its digits.
    pub fn imsi(digits: &str) -> Result<Self, Error> {
        if !(6..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidParameter(
                "IMSI must be 6 to 15 decimal digits",
            ));
        }
        Ok(Self::Imsi(digits.to_owned()))
    }

    /// A NAI-format identifier.
    pub fn nai(text: &str) -> Result<Self, Error> {
        if !text.is_ascii() || !text.contains('@') {
            return Err(Error::InvalidParameter(
                "a NAI must be ASCII text of the form user@realm (non-ASCII needs NFKC first)",
            ));
        }
        Ok(Self::Nai(text.to_owned()))
    }

    /// Digits make an IMSI, text with `@` a NAI.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.contains('@') {
            Self::nai(text)
        } else {
            Self::imsi(text)
        }
    }

    /// The identifier text.
    pub fn p0_text(&self) -> &str {
        match self {
            Self::Imsi(s) | Self::Nai(s) => s,
        }
    }

    /// The KDF parameter P0: the UTF-8 octets of the identifier text.
    pub fn p0(&self) -> &[u8] {
        match self {
            Self::Imsi(s) | Self::Nai(s) => s.as_bytes(),
        }
    }
}
