//! The scheme input of TS 33.501 C.3.1: what the protection scheme conceals.
//!
//! * IMSI: the MSIN as packed BCD in the order of TS 24.501 Figure 9.11.3.4.3a: the first digit in the low nibble of the
//!   first octet; an odd digit count leaves the high nibble of the last octet `1111`. MSIN `001002086` gives `00 01 20 80 F6`
//!   (the test data of C.4.2.1).
//! * Network specific identifier (and GCI, GLI): the username part of the NAI as UTF-8 (TS 33.220 B.2.1.2 also applies NFKC,
//!   which leaves ASCII unchanged; non-ASCII usernames are rejected here rather than normalised wrongly).

use sec_core::Plmn;

use crate::{Error, suci::SupiType};

/// The concealed part of a SUPI together with what stays in clear (the home network identifier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subscriber {
    /// IMSI-based SUPI: the PLMN stays in the clear, the MSIN is concealed.
    Imsi {
        /// MCC and MNC (the SUCI carries them as the Home Network Identifier).
        plmn: Plmn,
        /// The MSIN digits, as text.
        msin: String,
    },
    /// NAI-based SUPI: the realm stays in the clear, the username is concealed.
    Nai {
        /// `Nai`, `Gci` or `Gli` (**verify**: the GCI and GLI usernames of TS 23.003 28.15 and 28.16 are assumed to follow
        /// the same layout).
        supi_type: SupiType,
        /// The username part of the NAI; empty only for the anonymous form of a network specific identifier.
        username: String,
        /// The realm part of the NAI.
        realm: String,
    },
}

impl Subscriber {
    /// An IMSI-based subscriber. The IMSI has at most 15 digits, so the MSIN has at most `15 − 3 − MNC length`.
    pub fn imsi(plmn: Plmn, msin: &str) -> Result<Self, Error> {
        let max = 15 - 3 - plmn.mnc().len();
        if msin.is_empty() || msin.len() > max || !msin.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidInput(
                "MSIN must be 1 to 15−MCC−MNC decimal digits",
            ));
        }
        Ok(Self::Imsi {
            plmn,
            msin: msin.to_owned(),
        })
    }

    /// A network specific identifier `username@realm`. The username may be empty (anonymous SUCI, TS 23.003 clause 2.2B).
    pub fn nai(username: &str, realm: &str) -> Result<Self, Error> {
        Self::nai_of_type(SupiType::Nai, username, realm)
    }

    /// A NAI-format subscriber of the given type (`Nai`, `Gci` or `Gli`).
    pub fn nai_of_type(supi_type: SupiType, username: &str, realm: &str) -> Result<Self, Error> {
        if supi_type == SupiType::Imsi {
            return Err(Error::InvalidInput("an IMSI is not a NAI"));
        }
        if realm.is_empty() {
            return Err(Error::InvalidInput("the realm must not be empty"));
        }
        if username.is_empty() && supi_type != SupiType::Nai {
            return Err(Error::InvalidInput(
                "only a network specific identifier may have an empty username",
            ));
        }
        if !username.is_ascii() || !realm.is_ascii() {
            return Err(Error::InvalidInput(
                "non-ASCII NAIs need NFKC normalisation first (TS 33.220 B.2.1.2)",
            ));
        }
        if username.contains('@') {
            return Err(Error::InvalidInput("the username must not contain '@'"));
        }
        Ok(Self::Nai {
            supi_type,
            username: username.to_owned(),
            realm: realm.to_owned(),
        })
    }

    /// Parses `username@realm` (split at the last `@`) or, without `@`, a digit string `MCC MNC MSIN` with the MNC length
    /// given by `mnc_len` (2 or 3).
    pub fn parse(text: &str, mnc_len: usize) -> Result<Self, Error> {
        if let Some((user, realm)) = text.rsplit_once('@') {
            return Self::nai(user, realm);
        }
        if !(2..=3).contains(&mnc_len) || text.len() < 3 + mnc_len + 1 || !text.is_ascii() {
            return Err(Error::InvalidInput(
                "an IMSI needs MCC, a 2- or 3-digit MNC and a non-empty MSIN",
            ));
        }
        let plmn = Plmn::new(&text[..3], &text[3..3 + mnc_len])?;
        Self::imsi(plmn, &text[3 + mnc_len..])
    }

    /// The SUPI type value (TS 23.003 / TS 24.501 Figure 9.11.3.4.4): 0 IMSI, 1 NAI, 2 GCI, 3 GLI.
    pub fn supi_type(&self) -> SupiType {
        match self {
            Self::Imsi { .. } => SupiType::Imsi,
            Self::Nai { supi_type, .. } => *supi_type,
        }
    }

    /// The scheme input of C.3.1.
    pub fn scheme_input(&self) -> Vec<u8> {
        match self {
            Self::Imsi { msin, .. } => pack_digits(msin),
            Self::Nai { username, .. } => username.as_bytes().to_vec(),
        }
    }

    /// The SUPI as text: the IMSI digits, or `username@realm`.
    pub fn supi(&self) -> String {
        match self {
            Self::Imsi { plmn, msin } => format!("{plmn}{msin}"),
            Self::Nai {
                username, realm, ..
            } => format!("{username}@{realm}"),
        }
    }

    /// Rebuilds the subscriber from a de-concealed scheme input and the clear home network identifier.
    pub(crate) fn from_scheme_input(
        supi_type: SupiType,
        home: &crate::suci::HomeNetwork,
        input: &[u8],
    ) -> Result<Self, Error> {
        use crate::suci::HomeNetwork;
        match (supi_type, home) {
            (SupiType::Imsi, HomeNetwork::Plmn(plmn) | HomeNetwork::Snpn { plmn, .. }) => {
                let msin = unpack_digits(input)?;
                Self::imsi(*plmn, &msin).map_err(|_| Error::InvalidScheme("MSIN length"))
            }
            (t, HomeNetwork::Realm(realm)) if t != SupiType::Imsi => {
                let username = core::str::from_utf8(input)
                    .map_err(|_| Error::InvalidScheme("username is not UTF-8"))?;
                Self::nai_of_type(t, username, realm).map_err(|_| Error::InvalidScheme("username"))
            }
            _ => Err(Error::Malformed(
                "SUPI type and home network identifier do not match",
            )),
        }
    }
}

/// Packed BCD, first digit in the low nibble; an odd count pads the last high nibble with `F`.
pub fn pack_digits(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks(2)
        .map(|c| {
            let lo = c[0] - b'0';
            let hi = c.get(1).map_or(0xF, |d| d - b'0');
            hi << 4 | lo
        })
        .collect()
}

/// Inverse of [`pack_digits`]: a filler nibble `F` is only allowed as the high nibble of the last octet.
pub fn unpack_digits(bytes: &[u8]) -> Result<String, Error> {
    let mut s = String::with_capacity(bytes.len() * 2);
    for (i, b) in bytes.iter().enumerate() {
        let (lo, hi) = (b & 15, b >> 4);
        if lo > 9 {
            return Err(Error::InvalidScheme("non-decimal BCD digit"));
        }
        s.push(char::from(b'0' + lo));
        match hi {
            0..=9 => s.push(char::from(b'0' + hi)),
            0xF if i + 1 == bytes.len() => {}
            _ => return Err(Error::InvalidScheme("non-decimal BCD digit")),
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcd_matches_the_spec_example() {
        assert_eq!(pack_digits("001002086"), [0x00, 0x01, 0x20, 0x80, 0xF6]);
        assert_eq!(
            unpack_digits(&[0x00, 0x01, 0x20, 0x80, 0xF6]).unwrap(),
            "001002086"
        );
        assert_eq!(pack_digits("12"), [0x21]);
        assert_eq!(unpack_digits(&[0x21]).unwrap(), "12");
    }

    #[test]
    fn bcd_rejects_bad_nibbles() {
        assert!(unpack_digits(&[0xA1]).is_err());
        assert!(unpack_digits(&[0x1A]).is_err());
        assert!(unpack_digits(&[0xF1, 0x21]).is_err()); // filler only at the very end
    }

    #[test]
    fn imsi_limits() {
        let p = Plmn::new("274", "012").unwrap();
        assert!(Subscriber::imsi(p, "001002086").is_ok());
        assert!(Subscriber::imsi(p, "0010020861").is_err()); // 3+3+10 = 16 digits
        assert!(Subscriber::imsi(p, "").is_err());
        assert!(Subscriber::imsi(p, "12a").is_err());
        let p2 = Plmn::new("001", "01").unwrap();
        assert!(Subscriber::imsi(p2, "0123456789").is_ok()); // 3+2+10 = 15
    }

    #[test]
    fn parse_forms() {
        let s = Subscriber::parse("274012001002086", 3).unwrap();
        assert_eq!(s.supi(), "274012001002086");
        let n = Subscriber::parse("verylongusername1@3gpp.com", 2).unwrap();
        assert_eq!(n.supi(), "verylongusername1@3gpp.com");
        assert_eq!(n.scheme_input(), b"verylongusername1");
        assert_eq!(Subscriber::parse("@x", 2).unwrap().supi(), "@x"); // anonymous
        assert!(Subscriber::parse("x@", 2).is_err());
        assert!(Subscriber::nai_of_type(SupiType::Gci, "", "x").is_err());
        assert!(Subscriber::parse("é@x", 2).is_err());
        assert!(Subscriber::parse("2740", 3).is_err());
    }
}
