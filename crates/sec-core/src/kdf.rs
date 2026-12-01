//! The generic key derivation function of TS 33.220 Annex B.2.0.
//!
//! ```text
//! S           = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 ‖ … ‖ Pn ‖ Ln        (Li = number of octets of Pi as 2 octets, big endian)
//! derived key = HMAC-SHA-256(Key, S)                          (256 bits)
//! ```
//!
//! `FC` is one octet, or the two octets `0xFF ‖ FC2`. What each FC means, which parameters it takes and how the 256-bit
//! output is truncated is defined by the specification that owns the FC (TS 33.401 for 0x10-0x1F, TS 33.402 for
//! 0x20-0x2F, TS 33.501 for 0x69-0x79, 0x7B-0x7D, 0x83-0x84); the callers in `sec-eps` and `sec-5gs` implement those.
//! This module knows nothing about individual derivations.
//!
//! Integer parameters are encoded big endian with the width the owning specification gives (TS 33.220 B.2.1.3);
//! use [`be_u16`] and [`be_u32`].

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{error::Error, secret::Key256};

/// The function code that selects one instance of the KDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fc {
    /// A single-octet FC. `0xFF` is not a valid single-octet FC (it introduces the two-octet form).
    Single(u8),
    /// The two-octet form `0xFF ‖ FC2`.
    Extended(u8),
}

impl Fc {
    /// The octets that start the string S.
    pub fn octets(self) -> Result<Vec<u8>, Error> {
        match self {
            Fc::Single(0xFF) => Err(Error::InvalidFc(
                "0xFF alone is not an FC; use Fc::Extended for 0xFF || FC2",
            )),
            Fc::Single(b) => Ok(vec![b]),
            Fc::Extended(b) => Ok(vec![0xFF, b]),
        }
    }

    /// Parses 1 octet (`6d`) or 2 octets (`ff05`, first octet 0xFF).
    pub fn from_octets(bytes: &[u8]) -> Result<Self, Error> {
        match *bytes {
            [0xFF] => Err(Error::InvalidFc("0xFF alone is not an FC")),
            [b] => Ok(Fc::Single(b)),
            [0xFF, b] => Ok(Fc::Extended(b)),
            [_, _] => Err(Error::InvalidFc("a two-octet FC must start with 0xFF")),
            _ => Err(Error::InvalidFc("an FC has 1 or 2 octets")),
        }
    }

    /// The specification that owns this FC value (TS 33.220 Table/clause B.2.2), for `--explain` output and docs.
    pub fn owner(self) -> &'static str {
        let Fc::Single(b) = self else {
            return "reserved for future use in 3GPP specifications (0xFF || FC2)";
        };
        match b {
            0x00..=0x0F => "TS 33.220",
            0x10..=0x1F => "TS 33.401",
            0x20..=0x2F => "TS 33.402",
            0x30..=0x37 => "TS 33.102",
            0x38..=0x3F => "TS 43.020",
            0x40..=0x47 => "TS 33.224",
            0x48..=0x4F => "TS 33.303",
            0x50..=0x57 => "TS 33.179 / TS 33.180",
            0x58..=0x5F => "TS 33.203",
            0x60..=0x68 => "TS 33.163",
            0x69..=0x79 | 0x7B..=0x7D | 0x83..=0x84 => "TS 33.501",
            0x7A => "TS 33.122",
            0x7E..=0x7F => "TS 33.536",
            0x80..=0x82 => "TS 33.535",
            0x85..=0x8B => "TS 33.503",
            0x8C..=0x8E => "TS 33.533",
            0x8F..=0x92 => "TS 33.369",
            0x93..=0xDF => "reserved for future use in 3GPP specifications",
            0xE0..=0xEF => "other standardization organisations (FC registered in TS 33.220)",
            0xF0..=0xFE => "proprietary use",
            0xFF => "invalid",
        }
    }
}

impl core::fmt::Display for Fc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Fc::Single(b) => write!(f, "0x{b:02x}"),
            Fc::Extended(b) => write!(f, "0xff{b:02x}"),
        }
    }
}

/// Builds the string S. It may contain key material (for example the NH derivation takes a key as parameter), so it
/// is returned in a buffer that is wiped on drop.
pub fn build_s(fc: Fc, params: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut s = Zeroizing::new(fc.octets()?);
    for (index, p) in params.iter().enumerate() {
        let len = u16::try_from(p.len()).map_err(|_| Error::ParameterTooLong {
            index,
            len: p.len(),
        })?;
        s.extend_from_slice(p);
        s.extend_from_slice(&len.to_be_bytes());
    }
    Ok(s)
}

/// HMAC-SHA-256 (RFC 2104 / FIPS 198-1) of `data` under a key of any length.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts keys of every length, so this cannot fail.
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// SHA-256 (FIPS 180-4).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The 3GPP KDF: `HMAC-SHA-256(key, FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 …)`, returning all 256 bits.
///
/// Truncation is the caller's job and differs per derivation; see [`least_significant`] and [`most_significant`].
pub fn kdf(key: &[u8], fc: Fc, params: &[&[u8]]) -> Result<Key256, Error> {
    let s = build_s(fc, params)?;
    Ok(Key256::new(hmac_sha256(key, &s)))
}

/// The inputs of one KDF call without the key: FC and the parameters `P0, P1, …`.
///
/// The derivation functions of `sec-eps` and `sec-5gs` build one of these per clause, so the tool can show the exact string S
/// (`--explain`) and tests can compare it with an independently built one before any hashing happens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfInput {
    /// The function code.
    pub fc: Fc,
    /// The parameters in order; each is followed by its 2-octet length in S.
    pub params: Vec<Vec<u8>>,
}

impl KdfInput {
    /// An input with a single-octet FC (every FC of TS 33.401 and TS 33.501 is one).
    pub fn new(fc: u8, params: Vec<Vec<u8>>) -> Self {
        Self {
            fc: Fc::Single(fc),
            params,
        }
    }

    /// The string `S = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 …`.
    pub fn s(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let refs: Vec<&[u8]> = self.params.iter().map(Vec::as_slice).collect();
        build_s(self.fc, &refs)
    }

    /// `HMAC-SHA-256(key, S)`: all 256 bits; truncation is the caller's job.
    pub fn derive(&self, key: &[u8]) -> Result<Key256, Error> {
        let refs: Vec<&[u8]> = self.params.iter().map(Vec::as_slice).collect();
        kdf(key, self.fc, &refs)
    }

    /// Like [`derive`](Self::derive) for inputs whose parameters are fixed-size (all of them in TS 33.401 Annex A), where the
    /// only failure, a parameter longer than 65535 octets, cannot happen.
    pub fn derive_fixed(&self, key: &[u8]) -> Key256 {
        self.derive(key)
            .expect("fixed-size parameters are shorter than 65536 octets")
    }
}

/// The `N` least significant octets (the last `N`) of a KDF output, as used for RES*, HRES*, algorithm keys and the
/// 128-bit MACs of TS 33.501 ("the 128 least significant bits of the output").
pub fn least_significant<const N: usize>(out: &Key256) -> [u8; N] {
    const { assert!(N <= 32) };
    let o = out.expose();
    core::array::from_fn(|i| o[32 - N + i])
}

/// The `N` most significant octets (the first `N`) of a KDF output (for example CK' of TS 33.402 A.2).
pub fn most_significant<const N: usize>(out: &Key256) -> [u8; N] {
    const { assert!(N <= 32) };
    let o = out.expose();
    core::array::from_fn(|i| o[i])
}

/// A non-negative integer as a 2-octet big-endian KDF parameter (TS 33.220 B.2.1.3).
pub const fn be_u16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// A non-negative integer as a 4-octet big-endian KDF parameter (for example a NAS COUNT).
pub const fn be_u32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn hmac_matches_rfc4231_cases() {
        // RFC 4231 test cases 1 and 2.
        let k1 = [0x0b; 20];
        assert_eq!(
            hex::encode(&hmac_sha256(&k1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            hex::encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn s_string_layout_hand_built() {
        // TS 33.501 A.7 shape: FC 0x6d, P0 = "001010000000001" (15 octets), P1 = ABBA 0x0000.
        let supi = b"001010000000001";
        let s = build_s(Fc::Single(0x6d), &[supi, &[0x00, 0x00]]).unwrap();
        let mut expected = vec![0x6d];
        expected.extend_from_slice(supi);
        expected.extend_from_slice(&[0x00, 0x0f]); // L0 = 15
        expected.extend_from_slice(&[0x00, 0x00]); // P1
        expected.extend_from_slice(&[0x00, 0x02]); // L1 = 2
        assert_eq!(&**s, &expected);
    }

    #[test]
    fn integer_encoding_examples_of_ts_33_220_b_2_1_3() {
        // EXAMPLE 1: uplink NAS COUNT 259 is 4 octets 00 00 01 03 with L = 00 04.
        let s = build_s(Fc::Single(0x11), &[&be_u32(259)]).unwrap();
        assert_eq!(hex::encode(&s), "11000001030004");
        // EXAMPLE 2 (undefined width): 259 needs 2 octets 01 03 with L = 00 02.
        let s = build_s(Fc::Single(0x11), &[&be_u16(259)]).unwrap();
        assert_eq!(hex::encode(&s), "1101030002");
    }

    #[test]
    fn empty_parameter_has_zero_length() {
        let s = build_s(Fc::Single(0x01), &[b"", b"x"]).unwrap();
        assert_eq!(hex::encode(&s), "010000780001");
    }

    #[test]
    fn extended_fc_and_invalid_fc() {
        let s = build_s(Fc::Extended(0x05), &[&[1]]).unwrap();
        assert_eq!(hex::encode(&s), "ff05010001");
        assert_eq!(Fc::from_octets(&[0xff, 0x05]), Ok(Fc::Extended(5)));
        assert!(Fc::from_octets(&[0xff]).is_err());
        assert!(Fc::from_octets(&[0x01, 0x02]).is_err());
        assert!(Fc::from_octets(&[]).is_err());
        assert!(build_s(Fc::Single(0xff), &[]).is_err());
    }

    #[test]
    fn parameter_longer_than_65535_is_rejected() {
        let big = vec![0u8; 65536];
        assert_eq!(
            build_s(Fc::Single(1), &[&[1], &big]),
            Err(Error::ParameterTooLong {
                index: 1,
                len: 65536
            })
        );
        let max = vec![0u8; 65535];
        assert!(build_s(Fc::Single(1), &[&max]).is_ok());
    }

    #[test]
    fn truncation_picks_the_right_end() {
        let out = Key256::new(core::array::from_fn(|i| i as u8));
        assert_eq!(
            hex::encode(&least_significant::<16>(&out)),
            "101112131415161718191a1b1c1d1e1f"
        );
        assert_eq!(
            hex::encode(&most_significant::<16>(&out)),
            "000102030405060708090a0b0c0d0e0f"
        );
        assert_eq!(hex::encode(&least_significant::<4>(&out)), "1c1d1e1f");
    }

    #[test]
    fn fc_owners_follow_ts_33_220_b_2_2() {
        assert_eq!(Fc::Single(0x10).owner(), "TS 33.401");
        assert_eq!(Fc::Single(0x20).owner(), "TS 33.402");
        assert_eq!(Fc::Single(0x6d).owner(), "TS 33.501");
        assert_eq!(Fc::Single(0x7a).owner(), "TS 33.122");
        assert_eq!(Fc::Single(0x84).owner(), "TS 33.501");
        assert_eq!(Fc::Single(0x80).owner(), "TS 33.535");
    }
}
