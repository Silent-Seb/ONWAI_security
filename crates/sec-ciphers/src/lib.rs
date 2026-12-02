//! 128-EEA/NEA ciphering and 128-EIA/NIA integrity algorithms 0-3 (TS 33.401 Annex B, TS 33.501 Annex D).
//!
//! 4G calls them EEA/EIA, 5G calls them NEA/NIA; the maths is identical ("128-NEA2 is identical to 128-EEA2", TS 33.501 D.2.1.3),
//! so there is one engine. The number selects the algorithm:
//!
//! | n | cipher | integrity | based on | status |
//! |---|---|---|---|---|
//! | 0 | EEA0 / NEA0 | EIA0 / NIA0 | null | done (no protection, see below) |
//! | 1 | 128-EEA1 / NEA1 | 128-EIA1 / NIA1 | SNOW 3G | done (from the ETSI SAGE UEA2/UIA2 documents) |
//! | 2 | 128-EEA2 / NEA2 | 128-EIA2 / NIA2 | AES-128 CTR / CMAC | done |
//! | 3 | 128-EEA3 / NEA3 | 128-EIA3 / NIA3 | ZUC | done (from the ETSI SAGE 128-EEA3/EIA3 documents) |
//!
//! All inputs are the ones of B.1.1 / B.2.1: a 128-bit KEY, a 32-bit COUNT, a 5-bit BEARER, the DIRECTION bit (0 uplink, 1
//! downlink) and the data. **Lengths are in bits**: the algorithms accept messages that are not a multiple of 8 bits, and the
//! unused low bits of the last octet are ignored on input and cleared on output (as the "left aligned" test data of TS 33.401
//! Annex C show).
//!
//! ```
//! use sec_ciphers::{cipher, mac, CipherAlg, Direction, IntegrityAlg, Params};
//! use sec_core::Key128;
//!
//! let key = Key128::from_hex("d3c5d592327fb11c4035c6680af8c6d1", "KEY")?;
//! let p = Params::new(0x398a59b4, 0x15, Direction::Downlink)?;
//! let mut data = *b"hello";
//! cipher(CipherAlg::Aes, &key, &p, &mut data, 40)?;      // 128-EEA2 / 128-NEA2
//! cipher(CipherAlg::Aes, &key, &p, &mut data, 40)?;      // the same call deciphers
//! assert_eq!(&data, b"hello");
//! let m = mac(IntegrityAlg::Aes, &key, &p, b"hello", 40)?; // 128-EIA2 / 128-NIA2, 32-bit MAC
//! assert_eq!(m.len(), 4);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! SNOW 3G and ZUC work the same way; the ETSI SAGE implementors' test data are the reference (UEA2 test set 3, 128-EEA3 test set 1):
//!
//! ```
//! use sec_ciphers::{cipher, mac, CipherAlg, Direction, IntegrityAlg, Params};
//! use sec_core::{hex, Key128};
//!
//! // 128-EEA1 = UEA2: COUNT-C fa556b26, BEARER 3, DIRECTION 1, 120 bits
//! let key = Key128::from_hex("5acb1d644c0d51204ea5f1451010d852", "CK")?;
//! let p = Params::new(0xfa55_6b26, 3, Direction::Downlink)?;
//! let mut data = hex::decode("ad9c441f890b38c457a49d421407e8")?;
//! cipher(CipherAlg::Snow3g, &key, &p, &mut data, 120)?;
//! assert_eq!(hex::encode(&data), "ba0f31300334c56b52a7497cbac046");
//!
//! // 128-EIA3: all-zero key and inputs, a 1-bit message (the first set of the 128-EIA3 test data)
//! let m = mac(IntegrityAlg::Zuc, &Key128::new([0; 16]), &Params::new(0, 0, Direction::Uplink)?, &[0], 1)?;
//! assert_eq!(hex::encode(&m), "c8a9595e");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! **Security notes.** Algorithm 0 provides no protection and exists for the cases the specifications allow (unauthenticated
//! emergency sessions). The AES code is built on the RustCrypto `aes` crate; the 3GPP framing (counter block, CMAC input) is
//! written here from the specification and checked against TS 33.401 Annex C. SNOW 3G and ZUC are written here from the ETSI SAGE
//! specifications (TS 35.215-217 and 35.221-223 only point to them) and checked against the SAGE implementors' test data and
//! TS 33.401 Annex C. They use table-lookup S-boxes and are **not constant time** with respect to the key; this is acceptable for
//! bulk keystream generation by the specifications' own reference programs, but do not expose them to a local attacker who can
//! time or observe cache behaviour on the key. The inputs of 128-EIA1 are mapped as TS 33.401 B.2.2 says (`FRESH = BEARER ‖ 0²⁷`).
#![forbid(unsafe_code)]

mod aes;
mod error;
mod snow3g;
mod tables;
mod zuc;

/// The SNOW 3G and ZUC building blocks with the inputs their ETSI SAGE specifications name (for test data and 3G uses).
/// The 4G/5G algorithms are reached through [`cipher`], [`keystream`] and [`mac`].
pub mod sage {
    pub use crate::snow3g::{
        key_words as snow3g_key_words, keystream as snow3g_keystream, uea2_iv, uia2, uia2_iv,
    };
    pub use crate::zuc::{eea3_iv, eia3_iv, keystream as zuc_keystream};
}

use std::fmt;

use sec_core::Key128;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use error::Error;

/// Direction of transmission: the DIRECTION input bit (0 uplink, 1 downlink).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// UE to network, DIRECTION = 0.
    Uplink,
    /// Network to UE, DIRECTION = 1.
    Downlink,
}

impl Direction {
    /// The DIRECTION bit.
    pub fn bit(self) -> u8 {
        match self {
            Self::Uplink => 0,
            Self::Downlink => 1,
        }
    }

    /// From the DIRECTION bit (only the least significant bit is used).
    pub fn from_bit(bit: u8) -> Self {
        if bit & 1 == 0 {
            Self::Uplink
        } else {
            Self::Downlink
        }
    }
}

/// The non-key inputs shared by every algorithm: COUNT, BEARER, DIRECTION.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// 32-bit COUNT (for NAS: overflow counter ‖ sequence number; for AS: HFN ‖ PDCP SN).
    pub count: u32,
    /// 5-bit bearer identity (for NAS the value is fixed by TS 33.401 / TS 33.501 and is not the same in 4G and 5G).
    pub bearer: u8,
    /// DIRECTION bit.
    pub direction: Direction,
}

impl Params {
    /// Checks that `bearer` fits 5 bits.
    pub fn new(count: u32, bearer: u8, direction: Direction) -> Result<Self, Error> {
        if bearer > 31 {
            return Err(Error::InvalidBearer(bearer));
        }
        Ok(Self {
            count,
            bearer,
            direction,
        })
    }

    /// `COUNT ‖ BEARER ‖ DIRECTION ‖ 0²⁶`: the 64 bits that start the 128-EEA2 counter block and the 128-EIA2 CMAC input
    /// (TS 33.401 B.1.3 and B.2.3). `BEARER[0]` is the most significant bit of the fifth octet.
    pub fn header(&self) -> [u8; 8] {
        let mut h = [0u8; 8];
        h[..4].copy_from_slice(&self.count.to_be_bytes());
        h[4] = (self.bearer & 31) << 3 | self.direction.bit() << 2;
        h
    }
}

macro_rules! algorithm_enum {
    ($(#[$m:meta])* $name:ident, $eps:literal, $nr:literal) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            /// Algorithm 0: null.
            Null,
            /// Algorithm 1: SNOW 3G based.
            Snow3g,
            /// Algorithm 2: AES based.
            Aes,
            /// Algorithm 3: ZUC based.
            Zuc,
        }

        impl $name {
            /// All four algorithms in numeric order.
            pub const ALL: [Self; 4] = [Self::Null, Self::Snow3g, Self::Aes, Self::Zuc];

            /// The algorithm number 0..=3 (the value in the NAS security-algorithms IE and in RRC).
            pub fn number(self) -> u8 {
                match self {
                    Self::Null => 0,
                    Self::Snow3g => 1,
                    Self::Aes => 2,
                    Self::Zuc => 3,
                }
            }

            /// From the algorithm number.
            pub fn from_number(n: u8) -> Result<Self, Error> {
                Self::ALL.get(usize::from(n)).copied().ok_or(Error::UnknownAlgorithm(n))
            }

            /// The 4G name: `EEA0`, `128-EEA1`, … (resp. `EIA…`).
            pub fn eps_name(self) -> String {
                self.name($eps)
            }

            /// The 5G name: `NEA0`, `128-NEA1`, … (resp. `NIA…`).
            pub fn nr_name(self) -> String {
                self.name($nr)
            }

            fn name(self, stem: &str) -> String {
                match self {
                    Self::Null => format!("{stem}0"),
                    n => format!("128-{stem}{}", n.number()),
                }
            }

            /// Parses `0`..`3`, `eea2`, `nea2`, `128-eea2`, `128-nea2`, … (case-insensitive; the 4G and 5G names are equal).
            pub fn parse(text: &str) -> Option<Self> {
                let t = text.trim().to_ascii_lowercase();
                let t = t.strip_prefix("128-").unwrap_or(&t);
                let digits = t
                    .strip_prefix($eps.to_ascii_lowercase().as_str())
                    .or_else(|| t.strip_prefix($nr.to_ascii_lowercase().as_str()))
                    .unwrap_or(t);
                digits.parse::<u8>().ok().and_then(|n| Self::from_number(n).ok())
            }
        }

        impl fmt::Display for $name {
            /// Prints the 4G and 5G name, for example `128-EEA2/128-NEA2`.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}/{}", self.eps_name(), self.nr_name())
            }
        }
    };
}

algorithm_enum!(
    /// A ciphering algorithm: 128-EEA0..3 (4G) = 128-NEA0..3 (5G).
    CipherAlg,
    "EEA",
    "NEA"
);
algorithm_enum!(
    /// An integrity algorithm: 128-EIA0..3 (4G) = 128-NIA0..3 (5G).
    IntegrityAlg,
    "EIA",
    "NIA"
);

fn check_len(bits: usize, got: usize) -> Result<(), Error> {
    let expected = bits.div_ceil(8);
    if got == expected {
        Ok(())
    } else {
        Err(Error::Length {
            bits,
            expected,
            got,
        })
    }
}

/// The first `bits` bits of the keystream (B.1 / D.2): `ceil(bits / 8)` octets, unused low bits zero.
///
/// For algorithm 0 the keystream is all zeroes.
pub fn keystream(
    alg: CipherAlg,
    key: &Key128,
    params: &Params,
    bits: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    match alg {
        CipherAlg::Null => Ok(Zeroizing::new(vec![0; bits.div_ceil(8)])),
        CipherAlg::Aes => Ok(aes::eea2_keystream(key, params, bits)),
        CipherAlg::Snow3g => Ok(snow3g::eea1_keystream(key, params, bits)),
        CipherAlg::Zuc => Ok(zuc::eea3_keystream(key, params, bits)),
    }
}

/// Ciphers or deciphers `data` in place (bit-wise XOR with the keystream, B.1.1 Figure B.1-1).
///
/// `bits` is the length of the data in bits and `data` must be exactly `ceil(bits / 8)` octets. The unused low bits of the last
/// octet are cleared.
pub fn cipher(
    alg: CipherAlg,
    key: &Key128,
    params: &Params,
    data: &mut [u8],
    bits: usize,
) -> Result<(), Error> {
    check_len(bits, data.len())?;
    let ks = keystream(alg, key, params, bits)?;
    for (d, k) in data.iter_mut().zip(ks.iter()) {
        *d ^= k;
    }
    aes::clear_unused_bits(data, bits);
    Ok(())
}

/// The 32-bit MAC-I / NAS-MAC of `message` (`bits` bits, `message` exactly `ceil(bits / 8)` octets), B.2 / D.3.
///
/// Algorithm 0 returns all zeroes: "the receiver does not check the received MAC" ([`verify_mac`] follows that rule).
pub fn mac(
    alg: IntegrityAlg,
    key: &Key128,
    params: &Params,
    message: &[u8],
    bits: usize,
) -> Result<[u8; 4], Error> {
    check_len(bits, message.len())?;
    match alg {
        IntegrityAlg::Null => Ok([0; 4]),
        IntegrityAlg::Aes => Ok(aes::eia2_mac(key, params, message, bits)),
        IntegrityAlg::Snow3g => snow3g::eia1_mac(key, params, message, bits),
        IntegrityAlg::Zuc => Ok(zuc::eia3_mac(key, params, message, bits)),
    }
}

/// Checks a received MAC in constant time. For algorithm 0 this returns `true` whatever `received` is (B.0 / D.1: the receiver does
/// not check the MAC; replay protection must be off). The caller decides whether algorithm 0 is acceptable in the context.
pub fn verify_mac(
    alg: IntegrityAlg,
    key: &Key128,
    params: &Params,
    message: &[u8],
    bits: usize,
    received: &[u8; 4],
) -> Result<bool, Error> {
    let expected = mac(alg, key, params, message, bits)?;
    Ok(alg == IntegrityAlg::Null || bool::from(expected.ct_eq(received)))
}
