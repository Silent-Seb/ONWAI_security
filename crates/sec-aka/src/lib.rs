//! Authentication and key agreement building blocks shared by 4G and 5G (TS 33.102 with the example algorithm sets of
//! TS 35.20x and TS 35.23x).
//!
//! * [`milenage`] and [`tuak`]: the two example algorithm sets, both implementing [`AkaAlgorithm`].
//! * [`autn`]: AUTN and AUTS layouts, the AMF separation bit.
//! * [`sqn`]: sequence-number generation (AuC) and freshness checking (USIM), TS 33.102 Annex C.
//! * [`auc`] and [`usim`]: the home-network side (authentication vectors, re-synchronisation) and the USIM side
//!   (AUTN verification, response, AUTS).
//!
//! 4G and 5G use the same functions; the key derivations that follow (KASME, KAUSF, …) are in `sec-eps` and `sec-5gs`.
#![forbid(unsafe_code)]

use sec_core::{Key128, Rand, hex};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub mod auc;
pub mod autn;
pub mod keccak;
pub mod milenage;
pub mod sqn;
pub mod tuak;
pub mod usim;

/// 48-bit sequence number SQN, most significant octet first (TS 33.102 §6.3.2).
pub type Sqn = [u8; 6];
/// 16-bit authentication management field AMF.
pub type Amf = [u8; 2];

/// The authentication response RES / XRES, 4 to 16 octets (TS 33.102 §6.3.7). `Debug` prints nothing of the value.
#[derive(Clone)]
pub struct Res(Zeroizing<Vec<u8>>);

impl Res {
    /// Wraps 4 to 16 octets.
    pub fn new(bytes: &[u8]) -> Result<Self, sec_core::Error> {
        if !(4..=16).contains(&bytes.len()) {
            return Err(sec_core::Error::Length {
                what: "RES (4..=16)",
                expected: 8,
                got: bytes.len(),
            });
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    /// The octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Lower-case hex (tools and tests).
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// Constant-time comparison; different lengths are different.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl PartialEq for Res {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}
impl Eq for Res {}

impl core::fmt::Debug for Res {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Res({} octets, ****)", self.0.len())
    }
}

/// The output of f2, f3, f4 and f5, which share their inputs and are computed together. `Debug` prints nothing of the values.
pub struct F2345 {
    /// f2: the response RES.
    pub res: Res,
    /// f3: the 128-bit confidentiality key CK.
    pub ck: Key128,
    /// f4: the 128-bit integrity key IK.
    pub ik: Key128,
    /// f5: the 48-bit anonymity key AK.
    pub ak: [u8; 6],
}

impl core::fmt::Debug for F2345 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("F2345(****)")
    }
}

/// An AKA algorithm set (the seven functions f1, f1*, f2, f3, f4, f5, f5*) with the parameter sizes of TS 33.102 §6.3.7:
/// 64-bit MACs, 128-bit CK and IK, 48-bit AK, RES of 4 to 16 octets.
pub trait AkaAlgorithm {
    /// f1: MAC-A over SQN ‖ RAND ‖ AMF.
    fn f1(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8];
    /// f1*: MAC-S over SQNMS ‖ RAND ‖ AMF, used in AUTS.
    fn f1_star(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8];
    /// f2, f3, f4 and f5.
    fn f2345(&self, rand: &Rand) -> F2345;
    /// f5*: the anonymity key of the re-synchronisation procedure.
    fn f5_star(&self, rand: &Rand) -> [u8; 6];
}

impl<T: AkaAlgorithm + ?Sized> AkaAlgorithm for Box<T> {
    fn f1(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8] {
        (**self).f1(rand, sqn, amf)
    }
    fn f1_star(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> [u8; 8] {
        (**self).f1_star(rand, sqn, amf)
    }
    fn f2345(&self, rand: &Rand) -> F2345 {
        (**self).f2345(rand)
    }
    fn f5_star(&self, rand: &Rand) -> [u8; 6] {
        (**self).f5_star(rand)
    }
}
