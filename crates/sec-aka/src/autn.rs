//! The layouts of AUTN and AUTS and the AMF separation bit (TS 33.102 §6.3.2, §6.3.3, Annex H).
//!
//! ```text
//! AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC-A          6 + 2 + 8 octets
//! AUTS = (SQNMS ⊕ AK*) ‖ MAC-S             6 + 8 octets,  MAC-S = f1*(SQNMS, RAND, AMF = 0x0000)
//! ```
//!
//! AMF bit 0 is the most significant bit of its first octet: the *separation bit*. It is 1 for authentication vectors that may only
//! be used for EPS and 5G (TS 33.401, TS 33.402, TS 33.501); bits 1-7 are reserved and set to 0, bits 8-15 are proprietary (TS 33.102 Annex H).

use sec_core::{Autn, hex};

use crate::{Amf, Sqn};

/// The fields of an AUTN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutnParts {
    /// `SQN ⊕ AK` (the sequence number concealed by the anonymity key; equal to SQN when AK = 0).
    pub sqn_xor_ak: [u8; 6],
    /// The authentication management field.
    pub amf: Amf,
    /// MAC-A, the output of f1.
    pub mac: [u8; 8],
}

/// `AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC-A`.
pub fn build_autn(sqn: &Sqn, ak: &[u8; 6], amf: &Amf, mac: &[u8; 8]) -> Autn {
    let mut a = [0u8; 16];
    a[..6].copy_from_slice(&xor6(sqn, ak));
    a[6..8].copy_from_slice(amf);
    a[8..].copy_from_slice(mac);
    Autn(a)
}

/// Splits an AUTN into its three fields.
pub fn parse_autn(autn: &Autn) -> AutnParts {
    let a = autn.as_bytes();
    AutnParts {
        sqn_xor_ak: a[..6].try_into().expect("6 octets"),
        amf: a[6..8].try_into().expect("2 octets"),
        mac: a[8..].try_into().expect("8 octets"),
    }
}

/// `a ⊕ b` for 48-bit values (conceals SQN with AK, and removes AK again).
pub fn xor6(a: &[u8; 6], b: &[u8; 6]) -> [u8; 6] {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// The AMF separation bit (bit 0, the most significant bit of the first octet).
pub fn separation_bit(amf: &Amf) -> bool {
    amf[0] & 0x80 != 0
}

/// The AMF with the separation bit set or cleared.
pub fn with_separation_bit(amf: &Amf, set: bool) -> Amf {
    [if set { amf[0] | 0x80 } else { amf[0] & 0x7F }, amf[1]]
}

/// The re-synchronisation token AUTS = `Conc(SQNMS) ‖ MAC-S` (14 octets).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Auts(pub [u8; 14]);

impl Auts {
    /// Builds AUTS from the concealed SQNMS and MAC-S.
    pub fn new(conc_sqn_ms: &[u8; 6], mac_s: &[u8; 8]) -> Self {
        let mut a = [0u8; 14];
        a[..6].copy_from_slice(conc_sqn_ms);
        a[6..].copy_from_slice(mac_s);
        Self(a)
    }

    /// `Conc(SQNMS) = SQNMS ⊕ f5*(RAND)`.
    pub fn conc_sqn_ms(&self) -> [u8; 6] {
        self.0[..6].try_into().expect("6 octets")
    }

    /// MAC-S.
    pub fn mac_s(&self) -> [u8; 8] {
        self.0[6..].try_into().expect("8 octets")
    }

    /// Parses 14 octets of hex.
    pub fn from_hex(text: &str) -> Result<Self, sec_core::Error> {
        hex::decode_array::<14>(text, "AUTS").map(Self)
    }

    /// Lower-case hex.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl core::fmt::Debug for Auts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Auts({})", self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autn_layout() {
        let sqn = [1, 2, 3, 4, 5, 6];
        let ak = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let autn = build_autn(
            &sqn,
            &ak,
            &[0x80, 0x01],
            &[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7],
        );
        assert_eq!(
            autn.to_hex(),
            "11223344556680 01a0a1a2a3a4a5a6a7".replace(' ', "")
        );
        let p = parse_autn(&autn);
        assert_eq!(xor6(&p.sqn_xor_ak, &ak), sqn);
        assert_eq!(p.amf, [0x80, 0x01]);
        assert_eq!(p.mac, [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]);
    }

    #[test]
    fn amf_separation_bit_is_the_msb_of_the_first_octet() {
        assert!(separation_bit(&[0x80, 0x00]));
        assert!(!separation_bit(&[0x7F, 0xFF]));
        assert_eq!(with_separation_bit(&[0x00, 0x12], true), [0x80, 0x12]);
        assert_eq!(with_separation_bit(&[0xFF, 0x12], false), [0x7F, 0x12]);
    }

    #[test]
    fn auts_layout() {
        let a = Auts::new(&[1; 6], &[2; 8]);
        assert_eq!(a.to_hex(), "010101010101".to_string() + "0202020202020202");
        assert_eq!((a.conc_sqn_ms(), a.mac_s()), ([1; 6], [2; 8]));
        assert_eq!(Auts::from_hex(&a.to_hex()).unwrap(), a);
        assert!(Auts::from_hex("00").is_err());
    }
}
