//! PLMN identity (MCC and MNC) and the 3-octet SN id used in the 4G KDFs.

use crate::{error::Error, hex};

/// A PLMN: 3-digit MCC and 2- or 3-digit MNC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Plmn {
    mcc: [u8; 3],
    mnc: [u8; 3],
    mnc_len: u8,
}

/// The SN id of TS 33.401 Annex A.2 (Figure A.2-1), also the PLMN coding of TS 24.501 §9.11.3.4:
///
/// ```text
/// octet 1:  MCC digit 2 | MCC digit 1        (high nibble | low nibble)
/// octet 2:  MNC digit 3 | MCC digit 3        (MNC digit 3 = 0xF for a 2-digit MNC)
/// octet 3:  MNC digit 2 | MNC digit 1
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnId(pub [u8; 3]);

fn digits<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N], Error> {
    if s.len() != N || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidPlmn(what));
    }
    let b = s.as_bytes();
    Ok(core::array::from_fn(|i| b[i] - b'0'))
}

impl Plmn {
    /// From the MCC (3 digits) and MNC (2 or 3 digits) as text.
    pub fn new(mcc: &str, mnc: &str) -> Result<Self, Error> {
        let mcc = digits::<3>(mcc, "MCC must be 3 decimal digits")?;
        let mnc_len = mnc.len();
        let mnc = match mnc_len {
            2 => {
                let d = digits::<2>(mnc, "MNC must be 2 or 3 decimal digits")?;
                [d[0], d[1], 0]
            }
            _ => digits::<3>(mnc, "MNC must be 2 or 3 decimal digits")?,
        };
        Ok(Self {
            mcc,
            mnc,
            mnc_len: if mnc_len == 2 { 2 } else { 3 },
        })
    }

    /// From the 5- or 6-digit text `MCCMNC`, e.g. `00101` or `310410`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !(5..=6).contains(&text.len()) || !text.is_char_boundary(3) {
            return Err(Error::InvalidPlmn("expected 5 or 6 digits (MCC then MNC)"));
        }
        Self::new(&text[..3], &text[3..])
    }

    /// Decodes a SN id; a 2-digit MNC has the filler nibble 0xF as digit 3.
    pub fn from_sn_id(id: SnId) -> Result<Self, Error> {
        let [o1, o2, o3] = id.0;
        let d = |n: u8| {
            if n <= 9 {
                Ok(n)
            } else {
                Err(Error::InvalidPlmn("non-decimal digit in SN id"))
            }
        };
        let mcc = [d(o1 & 15)?, d(o1 >> 4)?, d(o2 & 15)?];
        let mnc3 = o2 >> 4;
        let mnc = [
            d(o3 & 15)?,
            d(o3 >> 4)?,
            if mnc3 == 0xF { 0 } else { d(mnc3)? },
        ];
        Ok(Self {
            mcc,
            mnc,
            mnc_len: if mnc3 == 0xF { 2 } else { 3 },
        })
    }

    /// The MCC as text.
    pub fn mcc(&self) -> String {
        self.mcc.iter().map(|d| char::from(b'0' + d)).collect()
    }

    /// The MNC as text, 2 or 3 digits as configured.
    pub fn mnc(&self) -> String {
        self.mnc[..usize::from(self.mnc_len)]
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect()
    }

    /// The MNC left-padded with a zero to 3 digits, as TS 24.501 §9.12.1 requires in the serving network name.
    pub fn mnc_padded(&self) -> String {
        format!("{:0>3}", self.mnc())
    }

    /// The 3-octet SN id (TS 33.401 A.2, Figure A.2-1).
    pub fn sn_id(&self) -> SnId {
        let [m1, m2, m3] = self.mcc;
        let [n1, n2, n3] = self.mnc;
        let n3 = if self.mnc_len == 2 { 0xF } else { n3 };
        SnId([m2 << 4 | m1, n3 << 4 | m3, n2 << 4 | n1])
    }
}

impl core::fmt::Display for Plmn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}{}", self.mcc(), self.mnc())
    }
}

impl SnId {
    /// Parses 3 octets of hex text.
    pub fn from_hex(text: &str) -> Result<Self, Error> {
        hex::decode_array::<3>(text, "SN id").map(SnId)
    }

    /// Lower-case hex.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_digit_mnc_uses_the_filler_nibble() {
        // 001/01 is the usual test PLMN: 00 f1 10.
        assert_eq!(Plmn::parse("00101").unwrap().sn_id().to_hex(), "00f110");
        // 234/15: MCC digits 2,3,4 MNC digits 1,5 -> 32 f4 51
        assert_eq!(Plmn::new("234", "15").unwrap().sn_id().to_hex(), "32f451");
    }

    #[test]
    fn three_digit_mnc() {
        // 310/410: octet1 = MCC2|MCC1 = 1|3, octet2 = MNC3|MCC3 = 0|0, octet3 = MNC2|MNC1 = 1|4
        assert_eq!(Plmn::parse("310410").unwrap().sn_id().to_hex(), "130014");
        // 001/001: a 3-digit MNC that starts with zeros is not a 2-digit MNC (MNC digit 3 = 1 here).
        assert_eq!(Plmn::new("001", "001").unwrap().sn_id().to_hex(), "001100");
        assert_eq!(Plmn::new("001", "010").unwrap().sn_id().to_hex(), "000110");
    }

    #[test]
    fn round_trip_and_text() {
        for t in ["00101", "310410", "234015", "46000"] {
            let p = Plmn::parse(t).unwrap();
            assert_eq!(Plmn::from_sn_id(p.sn_id()).unwrap(), p);
            assert_eq!(p.to_string(), t);
        }
        assert_eq!(Plmn::new("234", "15").unwrap().mnc_padded(), "015");
        assert_eq!(Plmn::new("234", "015").unwrap().mnc_padded(), "015");
        assert_ne!(
            Plmn::new("234", "15").unwrap(),
            Plmn::new("234", "015").unwrap()
        );
    }

    #[test]
    fn rejects_malformed() {
        for (mcc, mnc) in [
            ("12", "01"),
            ("1234", "01"),
            ("001", "1"),
            ("001", "1234"),
            ("00a", "01"),
            ("001", "0a"),
        ] {
            assert!(Plmn::new(mcc, mnc).is_err(), "{mcc}/{mnc}");
        }
        assert!(Plmn::parse("0010").is_err());
        assert!(Plmn::parse("0010123").is_err());
        assert!(Plmn::from_sn_id(SnId([0xAA, 0xF1, 0x10])).is_err());
    }
}
