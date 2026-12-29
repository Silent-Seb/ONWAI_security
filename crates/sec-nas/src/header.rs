//! The security protected NAS message layouts.
//!
//! **5GS** (TS 24.501 9.1.1, figure 9.1.1.2): `EPD (1) ‖ security header type (4 bits) + spare (4 bits) ‖ MAC (4) ‖ SN (1) ‖ plain 5GS NAS
//! message`. EPD is `0x7E` (5GMM). A message whose security header type is 0 is a plain message.
//!
//! **EPS** (TS 24.301 9.1, 9.3.1): `security header type (high nibble) + protocol discriminator 0x7 (low nibble) ‖ MAC (4) ‖ SN (1) ‖ plain
//! message`. Two header types are EPS only: 5 (partially ciphered, only for the CONTROL PLANE SERVICE REQUEST) and 11 (EMM TRANSPORT,
//! where a data container takes the place of the plain message, 8.2.35). The SERVICE REQUEST (security header type 12, and 13 to 15
//! which are read as 12) has the short form `0xC7 ‖ KSI (3 bits) + SN (5 bits) ‖ short MAC (2)`.

use crate::Error;

/// EPD of 5GS mobility management messages (TS 24.007, **verify**).
pub const EPD_5GMM: u8 = 0x7E;
/// EPD of 5GS session management messages (TS 24.007, **verify**).
pub const EPD_5GSM: u8 = 0x2E;
/// Protocol discriminator of EPS mobility management messages (TS 24.007, **verify**).
pub const PD_EMM: u8 = 0x07;
/// EPS security header type of the SERVICE REQUEST (TS 24.301 9.3.1).
pub const EPS_SERVICE_REQUEST_TYPE: u8 = 12;

/// The 4G or 5G variant of NAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// EPS NAS (TS 24.301).
    Eps,
    /// 5GS NAS (TS 24.501).
    Nr,
}

/// The security header type of a security protected message (TS 24.501 Table 9.3.1, TS 24.301 Table 9.3.1). Values 1 to 4 are common
/// to both generations, 5 and 11 exist in EPS only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderType {
    /// 1: integrity protected.
    IntegrityProtected,
    /// 2: integrity protected and ciphered.
    IntegrityProtectedAndCiphered,
    /// 3: integrity protected with a new security context (only the SECURITY MODE COMMAND).
    IntegrityProtectedNewContext,
    /// 4: integrity protected and ciphered with a new security context (only the SECURITY MODE COMPLETE).
    IntegrityProtectedAndCipheredNewContext,
    /// 5, EPS only: integrity protected and partially ciphered (only the CONTROL PLANE SERVICE REQUEST; TS 24.301 4.4.5).
    IntegrityProtectedAndPartiallyCiphered,
    /// 11, EPS only: the EMM TRANSPORT message, integrity protected, its data container ciphered (TS 24.301 4.4.5, 8.2.35).
    EmmTransport,
}

impl HeaderType {
    /// The 4-bit value.
    pub fn value(self) -> u8 {
        match self {
            Self::IntegrityProtected => 1,
            Self::IntegrityProtectedAndCiphered => 2,
            Self::IntegrityProtectedNewContext => 3,
            Self::IntegrityProtectedAndCipheredNewContext => 4,
            Self::IntegrityProtectedAndPartiallyCiphered => 5,
            Self::EmmTransport => 11,
        }
    }

    /// From the 4-bit value; 0 (plain) and the reserved values are not protected types.
    pub fn from_value(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::IntegrityProtected),
            2 => Some(Self::IntegrityProtectedAndCiphered),
            3 => Some(Self::IntegrityProtectedNewContext),
            4 => Some(Self::IntegrityProtectedAndCipheredNewContext),
            5 => Some(Self::IntegrityProtectedAndPartiallyCiphered),
            11 => Some(Self::EmmTransport),
            _ => None,
        }
    }

    /// Whether the header type exists in this generation.
    pub fn defined_in(self, generation: Generation) -> bool {
        generation == Generation::Eps
            || !matches!(
                self,
                Self::IntegrityProtectedAndPartiallyCiphered | Self::EmmTransport
            )
    }

    /// Whether the whole body is ciphered.
    pub fn ciphered(self) -> bool {
        matches!(
            self,
            Self::IntegrityProtectedAndCiphered
                | Self::IntegrityProtectedAndCipheredNewContext
                | Self::EmmTransport
        )
    }

    /// Whether the ciphering key is needed: the body is ciphered, or a part of it may be.
    pub fn uses_cipher(self) -> bool {
        self.ciphered() || self == Self::IntegrityProtectedAndPartiallyCiphered
    }

    /// A description for the tool.
    pub fn describe(self) -> &'static str {
        match self {
            Self::IntegrityProtected => "integrity protected",
            Self::IntegrityProtectedAndCiphered => "integrity protected and ciphered",
            Self::IntegrityProtectedNewContext => "integrity protected with new security context",
            Self::IntegrityProtectedAndCipheredNewContext => {
                "integrity protected and ciphered with new security context"
            }
            Self::IntegrityProtectedAndPartiallyCiphered => {
                "integrity protected and partially ciphered"
            }
            Self::EmmTransport => "EMM TRANSPORT, integrity protected and ciphered",
        }
    }
}

/// A security protected message split into its parts (no key needed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedView<'a> {
    /// The security header type.
    pub header_type: HeaderType,
    /// The 32-bit MAC as sent.
    pub mac: [u8; 4],
    /// The sequence number (the 8 LSB of the NAS COUNT).
    pub sqn: u8,
    /// The message after the sequence number: the plain message, or its ciphertext.
    pub body: &'a [u8],
}

impl ProtectedView<'_> {
    /// The octets the MAC covers: the sequence number and the body (octets 7 to n of 5GS, TS 24.501 4.4.3.3).
    pub fn signed(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + self.body.len());
        v.push(self.sqn);
        v.extend_from_slice(self.body);
        v
    }
}

/// The EPS SERVICE REQUEST short form (TS 24.301 8.2.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpsServiceRequest {
    /// The 3-bit KSI.
    pub ksi: u8,
    /// The 5 low bits of the sequence number.
    pub sqn_low: u8,
    /// The short MAC: the 16 least significant bits of the 32-bit NAS-MAC (TS 33.401 8.1.2).
    pub short_mac: [u8; 2],
}

/// What a message turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// A plain NAS message (security header type 0, or another protocol discriminator without a security header).
    Plain(&'a [u8]),
    /// A security protected message.
    Protected(ProtectedView<'a>),
    /// The EPS SERVICE REQUEST in its short form.
    EpsServiceRequest(EpsServiceRequest),
}

/// Parses the outer layer of a NAS message.
pub fn parse(generation: Generation, b: &[u8]) -> Result<Parsed<'_>, Error> {
    match generation {
        Generation::Nr => {
            if b.len() < 2 {
                return Err(Error::TooShort("a 5GS NAS message has at least 2 octets"));
            }
            let sht = b[1] & 0x0F;
            if b[0] != EPD_5GMM || sht == 0 {
                // 5GSM messages and unprotected 5GMM messages carry no security header
                return Ok(Parsed::Plain(b));
            }
            let t = HeaderType::from_value(sht)
                .filter(|t| t.defined_in(Generation::Nr))
                .ok_or(Error::Malformed("reserved security header type"))?;
            if b.len() < 7 {
                return Err(Error::TooShort(
                    "a security protected 5GS NAS message has at least 7 octets",
                ));
            }
            Ok(Parsed::Protected(ProtectedView {
                header_type: t,
                mac: [b[2], b[3], b[4], b[5]],
                sqn: b[6],
                body: &b[7..],
            }))
        }
        Generation::Eps => {
            let Some(&first) = b.first() else {
                return Err(Error::TooShort("empty EPS NAS message"));
            };
            if first & 0x0F != PD_EMM {
                return Ok(Parsed::Plain(b)); // ESM and other protocols
            }
            let sht = first >> 4;
            if sht == 0 {
                return Ok(Parsed::Plain(b));
            }
            // 13 to 15 are read as 12 (TS 24.301 Table 9.3.1)
            if sht >= EPS_SERVICE_REQUEST_TYPE {
                if b.len() < 4 {
                    return Err(Error::TooShort("an EPS SERVICE REQUEST has 4 octets"));
                }
                return Ok(Parsed::EpsServiceRequest(EpsServiceRequest {
                    ksi: b[1] >> 5,
                    sqn_low: b[1] & 0x1F,
                    short_mac: [b[2], b[3]],
                }));
            }
            let t = HeaderType::from_value(sht)
                .ok_or(Error::Malformed("reserved security header type"))?;
            if b.len() < 6 {
                return Err(Error::TooShort(
                    "a security protected EPS NAS message has at least 6 octets",
                ));
            }
            Ok(Parsed::Protected(ProtectedView {
                header_type: t,
                mac: [b[1], b[2], b[3], b[4]],
                sqn: b[5],
                body: &b[6..],
            }))
        }
    }
}

/// The octets in front of the body of a protected message (everything up to and including the sequence number).
pub(crate) fn build(
    generation: Generation,
    t: HeaderType,
    mac: [u8; 4],
    sqn: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(7 + body.len());
    match generation {
        Generation::Nr => {
            v.push(EPD_5GMM);
            v.push(t.value());
        }
        Generation::Eps => v.push(t.value() << 4 | PD_EMM),
    }
    v.extend_from_slice(&mac);
    v.push(sqn);
    v.extend_from_slice(body);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_gs_layout() {
        let m = [0x7E, 0x02, 1, 2, 3, 4, 9, 0x7E, 0x00, 0x5E];
        let Parsed::Protected(p) = parse(Generation::Nr, &m).unwrap() else {
            panic!()
        };
        assert_eq!(p.header_type, HeaderType::IntegrityProtectedAndCiphered);
        assert_eq!((p.mac, p.sqn, p.body), ([1, 2, 3, 4], 9, &m[7..]));
        assert_eq!(p.signed(), [9, 0x7E, 0x00, 0x5E]);
        assert!(matches!(
            parse(Generation::Nr, &[0x7E, 0x00, 0x41]).unwrap(),
            Parsed::Plain(_)
        ));
        assert!(matches!(
            parse(Generation::Nr, &[0x2E, 0x01, 0x01, 0xC1]).unwrap(),
            Parsed::Plain(_)
        ));
        assert!(parse(Generation::Nr, &[0x7E, 0x05, 0, 0, 0, 0, 0]).is_err());
        assert!(parse(Generation::Nr, &[0x7E, 0x01, 0, 0, 0]).is_err());
        assert!(parse(Generation::Nr, &[0x7E]).is_err());
    }

    #[test]
    fn eps_layout() {
        let m = [0x17, 1, 2, 3, 4, 9, 0x07, 0x41];
        let Parsed::Protected(p) = parse(Generation::Eps, &m).unwrap() else {
            panic!()
        };
        assert_eq!(p.header_type, HeaderType::IntegrityProtected);
        assert_eq!((p.mac, p.sqn, p.body), ([1, 2, 3, 4], 9, &m[6..]));
        assert!(matches!(
            parse(Generation::Eps, &[0x07, 0x41]).unwrap(),
            Parsed::Plain(_)
        ));
        assert!(
            matches!(
                parse(Generation::Eps, &[0x52, 0xC1]).unwrap(),
                Parsed::Plain(_)
            ),
            "ESM"
        );
        let Parsed::EpsServiceRequest(s) =
            parse(Generation::Eps, &[0xC7, 0x65, 0xAB, 0xCD]).unwrap()
        else {
            panic!()
        };
        assert_eq!((s.ksi, s.sqn_low, s.short_mac), (3, 5, [0xAB, 0xCD]));
        for (first, want) in [
            (0x57, HeaderType::IntegrityProtectedAndPartiallyCiphered),
            (0xB7, HeaderType::EmmTransport),
        ] {
            let message = [first, 1, 2, 3, 4, 9];
            let Parsed::Protected(p) = parse(Generation::Eps, &message).unwrap() else {
                panic!()
            };
            assert_eq!(p.header_type, want);
        }
        for first in [0x67, 0xA7] {
            assert!(parse(Generation::Eps, &[first, 0, 0, 0, 0, 0]).is_err());
        }
        for first in [0xD7, 0xE7, 0xF7] {
            assert!(matches!(
                parse(Generation::Eps, &[first, 0x65, 0xAB, 0xCD]).unwrap(),
                Parsed::EpsServiceRequest(_)
            ));
        }
        for sht in [5, 11] {
            assert!(parse(Generation::Nr, &[0x7E, sht, 0, 0, 0, 0, 0]).is_err());
        }
        assert!(parse(Generation::Eps, &[0xC7, 0, 0]).is_err());
    }

    #[test]
    fn header_types() {
        for v in [1, 2, 3, 4, 5, 11] {
            assert_eq!(HeaderType::from_value(v).unwrap().value(), v);
        }
        for v in [0, 6, 10, 12, 16] {
            assert!(HeaderType::from_value(v).is_none(), "{v}");
        }
        assert!(
            HeaderType::from_value(2).unwrap().ciphered()
                && !HeaderType::from_value(3).unwrap().ciphered()
        );
    }
}
