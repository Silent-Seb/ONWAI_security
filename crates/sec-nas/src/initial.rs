//! Protection of the initial 5GS NAS messages with the NAS message container (TS 24.501 4.4.6, IE 9.11.3.33).
//!
//! A UE that has a valid 5G NAS security context and has to send non-cleartext IEs in a REGISTRATION REQUEST, DEREGISTRATION REQUEST or
//! SERVICE REQUEST puts the **entire** message in the NAS message container IE, ciphers the value part of that IE and sends the cleartext
//! IEs plus the container, integrity protected (header type 1). [`wrap`] does that: it keeps the cleartext IEs of the message (the lists of
//! 4.4.6) in order and appends IEI `0x71`, a 2-octet length and the ciphered full message. The AMF reverses it with [`open`], which finds the
//! container, deciphers it and returns the message that "triggered the procedure".
//!
//! Ciphering of the container value: the NAS ciphering algorithm with the key stream as long as the contents, KNASenc, the NAS COUNT of the
//! message that carries the container (the outer, integrity protected one), BEARER of the NAS connection and DIRECTION 0 (uplink).
//! Everything here is uplink.
//!
//! The IE tables of the three messages (TS 24.501 8.2.6, 8.2.12, 8.2.16) are walked to find where each IE starts, so an IEI that is not in
//! the table of Rel-20 is an error rather than a guess: its class (cleartext or not) and its format are unknown.
//!
//! Not covered: the case without a valid security context (the REGISTRATION REQUEST then travels, unciphered, in the NAS message container
//! of the SECURITY MODE COMPLETE, which itself is ciphered), and the CONTROL PLANE SERVICE REQUEST with its CIoT small data container.

use sec_ciphers::Direction;

use crate::{
    Error,
    count::NasCount,
    header::Generation,
    protect::{Connection, Keys, cipher_container},
};

/// The IEI of the NAS message container (TS 24.501 9.11.3.33): a type 6 IE, `IEI ‖ length (2 octets) ‖ contents`.
pub const NAS_MESSAGE_CONTAINER_IEI: u8 = 0x71;

/// The 5GMM EPD.
const EPD_5GMM: u8 = 0x7E;

/// The initial messages that can carry a NAS message container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// REGISTRATION REQUEST (type `0x41`, TS 24.501 8.2.6).
    RegistrationRequest,
    /// DEREGISTRATION REQUEST, UE originating (type `0x45`, 8.2.12).
    DeregistrationRequest,
    /// SERVICE REQUEST (type `0x4C`, 8.2.16).
    ServiceRequest,
}

impl Kind {
    /// The message type octet.
    pub fn message_type(self) -> u8 {
        match self {
            Self::RegistrationRequest => 0x41,
            Self::DeregistrationRequest => 0x45,
            Self::ServiceRequest => 0x4C,
        }
    }

    /// The kind of a plain 5GMM message, if it is one of the three.
    pub fn of(plain: &[u8]) -> Option<Self> {
        if plain.len() < 3 || plain[0] != EPD_5GMM {
            return None;
        }
        match plain[2] {
            0x41 => Some(Self::RegistrationRequest),
            0x45 => Some(Self::DeregistrationRequest),
            0x4C => Some(Self::ServiceRequest),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Fmt {
    /// Type 1, the IEI is the high nibble and the value the low nibble of one octet.
    Tv1,
    /// Type 3 with a fixed total length (IEI included).
    Tv(usize),
    /// Type 4: IEI, 1 octet length, value.
    Tlv,
    /// Type 6: IEI, 2 octets length, value.
    TlvE,
}

/// `(IEI, format, cleartext)`. For `Tv1` the IEI is the high nibble.
type Entry = (u8, Fmt, bool);

/// TS 24.501 Table 8.2.6.1.1 with the cleartext IEs of 4.4.6: 5GS mobile identity, 5GS registration type and ngKSI (mandatory part),
/// UE security capability, Additional GUTI, UE status, EPS NAS message container, NID and UE determined PLMN with disaster condition.
const REGISTRATION_REQUEST: &[Entry] = &[
    (0xC, Fmt::Tv1, false),    // non-current native NAS key set identifier
    (0x10, Fmt::Tlv, false),   // 5GMM capability
    (0x2E, Fmt::Tlv, true),    // UE security capability
    (0x2F, Fmt::Tlv, false),   // requested NSSAI
    (0x52, Fmt::Tv(7), false), // last visited registered TAI
    (0x17, Fmt::Tlv, false),   // S1 UE network capability
    (0x40, Fmt::Tlv, false),   // uplink data status
    (0x50, Fmt::Tlv, false),   // PDU session status
    (0xB, Fmt::Tv1, false),    // MICO indication
    (0x2B, Fmt::Tlv, true),    // UE status
    (0x77, Fmt::TlvE, true),   // additional GUTI
    (0x25, Fmt::Tlv, false),   // allowed PDU session status
    (0x18, Fmt::Tlv, false),   // UE's usage setting
    (0x51, Fmt::Tlv, false),   // requested DRX parameters
    (0x70, Fmt::TlvE, true),   // EPS NAS message container
    (0x74, Fmt::TlvE, false),  // LADN indication
    (0x8, Fmt::Tv1, false),    // payload container type
    (0x7B, Fmt::TlvE, false),  // payload container
    (0x9, Fmt::Tv1, false),    // network slicing indication
    (0x53, Fmt::Tlv, false),   // 5GS update type
    (0x41, Fmt::Tlv, false),   // mobile station classmark 2
    (0x42, Fmt::Tlv, false),   // supported codecs
    (0x71, Fmt::TlvE, false),  // NAS message container
    (0x60, Fmt::Tlv, false),   // EPS bearer context status
    (0x6E, Fmt::Tlv, false),   // requested extended DRX parameters
    (0x6A, Fmt::Tlv, false),   // T3324 value
    (0x67, Fmt::Tlv, false),   // UE radio capability ID
    (0x35, Fmt::Tlv, false),   // requested mapped NSSAI
    (0x48, Fmt::Tlv, false),   // additional information requested
    (0x1A, Fmt::Tlv, false),   // requested WUS assistance information
    (0xA, Fmt::Tv1, false),    // N5GC indication
    (0x30, Fmt::Tlv, false),   // requested NB-N1 mode DRX parameters
    (0x29, Fmt::Tlv, false),   // UE request type
    (0x28, Fmt::Tlv, false),   // paging restriction
    (0x72, Fmt::TlvE, false),  // service-level-AA container
    (0x32, Fmt::Tlv, true),    // NID
    (0x16, Fmt::Tlv, true),    // UE determined PLMN with disaster condition
    (0x2A, Fmt::Tlv, false),   // requested PEIPS assistance information
    (0x3B, Fmt::Tlv, false),   // requested T3512 value
    (0x3C, Fmt::Tlv, false),   // unavailability information
    (0x3F, Fmt::Tlv, false),   // non-3GPP path switching information
    (0x56, Fmt::Tlv, false),   // AUN3 indication
    (0x64, Fmt::Tlv, false),   // requested LP-WUSPS assistance information
];

/// TS 24.501 Table 8.2.12.1.1: no optional cleartext IE.
const DEREGISTRATION_REQUEST: &[Entry] = &[
    (0x3C, Fmt::Tlv, false),  // unavailability information
    (0x71, Fmt::TlvE, false), // NAS message container
];

/// TS 24.501 Table 8.2.16.1.1: no optional cleartext IE.
const SERVICE_REQUEST: &[Entry] = &[
    (0x40, Fmt::Tlv, false),  // uplink data status
    (0x50, Fmt::Tlv, false),  // PDU session status
    (0x25, Fmt::Tlv, false),  // allowed PDU session status
    (0x71, Fmt::TlvE, false), // NAS message container
    (0x29, Fmt::Tlv, false),  // UE request type
    (0x28, Fmt::Tlv, false),  // paging restriction
];

fn table(kind: Kind) -> &'static [Entry] {
    match kind {
        Kind::RegistrationRequest => REGISTRATION_REQUEST,
        Kind::DeregistrationRequest => DEREGISTRATION_REQUEST,
        Kind::ServiceRequest => SERVICE_REQUEST,
    }
}

/// One optional IE of an initial message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ie<'a> {
    /// The IEI (the high nibble, in the low 4 bits, for a type 1 IE).
    pub iei: u8,
    /// The IE as it appears in the message, IEI and length included.
    pub bytes: &'a [u8],
    /// The value part (for a type 1 IE the low nibble, as one octet).
    pub value: &'a [u8],
    /// Whether 4.4.6 lists the IE as cleartext.
    pub cleartext: bool,
}

/// An initial message split into its mandatory part and its optional IEs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout<'a> {
    /// Which message it is.
    pub kind: Kind,
    /// EPD, security header type, message type and the mandatory IEs (the last one is the 5GS mobile identity, a type 6 IE).
    pub head: &'a [u8],
    /// The optional IEs in message order.
    pub ies: Vec<Ie<'a>>,
}

impl Layout<'_> {
    /// The NAS message container IE, if the message carries one.
    pub fn container(&self) -> Option<&Ie<'_>> {
        self.ies.iter().find(|i| i.iei == NAS_MESSAGE_CONTAINER_IEI)
    }

    /// Whether every optional IE is cleartext, so the UE needs no container (4.4.6 b.3).
    pub fn all_cleartext(&self) -> bool {
        self.ies.iter().all(|i| i.cleartext)
    }
}

/// Walks a plain REGISTRATION REQUEST, DEREGISTRATION REQUEST or SERVICE REQUEST.
///
/// # Errors
/// [`Error::Malformed`] when the message is not one of the three, an IE does not fit in the message, or an IEI is not in the message's
/// table; [`Error::TooShort`] when the mandatory part is cut.
pub fn layout(plain: &[u8]) -> Result<Layout<'_>, Error> {
    let kind = Kind::of(plain).ok_or(Error::Malformed("not an initial 5GMM message"))?;
    // EPD, security header type, message type, then the half-octet pair (registration type / ngKSI, de-registration type / ngKSI or
    // ngKSI / service type) and the 5GS mobile identity (LV-E, 2-octet length).
    let id_at = 4;
    if plain.len() < id_at + 2 {
        return Err(Error::TooShort("initial message mandatory part"));
    }
    let id_len = usize::from(u16::from_be_bytes([plain[id_at], plain[id_at + 1]]));
    let head_len = id_at + 2 + id_len;
    if plain.len() < head_len {
        return Err(Error::TooShort("5GS mobile identity"));
    }
    let (head, mut rest) = plain.split_at(head_len);
    let mut ies = Vec::new();
    while let Some(&first) = rest.first() {
        let entry = table(kind)
            .iter()
            .find(|(iei, fmt, _)| match fmt {
                Fmt::Tv1 => first >> 4 == *iei,
                _ => first == *iei,
            })
            .ok_or(Error::Malformed("IEI not defined for this message"))?;
        let (iei, fmt, cleartext) = *entry;
        let (total, value_at) = match fmt {
            Fmt::Tv1 => (1, 0),
            Fmt::Tv(n) => (n, 1),
            Fmt::Tlv => {
                let l = *rest.get(1).ok_or(Error::TooShort("IE length"))?;
                (2 + usize::from(l), 2)
            }
            Fmt::TlvE => {
                if rest.len() < 3 {
                    return Err(Error::TooShort("IE length"));
                }
                (3 + usize::from(u16::from_be_bytes([rest[1], rest[2]])), 3)
            }
        };
        if rest.len() < total {
            return Err(Error::Malformed("IE longer than the message"));
        }
        let (bytes, tail) = rest.split_at(total);
        let value = match fmt {
            Fmt::Tv1 => &bytes[..1],
            _ => &bytes[value_at..],
        };
        ies.push(Ie {
            iei,
            bytes,
            value,
            cleartext,
        });
        rest = tail;
    }
    Ok(Layout { kind, head, ies })
}

/// The message the UE sends in the clear: the mandatory part and the cleartext IEs of `plain`, in order, without any NAS message
/// container (4.4.6).
///
/// # Errors
/// As [`layout`].
pub fn cleartext_part(plain: &[u8]) -> Result<Vec<u8>, Error> {
    let l = layout(plain)?;
    let mut out = l.head.to_vec();
    for ie in l.ies.iter().filter(|i| i.cleartext) {
        out.extend_from_slice(ie.bytes);
    }
    Ok(out)
}

/// Prepares the plain message of an initial NAS message for integrity protection (header type 1) with the NAS COUNT `count`.
///
/// If `full` has non-cleartext IEs, the result is its cleartext part followed by a NAS message container IE whose value is `full`
/// ciphered with KNASenc and `count` (4.4.6 b.1). If every IE is cleartext the message is returned unchanged, with no container
/// (4.4.6 b.3). Pass the result to [`crate::protect::protect`] with the same `count`.
///
/// # Errors
/// As [`layout`]; [`Error::InvalidParameter`] if `full` already holds a NAS message container or is longer than the 65535 octets a
/// container can carry.
pub fn wrap(
    keys: &Keys,
    connection: Connection,
    count: NasCount,
    full: &[u8],
) -> Result<Vec<u8>, Error> {
    let l = layout(full)?;
    if l.container().is_some() {
        return Err(Error::InvalidParameter(
            "the message already has a NAS message container",
        ));
    }
    if l.all_cleartext() {
        return Ok(full.to_vec());
    }
    let len = u16::try_from(full.len())
        .map_err(|_| Error::InvalidParameter("message too long for a NAS message container"))?;
    let mut contents = full.to_vec();
    cipher_container(
        Generation::Nr,
        keys,
        connection,
        Direction::Uplink,
        count,
        &mut contents,
    )?;
    let mut out = cleartext_part(full)?;
    out.push(NAS_MESSAGE_CONTAINER_IEI);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&contents);
    Ok(out)
}

/// What [`open`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The message has no NAS message container: it is the initial message as it stands.
    NoContainer,
    /// The deciphered contents of the container: the message that triggered the procedure.
    Message(Vec<u8>),
}

/// The AMF side: finds the NAS message container of an integrity protected initial message (the plain message that [`crate::protect::
/// unprotect`] returned, with its `count`), deciphers its value and checks that it holds an initial message of the same type.
///
/// # Errors
/// As [`layout`]; [`Error::Malformed`] if the container does not decipher to a REGISTRATION REQUEST, DEREGISTRATION REQUEST or SERVICE
/// REQUEST of the same type as the outer message, or holds a container itself.
pub fn open(
    keys: &Keys,
    connection: Connection,
    count: NasCount,
    outer: &[u8],
) -> Result<Opened, Error> {
    let l = layout(outer)?;
    let Some(c) = l.container() else {
        return Ok(Opened::NoContainer);
    };
    let mut inner = c.value.to_vec();
    cipher_container(
        Generation::Nr,
        keys,
        connection,
        Direction::Uplink,
        count,
        &mut inner,
    )?;
    let il = layout(&inner)
        .map_err(|_| Error::Malformed("NAS message container does not hold an initial message"))?;
    if il.kind != l.kind {
        return Err(Error::Malformed(
            "NAS message container holds a different message type",
        ));
    }
    if il.container().is_some() {
        return Err(Error::Malformed("nested NAS message container"));
    }
    Ok(Opened::Message(inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_ciphers::{CipherAlg, IntegrityAlg};
    use sec_core::Key128;

    fn keys(enc: CipherAlg) -> Keys {
        Keys {
            int_key: Key128::new([0x11; 16]),
            enc_key: Key128::new([
                0xd3, 0xc5, 0xd5, 0x92, 0x32, 0x7f, 0xb1, 0x1c, 0x40, 0x35, 0xc6, 0x68, 0x0a, 0xf8,
                0xc6, 0xd1,
            ]),
            int_alg: IntegrityAlg::Aes,
            enc_alg: enc,
        }
    }

    /// REGISTRATION REQUEST: type 1 / ngKSI 0 octet, SUCI-less 5G-GUTI-like identity of 11 octets, then IEs in table order:
    /// 5GMM capability (10, non-cleartext), UE security capability (2E, cleartext), requested NSSAI (2F, non-cleartext),
    /// last visited TAI (52, TV 7), MICO (B-, type 1), UE status (2B, cleartext).
    pub(super) fn registration_request() -> Vec<u8> {
        let mut m = vec![0x7E, 0x00, 0x41, 0x79, 0x00, 0x0B];
        m.extend_from_slice(&[
            0xF2, 0x02, 0xF8, 0x39, 0xCA, 0xFE, 0x00, 0x01, 0xA2, 0xB3, 0xC4,
        ]); // 11 octets
        m.extend_from_slice(&[0x10, 0x01, 0x07]); // 5GMM capability
        m.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0]); // UE security capability
        m.extend_from_slice(&[0x2F, 0x05, 0x04, 0x01, 0x01, 0x00, 0x01]); // requested NSSAI
        m.extend_from_slice(&[0x52, 0x02, 0xF8, 0x39, 0x00, 0x00, 0x01]); // last visited registered TAI
        m.push(0xB1); // MICO indication, value 1
        m.extend_from_slice(&[0x2B, 0x01, 0x01]); // UE status
        m
    }

    #[test]
    fn layout_finds_every_ie() {
        let m = registration_request();
        let l = layout(&m).unwrap();
        assert_eq!(l.kind, Kind::RegistrationRequest);
        assert_eq!(l.head.len(), 6 + 11);
        let got: Vec<(u8, bool, usize)> = l
            .ies
            .iter()
            .map(|i| (i.iei, i.cleartext, i.bytes.len()))
            .collect();
        assert_eq!(
            got,
            vec![
                (0x10, false, 3),
                (0x2E, true, 4),
                (0x2F, false, 7),
                (0x52, false, 7),
                (0xB, false, 1),
                (0x2B, true, 3)
            ]
        );
        assert_eq!(l.ies[4].value, [0xB1]);
        assert!(!l.all_cleartext());
        assert!(l.container().is_none());
    }

    #[test]
    fn cleartext_part_keeps_only_the_listed_ies_in_order() {
        let m = registration_request();
        let c = cleartext_part(&m).unwrap();
        let mut want = m[..17].to_vec();
        want.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0, 0x2B, 0x01, 0x01]);
        assert_eq!(c, want);
        // what is left is itself a message with only cleartext IEs
        assert!(layout(&c).unwrap().all_cleartext());
    }

    #[test]
    fn wrap_and_open_round_trip_for_every_algorithm() {
        let full = registration_request();
        for alg in [
            CipherAlg::Null,
            CipherAlg::Aes,
            CipherAlg::Snow3g,
            CipherAlg::Zuc,
        ] {
            let k = keys(alg);
            let count = NasCount {
                overflow: 0,
                sqn: 9,
            };
            let outer = wrap(&k, Connection::ThreeGpp, count, &full).unwrap();
            let l = layout(&outer).unwrap();
            let c = l.container().expect("container");
            assert_eq!(outer[outer.len() - c.bytes.len()..], *c.bytes);
            assert_eq!(c.bytes[..3], [0x71, 0x00, full.len() as u8]);
            // the cleartext IEs are still readable and the others are gone
            let ids: Vec<u8> = l.ies.iter().map(|i| i.iei).collect();
            assert_eq!(ids, vec![0x2E, 0x2B, 0x71]);
            let back = open(&k, Connection::ThreeGpp, count, &outer).unwrap();
            assert_eq!(back, Opened::Message(full.clone()));
            if alg != CipherAlg::Null {
                assert_ne!(c.value, full.as_slice());
                // another COUNT or another connection gives other contents
                let other = open(
                    &k,
                    Connection::ThreeGpp,
                    NasCount {
                        overflow: 0,
                        sqn: 10,
                    },
                    &outer,
                );
                assert!(other.is_err() || other != Ok(Opened::Message(full.clone())));
                let other = open(&k, Connection::NonThreeGpp, count, &outer);
                assert!(other.is_err() || other != Ok(Opened::Message(full.clone())));
            }
        }
    }

    /// The container value for NEA2 (AES-128 CTR; counter block `COUNT ‖ BEARER ‖ DIR ‖ 0^26 ‖ 0^64`) computed outside this crate
    /// ([`KAT_NEA2`]): key d3c5d592327fb11c4035c6680af8c6d1, COUNT 00000009, BEARER 1, DIRECTION 0, a 12-octet DEREGISTRATION REQUEST.
    #[test]
    fn container_value_known_answer_nea2() {
        let k = keys(CipherAlg::Aes);
        let full = {
            // a DEREGISTRATION REQUEST with an unavailability information IE (non-cleartext): 7E 00 45 | 01 | LV-E identity
            let mut m = vec![0x7E, 0x00, 0x45, 0x01, 0x00, 0x03, 0xAA, 0xBB, 0xCC];
            m.extend_from_slice(&[0x3C, 0x01, 0x07]);
            m
        };
        let outer = wrap(
            &k,
            Connection::ThreeGpp,
            NasCount {
                overflow: 0,
                sqn: 9,
            },
            &full,
        )
        .unwrap();
        let mut want = vec![0x7E, 0x00, 0x45, 0x01, 0x00, 0x03, 0xAA, 0xBB, 0xCC];
        want.extend_from_slice(&[0x71, 0x00, 0x0C]);
        want.extend_from_slice(&hex_decode(KAT_NEA2));
        assert_eq!(outer, want);
    }

    /// `python3 -I` with `cryptography`: `Cipher(AES(key), CTR(bytes.fromhex("00000009" "08000000") + bytes(8))).encryptor().update(full)`;
    /// BEARER 1 in the top 5 bits of octet 5 (0x08), DIRECTION 0.
    const KAT_NEA2: &str = "4d7698deaa6d0c7bd74983fc";

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn all_cleartext_message_gets_no_container() {
        // SERVICE REQUEST without optional IEs
        let m = vec![
            0x7E, 0x00, 0x4C, 0x01, 0x00, 0x07, 0xF4, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89,
        ];
        let k = keys(CipherAlg::Aes);
        let count = NasCount::default();
        assert_eq!(wrap(&k, Connection::ThreeGpp, count, &m).unwrap(), m);
        assert_eq!(
            open(&k, Connection::ThreeGpp, count, &m).unwrap(),
            Opened::NoContainer
        );
    }

    #[test]
    fn rejects_what_it_cannot_place() {
        let k = keys(CipherAlg::Aes);
        let c = NasCount::default();
        let m = registration_request();
        // not an initial message
        assert!(layout(&[0x7E, 0x00, 0x5E, 0x00]).is_err());
        assert!(layout(&[0x2E, 0x01, 0x41]).is_err());
        // cut mandatory part, cut IE, unknown IEI
        assert!(layout(&m[..5]).is_err());
        assert!(layout(&m[..m.len() - 2]).is_err());
        let mut unknown = m.clone();
        unknown.extend_from_slice(&[0x01, 0x00]);
        assert!(layout(&unknown).is_err());
        // wrapping twice
        let once = wrap(&k, Connection::ThreeGpp, c, &m).unwrap();
        assert!(wrap(&k, Connection::ThreeGpp, c, &once).is_err());
        // a container that deciphers to garbage or to another message type
        let mut bad = once.clone();
        let n = bad.len();
        bad[n - 1] ^= 0x01;
        assert!(
            open(&k, Connection::ThreeGpp, c, &bad).is_ok(),
            "one flipped bit is not detectable here"
        );
        let svc = vec![
            0x7E, 0x00, 0x4C, 0x01, 0x00, 0x03, 0xAA, 0xBB, 0xCC, 0x40, 0x02, 0x00, 0x01,
        ];
        let swapped = {
            let mut o = cleartext_part(&svc).unwrap();
            let mut inner = m.clone();
            cipher_container(
                Generation::Nr,
                &k,
                Connection::ThreeGpp,
                Direction::Uplink,
                c,
                &mut inner,
            )
            .unwrap();
            o.push(0x71);
            o.extend_from_slice(&(inner.len() as u16).to_be_bytes());
            o.extend_from_slice(&inner);
            o
        };
        assert!(matches!(
            open(&k, Connection::ThreeGpp, c, &swapped),
            Err(Error::Malformed(_))
        ));
        // a container too short to be a message
        let mut tiny = cleartext_part(&m).unwrap();
        tiny.extend_from_slice(&[0x71, 0x00, 0x01, 0x00]);
        assert!(open(&k, Connection::ThreeGpp, c, &tiny).is_err());
    }
}
