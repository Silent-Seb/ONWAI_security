//! EAP packets of EAP-AKA and EAP-AKA' (RFC 3748 §4, RFC 4187 §8-10, RFC 5448 §3, RFC 9048 §3).
//!
//! None of these RFCs is in the local specification folder; the rules below were read from rfc-editor.org and are listed in
//! `docs/specs.md`. TS 33.501 Annex F and TS 33.402 only profile them.
//!
//! ```text
//!  0               1               2               3
//! +---------------+---------------+-------------------------------+
//! |     Code      |  Identifier   |            Length             |   EAP header (RFC 3748)
//! +---------------+---------------+-------------------------------+
//! |     Type      |    Subtype    |           Reserved            |   EAP-AKA header (Type 23, or 50 for AKA')
//! +---------------+---------------+-------------------------------+
//! | Attr. type    |    Length     | value ...  (Length in units of 4 octets, type and length included)
//! ```
//!
//! [`Eap::parse`] and [`Eap::encode`] handle the framing. Keyed operations ([`compute_mac`], [`fill_mac`], [`verify_mac`]) work on
//! the **raw octets** as transmitted, because AT_MAC covers "the whole EAP packet" with only the MAC value zeroed: reserved and
//! padding octets are included as they are (RFC 4187 §10.15), so re-encoding a parsed packet could change what was signed.

use sec_aka::autn::Auts;
use sec_core::{
    Autn, Rand,
    kdf::{hmac_sha256, sha256},
};

/// EAP method type of EAP-AKA (RFC 4187).
pub const TYPE_AKA: u8 = 23;
/// EAP method type of EAP-AKA' (RFC 5448 §6: "the EAP Type value 50").
pub const TYPE_AKA_PRIME: u8 = 50;
/// EAP method type of an EAP-Request/Identity or EAP-Response/Identity (RFC 3748 §5.1).
pub const TYPE_IDENTITY: u8 = 1;

/// Subtype values of EAP-AKA / EAP-AKA' messages (RFC 4187 §11).
pub mod subtype {
    /// AKA-Challenge (request: RAND, AUTN, MAC; response: RES, MAC).
    pub const CHALLENGE: u8 = 1;
    /// AKA-Authentication-Reject.
    pub const AUTHENTICATION_REJECT: u8 = 2;
    /// AKA-Synchronization-Failure.
    pub const SYNCHRONIZATION_FAILURE: u8 = 4;
    /// AKA-Identity.
    pub const IDENTITY: u8 = 5;
    /// AKA-Notification.
    pub const NOTIFICATION: u8 = 12;
    /// AKA-Reauthentication.
    pub const REAUTHENTICATION: u8 = 13;
    /// AKA-Client-Error.
    pub const CLIENT_ERROR: u8 = 14;
}

/// Attribute type numbers (RFC 4187 §11, RFC 5448 §3.1-3.2).
pub mod at {
    /// AT_RAND.
    pub const RAND: u8 = 1;
    /// AT_AUTN.
    pub const AUTN: u8 = 2;
    /// AT_RES.
    pub const RES: u8 = 3;
    /// AT_AUTS.
    pub const AUTS: u8 = 4;
    /// AT_PADDING.
    pub const PADDING: u8 = 6;
    /// AT_PERMANENT_ID_REQ.
    pub const PERMANENT_ID_REQ: u8 = 10;
    /// AT_MAC.
    pub const MAC: u8 = 11;
    /// AT_NOTIFICATION.
    pub const NOTIFICATION: u8 = 12;
    /// AT_ANY_ID_REQ.
    pub const ANY_ID_REQ: u8 = 13;
    /// AT_IDENTITY.
    pub const IDENTITY: u8 = 14;
    /// AT_FULLAUTH_ID_REQ.
    pub const FULLAUTH_ID_REQ: u8 = 17;
    /// AT_COUNTER.
    pub const COUNTER: u8 = 19;
    /// AT_COUNTER_TOO_SMALL.
    pub const COUNTER_TOO_SMALL: u8 = 20;
    /// AT_NONCE_S.
    pub const NONCE_S: u8 = 21;
    /// AT_CLIENT_ERROR_CODE.
    pub const CLIENT_ERROR_CODE: u8 = 22;
    /// AT_KDF_INPUT (EAP-AKA' only).
    pub const KDF_INPUT: u8 = 23;
    /// AT_KDF (EAP-AKA' only).
    pub const KDF: u8 = 24;
    /// AT_IV (skippable).
    pub const IV: u8 = 129;
    /// AT_ENCR_DATA (skippable).
    pub const ENCR_DATA: u8 = 130;
    /// AT_NEXT_PSEUDONYM (skippable).
    pub const NEXT_PSEUDONYM: u8 = 132;
    /// AT_NEXT_REAUTH_ID (skippable).
    pub const NEXT_REAUTH_ID: u8 = 133;
    /// AT_CHECKCODE (skippable).
    pub const CHECKCODE: u8 = 134;
    /// AT_RESULT_IND (skippable).
    pub const RESULT_IND: u8 = 135;
    /// AT_BIDDING (skippable; EAP-AKA only, RFC 5448 §4).
    pub const BIDDING: u8 = 136;

    /// The non-skippable attributes (0-127) this crate knows. An unknown one must make the peer answer with a client error.
    pub const KNOWN_NON_SKIPPABLE: [u8; 15] = [
        RAND,
        AUTN,
        RES,
        AUTS,
        PADDING,
        PERMANENT_ID_REQ,
        MAC,
        NOTIFICATION,
        ANY_ID_REQ,
        IDENTITY,
        FULLAUTH_ID_REQ,
        COUNTER,
        COUNTER_TOO_SMALL,
        NONCE_S,
        CLIENT_ERROR_CODE,
    ];
}

/// AT_NOTIFICATION code "General failure" (P bit set: used before the Challenge round succeeded; no AT_MAC), RFC 4187 §11.
pub const NOTIFICATION_GENERAL_FAILURE: u16 = 16384;
/// AT_CLIENT_ERROR_CODE 0, "unable to process packet" (RFC 4187 §10.20).
pub const CLIENT_ERROR_UNABLE_TO_PROCESS: u16 = 0;
/// Length of the MAC field of AT_MAC in EAP-AKA' (HMAC-SHA-256-128, RFC 5448 §3.4.2).
pub const MAC_LEN: usize = 16;

/// Errors of the EAP codec and the AT_MAC helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EapError {
    /// Fewer than 4 octets, or fewer than the EAP Length field announces.
    #[error("EAP packet truncated")]
    Truncated,
    /// The EAP Length field is inconsistent with the packet (below the header size, or Success/Failure with a body).
    #[error("invalid EAP length field")]
    BadLength,
    /// An attribute with Length 0, or one that runs past the end of the packet.
    #[error("malformed attribute (type {0})")]
    BadAttribute(u8),
    /// An attribute that may occur once appears several times.
    #[error("duplicate attribute (type {0})")]
    Duplicate(u8),
    /// A mandatory attribute is missing.
    #[error("missing attribute (type {0})")]
    Missing(u8),
    /// An attribute value of the wrong size or with a forbidden value.
    #[error("invalid value of attribute (type {0})")]
    BadValue(u8),
    /// A non-skippable attribute this implementation does not know (RFC 4187 §8.1).
    #[error("unrecognised non-skippable attribute (type {0})")]
    UnknownNonSkippable(u8),
    /// The packet is too long for the 16-bit EAP Length field, or an attribute exceeds 1020 octets.
    #[error("packet or attribute too long")]
    TooLong,
    /// The packet is not what the state machine expected here.
    #[error("unexpected message: {0}")]
    Unexpected(&'static str),
}

/// EAP Code of a request or a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Code 1.
    Request,
    /// Code 2.
    Response,
}

impl Code {
    fn number(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Response => 2,
        }
    }
}

/// One attribute: its type and its value (the octets after the Type and Length octets). `value.len() + 2` is a multiple of 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// Attribute type (see [`at`]).
    pub ty: u8,
    /// The value field, padding included.
    pub value: Vec<u8>,
}

impl Attribute {
    /// Checks that the encoding is a whole number of 4-octet units and at most 1020 octets (RFC 4187 §8.1).
    pub fn new(ty: u8, value: Vec<u8>) -> Result<Self, EapError> {
        let a = Self { ty, value };
        a.check()?;
        Ok(a)
    }

    /// The rules of [`Attribute::new`] for an attribute built from its public fields.
    fn check(&self) -> Result<(), EapError> {
        let total = self.value.len() + 2;
        if total > 1020 {
            return Err(EapError::TooLong);
        }
        if !total.is_multiple_of(4) {
            return Err(EapError::BadAttribute(self.ty));
        }
        Ok(())
    }

    /// Length in octets of the encoded attribute.
    pub fn encoded_len(&self) -> usize {
        self.value.len() + 2
    }

    /// Appends the attribute. The public fields allow an attribute that [`Attribute::new`] would refuse; its length octet would then be
    /// wrong, so it is not encoded.
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EapError> {
        self.check()?;
        out.push(self.ty);
        out.push(u8::try_from(self.encoded_len() / 4).map_err(|_| EapError::TooLong)?);
        out.extend_from_slice(&self.value);
        Ok(())
    }

    fn padded(ty: u8, prefix: &[u8], data: &[u8]) -> Result<Self, EapError> {
        let mut v = prefix.to_vec();
        v.extend_from_slice(data);
        while !(v.len() + 2).is_multiple_of(4) {
            v.push(0);
        }
        Self::new(ty, v)
    }

    /// AT_RAND: two reserved octets and the 16-octet RAND.
    pub fn rand(rand: &Rand) -> Self {
        Self::padded(at::RAND, &[0, 0], rand.as_bytes()).expect("fixed size")
    }

    /// AT_AUTN: two reserved octets and the 16-octet AUTN.
    pub fn autn(autn: &Autn) -> Self {
        Self::padded(at::AUTN, &[0, 0], autn.as_bytes()).expect("fixed size")
    }

    /// AT_RES: the length of RES in bits, then RES padded with zero bits to a multiple of 4 octets (RFC 4187 §10.8).
    /// RES is 4 to 16 octets.
    pub fn res(res: &[u8]) -> Result<Self, EapError> {
        if !(4..=16).contains(&res.len()) {
            return Err(EapError::BadValue(at::RES));
        }
        Self::padded(at::RES, &((res.len() * 8) as u16).to_be_bytes(), res)
    }

    /// AT_AUTS: the 14-octet AUTS (RFC 4187 §10.9).
    pub fn auts(auts: &Auts) -> Self {
        Self::new(at::AUTS, auts.0.to_vec()).expect("14 + 2 = 16 octets")
    }

    /// AT_MAC with a zero MAC, to be filled by [`fill_mac`].
    pub fn mac_placeholder() -> Self {
        Self::new(at::MAC, vec![0; 2 + MAC_LEN]).expect("fixed size")
    }

    /// AT_KDF with the key derivation function number (RFC 5448 §3.2; 1 is the default function of §3.3).
    pub fn kdf(function: u16) -> Self {
        Self::new(at::KDF, function.to_be_bytes().to_vec()).expect("fixed size")
    }

    /// AT_KDF_INPUT: the actual length in octets, then the network name padded with zeros (RFC 5448 §3.1).
    pub fn kdf_input(network_name: &[u8]) -> Result<Self, EapError> {
        let len = u16::try_from(network_name.len()).map_err(|_| EapError::TooLong)?;
        Self::padded(at::KDF_INPUT, &len.to_be_bytes(), network_name)
    }

    /// AT_IDENTITY: the actual length in octets, then the identity padded with zeros (RFC 4187 §10.5).
    pub fn identity(identity: &[u8]) -> Result<Self, EapError> {
        let len = u16::try_from(identity.len()).map_err(|_| EapError::TooLong)?;
        Self::padded(at::IDENTITY, &len.to_be_bytes(), identity)
    }

    /// AT_NOTIFICATION with a 16-bit code (RFC 4187 §10.19).
    pub fn notification(code: u16) -> Self {
        Self::new(at::NOTIFICATION, code.to_be_bytes().to_vec()).expect("fixed size")
    }

    /// AT_CLIENT_ERROR_CODE (RFC 4187 §10.20).
    pub fn client_error_code(code: u16) -> Self {
        Self::new(at::CLIENT_ERROR_CODE, code.to_be_bytes().to_vec()).expect("fixed size")
    }

    /// AT_RESULT_IND (two reserved octets).
    pub fn result_ind() -> Self {
        Self::new(at::RESULT_IND, vec![0, 0]).expect("fixed size")
    }

    /// AT_CHECKCODE of EAP-AKA' (RFC 5448 §3.4.3): two reserved octets, then the 32-octet checkcode, or nothing when no
    /// AKA-Identity messages were exchanged.
    pub fn checkcode(code: Option<&[u8; 32]>) -> Self {
        Self::new(
            at::CHECKCODE,
            [&[0u8, 0][..], code.map_or(&[][..], |c| &c[..])].concat(),
        )
        .expect("fixed size")
    }
}

/// An EAP-AKA or EAP-AKA' request or response (EAP Code 1 or 2 with Type 23 or 50).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkaPacket {
    /// Request or response.
    pub code: Code,
    /// EAP Identifier.
    pub identifier: u8,
    /// EAP Type: [`TYPE_AKA`] or [`TYPE_AKA_PRIME`].
    pub eap_type: u8,
    /// Subtype, see [`subtype`].
    pub subtype: u8,
    /// The attributes in packet order.
    pub attributes: Vec<Attribute>,
}

/// Any EAP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eap {
    /// EAP-Success (Code 3).
    Success {
        /// EAP Identifier.
        identifier: u8,
    },
    /// EAP-Failure (Code 4).
    Failure {
        /// EAP Identifier.
        identifier: u8,
    },
    /// An EAP-AKA / EAP-AKA' request or response.
    Aka(AkaPacket),
    /// Another request or response, such as EAP-Request/Identity. `data` starts with the Type octet.
    Other {
        /// EAP Code.
        code: u8,
        /// EAP Identifier.
        identifier: u8,
        /// Everything after the 4-octet header.
        data: Vec<u8>,
    },
}

impl Eap {
    /// Parses one EAP packet. Octets after the EAP Length are ignored (lower-layer padding, RFC 3748 §4.1).
    ///
    /// Attribute types are not checked here (see [`AkaPacket::check_known`]); framing, lengths and the attribute walk are.
    pub fn parse(bytes: &[u8]) -> Result<Self, EapError> {
        let raw = frame(bytes)?;
        let (code, identifier) = (raw[0], raw[1]);
        match code {
            3 | 4 => {
                if raw.len() != 4 {
                    return Err(EapError::BadLength);
                }
                Ok(if code == 3 {
                    Self::Success { identifier }
                } else {
                    Self::Failure { identifier }
                })
            }
            1 | 2 if raw.len() >= 5 && matches!(raw[4], TYPE_AKA | TYPE_AKA_PRIME) => {
                if raw.len() < 8 {
                    return Err(EapError::Truncated);
                }
                Ok(Self::Aka(AkaPacket {
                    code: if code == 1 {
                        Code::Request
                    } else {
                        Code::Response
                    },
                    identifier,
                    eap_type: raw[4],
                    subtype: raw[5],
                    attributes: walk(&raw[8..])?
                        .into_iter()
                        .map(|(ty, value)| Attribute { ty, value })
                        .collect(),
                }))
            }
            _ => Ok(Self::Other {
                code,
                identifier,
                data: raw[4..].to_vec(),
            }),
        }
    }

    /// Encodes the packet.
    pub fn encode(&self) -> Result<Vec<u8>, EapError> {
        let (code, identifier, body): (u8, u8, Vec<u8>) = match self {
            Self::Success { identifier } => (3, *identifier, Vec::new()),
            Self::Failure { identifier } => (4, *identifier, Vec::new()),
            Self::Other {
                code,
                identifier,
                data,
            } => (*code, *identifier, data.clone()),
            Self::Aka(p) => {
                let mut b = vec![p.eap_type, p.subtype, 0, 0];
                for a in &p.attributes {
                    a.encode_into(&mut b)?;
                }
                (p.code.number(), p.identifier, b)
            }
        };
        let len = u16::try_from(body.len() + 4).map_err(|_| EapError::TooLong)?;
        let mut out = vec![code, identifier];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// The packet octets up to the EAP Length field.
fn frame(bytes: &[u8]) -> Result<&[u8], EapError> {
    if bytes.len() < 4 {
        return Err(EapError::Truncated);
    }
    let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if len < 4 {
        return Err(EapError::BadLength);
    }
    if len > bytes.len() {
        return Err(EapError::Truncated);
    }
    Ok(&bytes[..len])
}

/// Splits attribute octets into (type, value) pairs.
fn walk(mut rest: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, EapError> {
    let mut out = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 4 || rest[1] == 0 {
            return Err(EapError::BadAttribute(rest[0]));
        }
        let len = usize::from(rest[1]) * 4;
        if len > rest.len() {
            return Err(EapError::BadAttribute(rest[0]));
        }
        out.push((rest[0], rest[2..len].to_vec()));
        rest = &rest[len..];
    }
    Ok(out)
}

impl AkaPacket {
    /// The only attribute of type `ty`; `Ok(None)` if absent, an error if it occurs more than once.
    pub fn get(&self, ty: u8) -> Result<Option<&Attribute>, EapError> {
        let mut it = self.attributes.iter().filter(|a| a.ty == ty);
        let first = it.next();
        if it.next().is_some() {
            return Err(EapError::Duplicate(ty));
        }
        Ok(first)
    }

    /// Like [`get`](Self::get) but a missing attribute is an error.
    pub fn require(&self, ty: u8) -> Result<&Attribute, EapError> {
        self.get(ty)?.ok_or(EapError::Missing(ty))
    }

    /// Rejects an unknown non-skippable attribute (type 0-127), RFC 4187 §8.1. Skippable ones are ignored.
    pub fn check_known(&self) -> Result<(), EapError> {
        match self.attributes.iter().find(|a| {
            a.ty < 128
                && !at::KNOWN_NON_SKIPPABLE.contains(&a.ty)
                && a.ty != at::KDF_INPUT
                && a.ty != at::KDF
        }) {
            Some(a) => Err(EapError::UnknownNonSkippable(a.ty)),
            None => Ok(()),
        }
    }

    /// AT_RAND.
    pub fn rand(&self) -> Result<Rand, EapError> {
        let v = &self.require(at::RAND)?.value;
        let b: [u8; 16] = v
            .get(2..)
            .and_then(|s| s.try_into().ok())
            .ok_or(EapError::BadValue(at::RAND))?;
        Ok(Rand(b))
    }

    /// AT_AUTN.
    pub fn autn(&self) -> Result<Autn, EapError> {
        let v = &self.require(at::AUTN)?.value;
        let b: [u8; 16] = v
            .get(2..)
            .and_then(|s| s.try_into().ok())
            .ok_or(EapError::BadValue(at::AUTN))?;
        Ok(Autn(b))
    }

    /// AT_RES: the RES octets (the bit length must be a multiple of 8 between 32 and 128 and fit the attribute).
    pub fn res(&self) -> Result<Vec<u8>, EapError> {
        let v = &self.require(at::RES)?.value;
        let bits = usize::from(u16::from_be_bytes(
            v.get(..2)
                .and_then(|s| s.try_into().ok())
                .ok_or(EapError::BadValue(at::RES))?,
        ));
        let octets = bits / 8;
        if bits % 8 != 0 || !(4..=16).contains(&octets) || v.len() < 2 + octets {
            return Err(EapError::BadValue(at::RES));
        }
        Ok(v[2..2 + octets].to_vec())
    }

    /// AT_AUTS.
    pub fn auts(&self) -> Result<Auts, EapError> {
        let v = &self.require(at::AUTS)?.value;
        Ok(Auts(
            v.as_slice()
                .try_into()
                .map_err(|_| EapError::BadValue(at::AUTS))?,
        ))
    }

    /// All AT_KDF values in packet order (several are allowed, RFC 5448 §3.2).
    pub fn kdfs(&self) -> Result<Vec<u16>, EapError> {
        self.attributes
            .iter()
            .filter(|a| a.ty == at::KDF)
            .map(|a| {
                <[u8; 2]>::try_from(a.value.as_slice())
                    .map(u16::from_be_bytes)
                    .map_err(|_| EapError::BadValue(at::KDF))
            })
            .collect()
    }

    /// The network name of AT_KDF_INPUT without length and padding (RFC 5448 §3.1), if the attribute is present.
    pub fn kdf_input(&self) -> Result<Option<Vec<u8>>, EapError> {
        self.get(at::KDF_INPUT)?
            .map(|a| counted(&a.value, at::KDF_INPUT))
            .transpose()
    }

    /// The identity of AT_IDENTITY without length and padding, if the attribute is present.
    pub fn identity(&self) -> Result<Option<Vec<u8>>, EapError> {
        self.get(at::IDENTITY)?
            .map(|a| counted(&a.value, at::IDENTITY))
            .transpose()
    }

    /// The code of AT_NOTIFICATION.
    pub fn notification(&self) -> Result<u16, EapError> {
        two_octets(&self.require(at::NOTIFICATION)?.value, at::NOTIFICATION)
    }

    /// The code of AT_CLIENT_ERROR_CODE.
    pub fn client_error_code(&self) -> Result<u16, EapError> {
        two_octets(
            &self.require(at::CLIENT_ERROR_CODE)?.value,
            at::CLIENT_ERROR_CODE,
        )
    }

    /// Encodes the packet (with whatever is in the AT_MAC value: zero for a placeholder, see [`fill_mac`]).
    pub fn encode(&self) -> Result<Vec<u8>, EapError> {
        Eap::Aka(self.clone()).encode()
    }
}

/// A value that starts with a 2-octet actual length followed by data and zero padding.
fn counted(value: &[u8], ty: u8) -> Result<Vec<u8>, EapError> {
    let len = usize::from(u16::from_be_bytes(
        value
            .get(..2)
            .and_then(|s| s.try_into().ok())
            .ok_or(EapError::BadValue(ty))?,
    ));
    value
        .get(2..2 + len)
        .map(<[u8]>::to_vec)
        .ok_or(EapError::BadValue(ty))
}

fn two_octets(value: &[u8], ty: u8) -> Result<u16, EapError> {
    <[u8; 2]>::try_from(value)
        .map(u16::from_be_bytes)
        .map_err(|_| EapError::BadValue(ty))
}

/// Offset of the 16 MAC octets inside an encoded EAP-AKA' packet: the packet must hold exactly one AT_MAC of length 5.
fn mac_offset(raw: &[u8]) -> Result<usize, EapError> {
    if raw.len() < 8 {
        return Err(EapError::Truncated);
    }
    let mut pos = 8;
    let mut found = None;
    while pos < raw.len() {
        if raw.len() - pos < 4 || raw[pos + 1] == 0 {
            return Err(EapError::BadAttribute(raw[pos]));
        }
        let len = usize::from(raw[pos + 1]) * 4;
        if pos + len > raw.len() {
            return Err(EapError::BadAttribute(raw[pos]));
        }
        if raw[pos] == at::MAC {
            if found.is_some() {
                return Err(EapError::Duplicate(at::MAC));
            }
            if len != 4 + MAC_LEN {
                return Err(EapError::BadValue(at::MAC));
            }
            found = Some(pos + 4);
        }
        pos += len;
    }
    found.ok_or(EapError::Missing(at::MAC))
}

/// AT_MAC of EAP-AKA' (RFC 5448 §3.4.2): HMAC-SHA-256 over the whole EAP packet (EAP header to the last attribute, the MAC
/// value zeroed) followed by the message-specific data `extra`, truncated to the first 16 octets. `k_aut` is the 32-octet K_aut.
///
/// `extra` is empty for every message of the full-authentication exchange (RFC 4187 §9.3, §9.4); the fast re-authentication
/// messages, which this crate does not implement, add NONCE_S or the counter.
pub fn compute_mac(raw: &[u8], k_aut: &[u8; 32], extra: &[u8]) -> Result<[u8; MAC_LEN], EapError> {
    let raw = frame(raw)?;
    let at_mac = mac_offset(raw)?;
    let mut data = raw.to_vec();
    data[at_mac..at_mac + MAC_LEN].fill(0);
    data.extend_from_slice(extra);
    let full = hmac_sha256(k_aut, &data);
    Ok(full[..MAC_LEN].try_into().expect("16 of 32 octets"))
}

/// Computes AT_MAC and writes it into `raw` (which must hold an AT_MAC placeholder).
pub fn fill_mac(raw: &mut [u8], k_aut: &[u8; 32], extra: &[u8]) -> Result<(), EapError> {
    let mac = compute_mac(raw, k_aut, extra)?;
    let at_mac = mac_offset(frame(raw)?)?;
    raw[at_mac..at_mac + MAC_LEN].copy_from_slice(&mac);
    Ok(())
}

/// Checks the AT_MAC of a received packet in constant time.
pub fn verify_mac(raw: &[u8], k_aut: &[u8; 32], extra: &[u8]) -> Result<bool, EapError> {
    use subtle::ConstantTimeEq;
    let frame = frame(raw)?;
    let at_mac = mac_offset(frame)?;
    let expected = compute_mac(frame, k_aut, extra)?;
    Ok(bool::from(expected.ct_eq(&frame[at_mac..at_mac + MAC_LEN])))
}

/// The checkcode of AT_CHECKCODE for EAP-AKA' (RFC 5448 §3.4.3, RFC 4187 §10.13): SHA-256 over every EAP-Request/AKA-Identity
/// and EAP-Response/AKA-Identity packet of the exchange, as transmitted, in order, without framing. `None` when there were
/// none (the attribute then carries no checkcode).
pub fn checkcode(identity_packets: &[&[u8]]) -> Option<[u8; 32]> {
    if identity_packets.is_empty() {
        return None;
    }
    Some(sha256(&identity_packets.concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The attribute fields are public, so an attribute that `Attribute::new` refuses can be built by hand; encoding must refuse it
    /// instead of writing a length octet that does not match the value.
    #[test]
    fn hand_built_attributes_are_checked_when_encoding() {
        let packet = |value: Vec<u8>| AkaPacket {
            code: Code::Request,
            identifier: 1,
            eap_type: TYPE_AKA_PRIME,
            subtype: subtype::CHALLENGE,
            attributes: vec![Attribute { ty: 200, value }],
        };
        // fine: 2 + 2 octets
        assert!(packet(vec![0, 0]).encode().is_ok());
        // not a multiple of 4 octets in total
        assert_eq!(
            packet(vec![0; 3]).encode(),
            Err(EapError::BadAttribute(200))
        );
        // 1020 octets in total (255 units) is the largest attribute; one unit more does not fit the length octet
        assert_eq!(packet(vec![0; 1022]).encode(), Err(EapError::TooLong));
        assert_eq!(
            packet(vec![0; 1018]).encode().map(|v| v.len()),
            Ok(4 + 4 + 1020)
        );
        assert_eq!(packet(vec![0; 2000]).encode(), Err(EapError::TooLong));
    }

    fn challenge() -> AkaPacket {
        AkaPacket {
            code: Code::Request,
            identifier: 7,
            eap_type: TYPE_AKA_PRIME,
            subtype: subtype::CHALLENGE,
            attributes: vec![
                Attribute::rand(&Rand([1; 16])),
                Attribute::autn(&Autn([2; 16])),
                Attribute::kdf_input(b"5G:mnc001.mcc001.3gppnetwork.org").unwrap(),
                Attribute::kdf(1),
                Attribute::mac_placeholder(),
            ],
        }
    }

    #[test]
    fn round_trip_and_layout() {
        let p = challenge();
        let raw = p.encode().unwrap();
        // header: code 1, id 7, length, type 50, subtype 1, reserved
        assert_eq!(&raw[..2], &[1, 7]);
        assert_eq!(usize::from(u16::from_be_bytes([raw[2], raw[3]])), raw.len());
        assert_eq!(&raw[4..8], &[50, 1, 0, 0]);
        // AT_RAND: type 1, length 5, reserved 0000, RAND
        assert_eq!(&raw[8..12], &[1, 5, 0, 0]);
        assert_eq!(Eap::parse(&raw).unwrap(), Eap::Aka(p));
    }

    #[test]
    fn kdf_input_padding_and_actual_length() {
        let a = Attribute::kdf_input(b"WLAN").unwrap();
        assert_eq!(a.value, [0, 4, b'W', b'L', b'A', b'N']);
        let a = Attribute::kdf_input(b"HRPD1").unwrap();
        assert_eq!(a.encoded_len() % 4, 0);
        assert_eq!(&a.value[..2], &[0, 5]);
        assert_eq!(&a.value[2..7], b"HRPD1");
        assert_eq!(&a.value[7..], &[0, 0, 0]);
    }

    #[test]
    fn typed_accessors() {
        let p = challenge();
        assert_eq!(p.rand().unwrap(), Rand([1; 16]));
        assert_eq!(p.autn().unwrap(), Autn([2; 16]));
        assert_eq!(p.kdfs().unwrap(), vec![1]);
        assert_eq!(
            p.kdf_input().unwrap().unwrap(),
            b"5G:mnc001.mcc001.3gppnetwork.org"
        );
    }

    #[test]
    fn mac_verifies_and_detects_every_flipped_octet() {
        let key = [9u8; 32];
        let mut raw = challenge().encode().unwrap();
        fill_mac(&mut raw, &key, &[]).unwrap();
        assert!(verify_mac(&raw, &key, &[]).unwrap());
        assert!(!verify_mac(&raw, &[8u8; 32], &[]).unwrap());
        assert!(!verify_mac(&raw, &key, b"x").unwrap());
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            // a flip may also break the framing; that is a rejection too
            assert!(!verify_mac(&bad, &key, &[]).unwrap_or(false), "octet {i}");
        }
    }

    #[test]
    fn mac_ignores_lower_layer_padding() {
        let key = [3u8; 32];
        let mut raw = challenge().encode().unwrap();
        fill_mac(&mut raw, &key, &[]).unwrap();
        raw.extend_from_slice(&[0xAA, 0xBB]);
        assert!(verify_mac(&raw, &key, &[]).unwrap());
    }

    #[test]
    fn mac_covers_reserved_and_padding_octets_as_sent() {
        let key = [5u8; 32];
        let mut p = challenge();
        p.attributes[2] = Attribute::kdf_input(b"abc").unwrap();
        let mut raw = p.encode().unwrap();
        fill_mac(&mut raw, &key, &[]).unwrap();
        // a non-zero padding octet is accepted by the parser but changes the MAC input
        let pad = raw.iter().position(|&b| b == b'c').unwrap() + 1;
        assert_eq!(raw[pad], 0);
        let mut other = raw.clone();
        other[pad] = 0xFF;
        assert!(Eap::parse(&other).is_ok());
        assert!(!verify_mac(&other, &key, &[]).unwrap());
    }

    #[test]
    fn malformed_packets_are_rejected() {
        let raw = challenge().encode().unwrap();
        assert_eq!(Eap::parse(&raw[..3]), Err(EapError::Truncated));
        assert_eq!(Eap::parse(&raw[..raw.len() - 1]), Err(EapError::Truncated));
        let mut bad = raw.clone();
        bad[2] = 0;
        bad[3] = 3;
        assert_eq!(Eap::parse(&bad), Err(EapError::BadLength));
        // attribute with length 0
        let mut bad = raw.clone();
        bad[9] = 0;
        assert_eq!(Eap::parse(&bad), Err(EapError::BadAttribute(1)));
        // attribute running past the end
        let mut bad = raw.clone();
        bad[9] = 200;
        assert!(matches!(Eap::parse(&bad), Err(EapError::BadAttribute(1))));
        // success with a body
        assert_eq!(Eap::parse(&[3, 1, 0, 5, 0]), Err(EapError::BadLength));
        assert_eq!(
            Eap::parse(&[3, 1, 0, 4]).unwrap(),
            Eap::Success { identifier: 1 }
        );
    }

    #[test]
    fn duplicates_missing_and_unknown_attributes() {
        let mut p = challenge();
        p.attributes.push(Attribute::rand(&Rand([3; 16])));
        assert_eq!(p.rand(), Err(EapError::Duplicate(at::RAND)));
        let mut p = challenge();
        p.attributes.retain(|a| a.ty != at::AUTN);
        assert_eq!(p.autn(), Err(EapError::Missing(at::AUTN)));
        let mut p = challenge();
        p.attributes
            .insert(0, Attribute::new(99, vec![0, 0]).unwrap());
        assert_eq!(p.check_known(), Err(EapError::UnknownNonSkippable(99)));
        let mut p = challenge();
        p.attributes
            .insert(0, Attribute::new(200, vec![0, 0]).unwrap());
        assert_eq!(p.check_known(), Ok(()));
    }

    #[test]
    fn at_res_carries_its_bit_length() {
        let a = Attribute::res(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(&a.value[..2], &[0, 64]);
        let p = AkaPacket {
            code: Code::Response,
            identifier: 1,
            eap_type: TYPE_AKA_PRIME,
            subtype: subtype::CHALLENGE,
            attributes: vec![a],
        };
        assert_eq!(p.res().unwrap(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(Attribute::res(&[1, 2, 3]).is_err());
    }

    #[test]
    fn checkcode_is_none_without_identity_round() {
        assert_eq!(checkcode(&[]), None);
        assert_eq!(
            checkcode(&[b"ab", b"c"]),
            Some(sec_core::kdf::sha256(b"abc"))
        );
    }
}
