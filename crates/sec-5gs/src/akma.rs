//! AKMA: Authentication and Key Management for Applications (TS 33.535).
//!
//! The keys hang below KAUSF, which primary authentication produced:
//!
//! ```text
//! KAUSF ──A.2 (FC 0x80, P0 "AKMA", P1 SUPI)──► KAKMA ──A.4 (FC 0x82, P0 AF_ID)──► KAF   (per application function)
//!   └─────A.3 (FC 0x81, P0 "A-TID", P1 SUPI)──► A-TID ──► A-KID = (RID, A-TID, home network identifier)
//! ```
//!
//! * `SUPI` is the same text as P0 of the KAMF derivation (TS 33.501 A.7.0): [`Supi::p0`].
//! * `AF_ID = FQDN of the AF ‖ Ua* security protocol identifier` (the five octets of TS 33.220 Annex H, [`UaProtocol`]).
//! * The AUSF and the UE derive KAKMA and the A-KID from KAUSF ([`derive_anchor`]); the AUSF registers them at the AAnF ([`Aanf::register`]),
//!   which derives KAF for an AF on request ([`Aanf::application_key`]); the UE derives the same KAF ([`kaf`]).
//! * A new primary authentication replaces KAKMA and the A-KID (the AAnF drops the old ones for that SUPI, 6.1 NOTE 1a).
//! * The A-KID is carried as the CBOR array `[RID: tstr, A-TID: bstr, HPLMN-ID: tstr]` of Annex D.3.5 ([`AKid::to_cbor`]).
//!
//! **verify / not covered**: TS 33.535 states no truncation for any of the three derivations, so all three are the whole 256-bit KDF output (the A-TID
//! as 32 octets); the textual NAI form of the A-KID (`username@realm`, 6.1) is not defined in the local specifications (the encoding is TS 29.535 /
//! TS 23.003) and is not implemented, nor are the KAF lifetime, the NEF path, roaming checks or the Ua* protocols themselves (TLS PSK, OSCORE, DTLS).

use std::collections::HashMap;

use sec_core::{KdfInput, public_bytes, secret_newtype};

use crate::{Error, keys::Kausf, supi::Supi};

/// FC of the KAKMA derivation (A.2).
pub const FC_KAKMA: u8 = 0x80;
/// FC of the A-TID derivation (A.3).
pub const FC_A_TID: u8 = 0x81;
/// FC of the KAF derivation (A.4).
pub const FC_KAF: u8 = 0x82;

secret_newtype!(
    Kakma,
    32,
    "KAKMA: the AKMA anchor key, held by the AUSF (until delivery to the AAnF), the AAnF and the UE (TS 33.535 A.2)."
);
secret_newtype!(
    Kaf,
    32,
    "KAF: the AKMA application key for one application function (TS 33.535 A.4)."
);
public_bytes!(
    ATid,
    32,
    "A-TID: the AKMA temporary UE identifier (TS 33.535 A.3); it travels in the clear inside the A-KID."
);

/// The Ua* security protocol identifier: five octets, the first naming the organisation (TS 33.220 Annex H).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UaProtocol(pub [u8; 5]);

impl UaProtocol {
    /// `0x00 0x00 0x00 0x00 0x00`: the default for protocols not specified otherwise.
    pub const DEFAULT: Self = Self([0; 5]);
    /// `0x01 0x00 0x00 0x00 0x07`: shared-key TLS 1.3 (TS 33.222 5.4.0.2).
    pub const TLS13_SHARED_KEY: Self = Self([1, 0, 0, 0, 7]);
    /// `0x01 0x00 0x00 0x00 0x08`: OSCORE.
    pub const OSCORE: Self = Self([1, 0, 0, 0, 8]);
    /// `0x01 0x00 0x00 0x00 0x09`: DTLS.
    pub const DTLS: Self = Self([1, 0, 0, 0, 9]);

    /// `0x01 0x00 0x01 yy zz`: shared-key TLS 1.2 with the CipherSuite code `yy zz` of the IANA registry (TS 33.222 5.3 / 5.4.0.1).
    pub const fn tls12(cipher_suite: [u8; 2]) -> Self {
        Self([1, 0, 1, cipher_suite[0], cipher_suite[1]])
    }

    /// `0x01 0x00 0x02 yy zz`: shared-key UE authentication with certificate-based AF authentication inside a TLS tunnel (TS 33.222 Annex D).
    pub const fn tls12_form_auth(cipher_suite: [u8; 2]) -> Self {
        Self([1, 0, 2, cipher_suite[0], cipher_suite[1]])
    }

    /// From a name (`default`, `tls13`, `oscore`, `dtls`, `tls12:C02B`, `tls12-form:C02B`) or ten hex digits.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let t = text.trim().to_ascii_lowercase();
        let suite = |h: &str| -> Result<[u8; 2], Error> {
            sec_core::hex::decode_array::<2>(h, "CipherSuite code").map_err(Error::from)
        };
        Ok(match t.as_str() {
            "default" => Self::DEFAULT,
            "tls13" => Self::TLS13_SHARED_KEY,
            "oscore" => Self::OSCORE,
            "dtls" => Self::DTLS,
            _ => {
                if let Some(h) = t.strip_prefix("tls12-form:") {
                    Self::tls12_form_auth(suite(h)?)
                } else if let Some(h) = t.strip_prefix("tls12:") {
                    Self::tls12(suite(h)?)
                } else {
                    Self(
                        sec_core::hex::decode_array::<5>(&t, "Ua* security protocol identifier")
                            .map_err(Error::from)?,
                    )
                }
            }
        })
    }
}

/// `AF_ID = FQDN ‖ Ua* security protocol identifier` (A.4). The FQDN is used as given (its octets); case is the caller's business.
pub fn af_id(fqdn: &str, ua: UaProtocol) -> Vec<u8> {
    let mut v = fqdn.as_bytes().to_vec();
    v.extend_from_slice(&ua.0);
    v
}

/// A.2 input: `FC = 0x80, P0 = "AKMA", P1 = SUPI`.
pub fn kakma_input(supi: &Supi) -> KdfInput {
    KdfInput::new(FC_KAKMA, vec![b"AKMA".to_vec(), supi.p0().to_vec()])
}

/// A.2: KAKMA from KAUSF and the SUPI (the whole 256-bit output).
pub fn kakma(kausf: &Kausf, supi: &Supi) -> Kakma {
    Kakma::new(*kakma_input(supi).derive_fixed(kausf.expose()).expose())
}

/// A.3 input: `FC = 0x81, P0 = "A-TID", P1 = SUPI`.
pub fn a_tid_input(supi: &Supi) -> KdfInput {
    KdfInput::new(FC_A_TID, vec![b"A-TID".to_vec(), supi.p0().to_vec()])
}

/// A.3: the A-TID from KAUSF and the SUPI.
pub fn a_tid(kausf: &Kausf, supi: &Supi) -> ATid {
    ATid(*a_tid_input(supi).derive_fixed(kausf.expose()).expose())
}

/// A.4 input: `FC = 0x82, P0 = AF_ID`.
pub fn kaf_input(af_id: &[u8]) -> KdfInput {
    KdfInput::new(FC_KAF, vec![af_id.to_vec()])
}

/// A.4: KAF from KAKMA and the AF_ID.
pub fn kaf(kakma: &Kakma, af_id: &[u8]) -> Kaf {
    Kaf::new(*kaf_input(af_id).derive_fixed(kakma.expose()).expose())
}

// ---------------------------------------------------------------- A-KID

/// The AKMA key identifier: the RID of the UE (from the UDM), the A-TID and the home network identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AKid {
    /// The routing identifier RID.
    pub rid: String,
    /// The A-TID derived from KAUSF.
    pub a_tid: ATid,
    /// The home network identifier as text (its format is not defined in the local specifications: **verify**).
    pub hplmn_id: String,
}

fn put_head(out: &mut Vec<u8>, major: u8, n: usize) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xFF => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..=0xFFFF => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
}

impl AKid {
    /// The CBOR encoding of Annex D.3.5, `[RID: tstr, A-TID: bstr, HPLMN-ID: tstr]` (RFC 8949: definite-length array, shortest length heads).
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut v = vec![0x83];
        put_head(&mut v, 3, self.rid.len());
        v.extend_from_slice(self.rid.as_bytes());
        put_head(&mut v, 2, self.a_tid.0.len());
        v.extend_from_slice(&self.a_tid.0);
        put_head(&mut v, 3, self.hplmn_id.len());
        v.extend_from_slice(self.hplmn_id.as_bytes());
        v
    }

    /// Parses the CBOR encoding: a definite-length array of three items (text, 32 octets, text) and nothing after it.
    pub fn from_cbor(b: &[u8]) -> Result<Self, Error> {
        fn head(b: &[u8], pos: &mut usize, major: u8) -> Result<usize, Error> {
            let bad = Error::Malformed("A-KID is not the CBOR array [tstr, bstr, tstr]");
            let first = *b
                .get(*pos)
                .ok_or(Error::Malformed("A-KID CBOR is truncated"))?;
            if first >> 5 != major {
                return Err(bad);
            }
            *pos += 1;
            let take = |pos: &mut usize, n: usize| -> Result<usize, Error> {
                let s = b
                    .get(*pos..*pos + n)
                    .ok_or(Error::Malformed("A-KID CBOR is truncated"))?;
                *pos += n;
                Ok(s.iter().fold(0usize, |a, &x| a << 8 | usize::from(x)))
            };
            match first & 31 {
                n @ 0..=23 => Ok(usize::from(n)),
                24 => take(pos, 1),
                25 => take(pos, 2),
                26 => take(pos, 4),
                _ => Err(bad),
            }
        }
        fn item<'a>(b: &'a [u8], pos: &mut usize, major: u8) -> Result<&'a [u8], Error> {
            let n = head(b, pos, major)?;
            let end = pos
                .checked_add(n)
                .filter(|&e| e <= b.len())
                .ok_or(Error::Malformed("A-KID CBOR is truncated"))?;
            let s = &b[*pos..end];
            *pos = end;
            Ok(s)
        }
        let mut pos = 0;
        if head(b, &mut pos, 4)? != 3 {
            return Err(Error::Malformed("the A-KID array has three items"));
        }
        let text = |s: &[u8]| {
            String::from_utf8(s.to_vec()).map_err(|_| Error::Malformed("A-KID text is not UTF-8"))
        };
        let rid = text(item(b, &mut pos, 3)?)?;
        let a_tid: [u8; 32] = item(b, &mut pos, 2)?
            .try_into()
            .map_err(|_| Error::Malformed("the A-TID is 32 octets"))?;
        let hplmn_id = text(item(b, &mut pos, 3)?)?;
        if pos != b.len() {
            return Err(Error::Malformed("octets after the A-KID array"));
        }
        Ok(Self {
            rid,
            a_tid: ATid(a_tid),
            hplmn_id,
        })
    }
}

// ---------------------------------------------------------------- roles

/// What the AUSF and the UE derive from KAUSF after a successful primary authentication (6.1).
#[derive(Debug, Clone)]
pub struct AnchorKeyMaterial {
    /// The anchor key.
    pub kakma: Kakma,
    /// The key identifier.
    pub a_kid: AKid,
}

/// KAKMA and the A-KID from KAUSF, the SUPI, the RID the UDM gave the AUSF and the home network identifier. AUSF and UE call the same function.
pub fn derive_anchor(kausf: &Kausf, supi: &Supi, rid: &str, hplmn_id: &str) -> AnchorKeyMaterial {
    AnchorKeyMaterial {
        kakma: kakma(kausf, supi),
        a_kid: AKid {
            rid: rid.to_owned(),
            a_tid: a_tid(kausf, supi),
            hplmn_id: hplmn_id.to_owned(),
        },
    }
}

/// The AKMA anchor function: stores the latest KAKMA and A-KID per SUPI (the AUSF's Naanf_AKMA_AnchorKey_Register) and derives KAF for an AF.
#[derive(Debug, Default)]
pub struct Aanf {
    by_kid: HashMap<Vec<u8>, (String, Kakma)>,
    kid_of: HashMap<String, Vec<u8>>,
}

impl Aanf {
    /// An empty AAnF.
    pub fn new() -> Self {
        Self::default()
    }

    /// Naanf_AKMA_AnchorKey_Register: stores the A-KID and KAKMA of a SUPI; the old ones of that SUPI are deleted (6.1 NOTE 1a).
    pub fn register(&mut self, supi: &Supi, material: &AnchorKeyMaterial) {
        let key = material.a_kid.to_cbor();
        if let Some(old) = self.kid_of.insert(supi.p0_text().to_owned(), key.clone()) {
            self.by_kid.remove(&old);
        }
        self.by_kid
            .insert(key, (supi.p0_text().to_owned(), material.kakma.clone()));
    }

    /// Naanf_AKMA_ApplicationKey_Get: KAF for the AF named by `af_id` and the SUPI it belongs to; `None` if no KAKMA is held for the A-KID
    /// (6.2.1 step 2: the AAnF answers with an error).
    pub fn application_key(&self, a_kid: &AKid, af_id: &[u8]) -> Option<(Kaf, &str)> {
        let (supi, kakma_) = self.by_kid.get(&a_kid.to_cbor())?;
        Some((kaf(kakma_, af_id), supi))
    }

    /// Naanf_AKMA_Context_Remove: deletes the context of a SUPI (6.6).
    pub fn remove(&mut self, supi: &Supi) -> bool {
        match self.kid_of.remove(supi.p0_text()) {
            Some(k) => self.by_kid.remove(&k).is_some(),
            None => false,
        }
    }

    /// Number of stored contexts.
    pub fn len(&self) -> usize {
        self.by_kid.len()
    }

    /// Whether no context is stored.
    pub fn is_empty(&self) -> bool {
        self.by_kid.is_empty()
    }
}
