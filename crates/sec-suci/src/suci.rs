//! The SUCI value and its encodings.
//!
//! TS 33.501 6.12.2 lists the fields: SUPI type, home network identifier, routing indicator, protection scheme identifier,
//! home network public key identifier and scheme output. Three encodings are implemented:
//!
//! | encoding | source | status |
//! |---|---|---|
//! | binary 5GS mobile identity (type of identity "SUCI") | TS 24.501 §9.11.3.4, Figures 9.11.3.4.3 and 9.11.3.4.4 | local |
//! | `suci-0-MCC-MNC-RI-SCHEME-KEYID-OUTPUT` | TS 23.003 / TS 29.503 | **verify**, IMSI only |
//! | NAI `type0.rid678.schid1.hnkey27.ecckey…​.cip…​.mac…​@realm` | TS 23.003 clauses 28.7.3, 28.15.5, 28.16.5 | checked; the null scheme has no `hnkey` field: `type0.rid678.schid0.userid…​@realm` |
//!
//! In the NAI form of an IMSI-based SUCI the realm is `5gc.mncNNN.mccNNN.3gppnetwork.org` (TS 23.003 28.7.3). It
//! carries the MNC padded to three digits, so a 2-digit MNC cannot be told from a 3-digit one that starts with 0; parsing keeps
//! the three digits unless the caller names the MNC length ([`Suci::from_nai_with_mnc_len`]); the IMSI digits in the SUPI depend on
//! it. The binary and SBI forms have no such ambiguity.

use core::fmt;
use core::str::FromStr;

use sec_core::{Plmn, SnId, hex};

use crate::{
    Error,
    ecies::{self, Profile},
    subscriber::{Subscriber, pack_digits, unpack_digits},
};

/// The SUPI type: the format of the concealed identifier.
///
/// The two specifications that code it disagree on GCI and GLI: the SUPI format of the binary identity (TS 24.501 Figure
/// 9.11.3.4.4) has 2 = GCI and 3 = GLI, the SUPI type of the SUCI and its NAI form (TS 23.003 clauses 2.2B, 28.15.5, 28.16.5)
/// has 2 = GLI and 3 = GCI. [`SupiType::value`] is the former, [`SupiType::nai_value`] the latter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupiType {
    /// IMSI, value 0.
    Imsi,
    /// Network specific identifier, value 1.
    Nai,
    /// Global Cable Identifier: 2 in the binary identity, 3 in the NAI.
    Gci,
    /// Global Line Identifier: 3 in the binary identity, 2 in the NAI.
    Gli,
}

impl SupiType {
    /// The SUPI format value of the binary 5GS mobile identity (TS 24.501).
    pub const fn value(self) -> u8 {
        match self {
            Self::Imsi => 0,
            Self::Nai => 1,
            Self::Gci => 2,
            Self::Gli => 3,
        }
    }

    /// The `type` number of the NAI form (TS 23.003).
    pub const fn nai_value(self) -> u8 {
        match self {
            Self::Imsi => 0,
            Self::Nai => 1,
            Self::Gli => 2,
            Self::Gci => 3,
        }
    }

    /// From the `type` number of the NAI form (TS 23.003); values above 3 are spare and an error.
    pub fn from_nai_value(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::Imsi),
            1 => Ok(Self::Nai),
            2 => Ok(Self::Gli),
            3 => Ok(Self::Gci),
            _ => Err(Error::Malformed("unknown SUPI type")),
        }
    }

    /// From the value; values above 3 are an error here (TS 24.501 says a UE interprets them as IMSI: see
    /// [`Suci::from_mobile_identity`]).
    pub fn from_value(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::Imsi),
            1 => Ok(Self::Nai),
            2 => Ok(Self::Gci),
            3 => Ok(Self::Gli),
            _ => Err(Error::Malformed("unknown SUPI type")),
        }
    }
}

/// The protection scheme identifier (TS 33.501 C.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Null scheme, 0x0: the output is the input.
    Null,
    /// ECIES profile A, 0x1.
    ProfileA,
    /// ECIES profile B, 0x2.
    ProfileB,
    /// An operator specific scheme, 0xC-0xF (carried opaquely).
    Proprietary(u8),
}

impl Scheme {
    /// The 4-bit identifier.
    pub const fn id(self) -> u8 {
        match self {
            Self::Null => 0,
            Self::ProfileA => 1,
            Self::ProfileB => 2,
            Self::Proprietary(id) => id,
        }
    }

    /// From the identifier; 0x3-0xB are reserved and refused.
    pub fn from_id(id: u8) -> Result<Self, Error> {
        match id {
            0 => Ok(Self::Null),
            1 => Ok(Self::ProfileA),
            2 => Ok(Self::ProfileB),
            0xC..=0xF => Ok(Self::Proprietary(id)),
            _ => Err(Error::UnsupportedScheme(id)),
        }
    }

    /// The ECIES profile, if this is one.
    pub fn profile(self) -> Option<Profile> {
        match self {
            Self::ProfileA => Some(Profile::A),
            Self::ProfileB => Some(Profile::B),
            _ => None,
        }
    }
}

/// The routing indicator: 1 to 4 decimal digits (TS 24.501 §9.11.3.4). "No routing indicator" is coded as digit 0 and is the
/// [`Default`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingIndicator(String);

impl RoutingIndicator {
    /// Validates 1 to 4 digits.
    pub fn new(digits: &str) -> Result<Self, Error> {
        if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidInput(
                "routing indicator must be 1 to 4 decimal digits",
            ));
        }
        Ok(Self(digits.to_owned()))
    }

    /// The digits.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Octets 8-9 of the 5GS mobile identity: digit 1 in the low nibble of octet 8 … digit 4 in the high nibble of octet 9,
    /// missing digits `F`.
    fn encode(&self) -> [u8; 2] {
        let mut n = [0xFu8; 4];
        for (slot, b) in n.iter_mut().zip(self.0.bytes()) {
            *slot = b - b'0';
        }
        [n[1] << 4 | n[0], n[3] << 4 | n[2]]
    }

    fn decode(o: [u8; 2]) -> Result<Self, Error> {
        let nibbles = [o[0] & 15, o[0] >> 4, o[1] & 15, o[1] >> 4];
        let digits = nibbles.iter().take_while(|&&n| n <= 9).count();
        if digits == 0 || nibbles[digits..].iter().any(|&n| n != 0xF) {
            return Err(Error::Malformed("routing indicator coding"));
        }
        Ok(Self(
            nibbles[..digits]
                .iter()
                .map(|d| char::from(b'0' + d))
                .collect(),
        ))
    }
}

impl Default for RoutingIndicator {
    fn default() -> Self {
        Self("0".into())
    }
}

impl fmt::Display for RoutingIndicator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The home network identifier: the PLMN of an IMSI, or the realm of a NAI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeNetwork {
    /// MCC and MNC.
    Plmn(Plmn),
    /// An IMSI of a stand-alone non-public network: MCC, MNC and the network identifier. Only the NAI form carries the NID (TS 23.003
    /// clauses 28.2, 28.7.3); the binary identity keeps the PLMN alone, and there is no `suci-0-…` text for it.
    Snpn {
        /// MCC and MNC.
        plmn: Plmn,
        /// The NID, 11 hexadecimal digits (TS 23.003 clause 12.7.1), in the case it was given.
        nid: String,
    },
    /// The realm part of a network specific identifier, GCI or GLI.
    Realm(String),
}

/// A subscription concealed identifier. `scheme_output` is the output of the protection scheme as octets:
/// the packed-BCD MSIN (or the username) for the null scheme, `R ‖ ciphertext ‖ tag` for profiles A and B.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suci {
    /// SUPI type.
    pub supi_type: SupiType,
    /// Home network identifier (not concealed).
    pub home_network: HomeNetwork,
    /// Routing indicator (not concealed).
    pub routing_indicator: RoutingIndicator,
    /// Protection scheme.
    pub scheme: Scheme,
    /// Home network public key identifier, 0-254; 0 for the null scheme.
    pub hn_key_id: u8,
    /// The scheme output.
    pub scheme_output: Vec<u8>,
}

impl Suci {
    /// Builds a SUCI and checks the combinations the specification fixes: the home network identifier must fit the SUPI
    /// type, the null scheme has key identifier 0, 255 is reserved.
    pub fn new(
        supi_type: SupiType,
        home_network: HomeNetwork,
        routing_indicator: RoutingIndicator,
        scheme: Scheme,
        hn_key_id: u8,
        scheme_output: Vec<u8>,
    ) -> Result<Self, Error> {
        match (&home_network, supi_type) {
            (HomeNetwork::Plmn(_), SupiType::Imsi) => {}
            (HomeNetwork::Snpn { nid, .. }, SupiType::Imsi) if is_nid(nid) => {}
            (HomeNetwork::Snpn { .. }, SupiType::Imsi) => {
                return Err(Error::InvalidInput("a NID is 11 hexadecimal digits"));
            }
            (HomeNetwork::Realm(r), t) if t != SupiType::Imsi && !r.is_empty() => {}
            _ => {
                return Err(Error::InvalidInput(
                    "an IMSI needs a PLMN, other SUPI types need a realm",
                ));
            }
        }
        if hn_key_id == 255 {
            return Err(Error::InvalidInput(
                "home network public key identifier 255 is reserved",
            ));
        }
        if scheme == Scheme::Null && hn_key_id != 0 {
            return Err(Error::InvalidInput(
                "the null scheme uses home network public key identifier 0",
            ));
        }
        let suci = Self {
            supi_type,
            home_network,
            routing_indicator,
            scheme,
            hn_key_id,
            scheme_output,
        };
        // the 5GS mobile identity has a 2-octet length (TS 24.501 9.11.3.4)
        if suci.to_mobile_identity().len() > usize::from(u16::MAX) {
            return Err(Error::InvalidInput(
                "the SUCI does not fit a 5GS mobile identity (65535 octets)",
            ));
        }
        Ok(suci)
    }

    /// The same IMSI-based SUCI for a stand-alone non-public network: adds the NID to the home network identifier.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] when the SUCI is not IMSI-based or `nid` is not 11 hexadecimal digits.
    pub fn with_nid(mut self, nid: &str) -> Result<Self, Error> {
        let (HomeNetwork::Plmn(plmn) | HomeNetwork::Snpn { plmn, .. }) = self.home_network else {
            return Err(Error::InvalidInput(
                "a NID goes with an IMSI-based SUCI; a NAI carries it in its realm",
            ));
        };
        if !is_nid(nid) {
            return Err(Error::InvalidInput("a NID is 11 hexadecimal digits"));
        }
        self.home_network = HomeNetwork::Snpn {
            plmn,
            nid: nid.to_owned(),
        };
        Ok(self)
    }

    // ---------------------------------------------------------------- binary: TS 24.501 §9.11.3.4

    /// The contents of the 5GS mobile identity information element (from octet 4: type and SUPI format, …).
    pub fn to_mobile_identity(&self) -> Vec<u8> {
        let mut v = vec![self.supi_type.value() << 4 | 0x01]; // type of identity 001 = SUCI
        match &self.home_network {
            HomeNetwork::Plmn(plmn) | HomeNetwork::Snpn { plmn, .. } => {
                v.extend_from_slice(&plmn.sn_id().0);
                v.extend_from_slice(&self.routing_indicator.encode());
                v.push(self.scheme.id());
                v.push(self.hn_key_id);
                v.extend_from_slice(&self.scheme_output);
            }
            HomeNetwork::Realm(_) => {
                // The SUCI NAI field; a scheme the NAI form cannot express (proprietary) cannot be encoded.
                v.extend_from_slice(self.to_nai().unwrap_or_default().as_bytes());
            }
        }
        v
    }

    /// The whole information element as an LV-E: two octets of length, then the contents (no IEI).
    ///
    /// # Errors
    /// [`Error::InvalidInput`] when the contents are longer than the 2-octet length allows (only possible for a value built from the
    /// public fields: [`Suci::new`] refuses it).
    pub fn to_lv_e(&self) -> Result<Vec<u8>, Error> {
        let c = self.to_mobile_identity();
        let len = u16::try_from(c.len()).map_err(|_| {
            Error::InvalidInput("the SUCI does not fit a 5GS mobile identity (65535 octets)")
        })?;
        let mut v = len.to_be_bytes().to_vec();
        v.extend_from_slice(&c);
        Ok(v)
    }

    /// Parses the contents of a 5GS mobile identity of type SUCI. SUPI format values above 3 are read as IMSI, as TS 24.501
    /// requires; spare bits are ignored.
    pub fn from_mobile_identity(b: &[u8]) -> Result<Self, Error> {
        let (&first, rest) = b
            .split_first()
            .ok_or(Error::Malformed("empty mobile identity"))?;
        if first & 7 != 1 {
            return Err(Error::Malformed("type of identity is not SUCI"));
        }
        let supi_type = SupiType::from_value((first >> 4) & 7).unwrap_or(SupiType::Imsi);
        if supi_type != SupiType::Imsi {
            let text = core::str::from_utf8(rest)
                .map_err(|_| Error::Malformed("SUCI NAI is not UTF-8"))?;
            let mut suci: Self = text.parse()?;
            if suci.supi_type != supi_type {
                // the NAI's own "typeN" field disagrees with the SUPI format octet
                return Err(Error::Malformed("SUPI format and NAI type differ"));
            }
            suci.supi_type = supi_type;
            return Ok(suci);
        }
        if rest.len() < 7 {
            return Err(Error::Malformed("IMSI-based SUCI shorter than 11 octets"));
        }
        let plmn = Plmn::from_sn_id(SnId([rest[0], rest[1], rest[2]]))?;
        let routing_indicator = RoutingIndicator::decode([rest[3], rest[4]])?;
        let scheme = Scheme::from_id(rest[5] & 15)?;
        Ok(Self {
            supi_type,
            home_network: HomeNetwork::Plmn(plmn),
            routing_indicator,
            scheme,
            hn_key_id: rest[6],
            scheme_output: rest[7..].to_vec(),
        })
    }

    /// Parses an LV-E: the length must cover the rest exactly.
    pub fn from_lv_e(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 2 || usize::from(u16::from_be_bytes([b[0], b[1]])) != b.len() - 2 {
            return Err(Error::Malformed("LV-E length does not match"));
        }
        Self::from_mobile_identity(&b[2..])
    }

    // ---------------------------------------------------------------- text

    fn output_text(&self, for_nai: bool) -> Result<String, Error> {
        Ok(match self.scheme {
            Scheme::Null => {
                let plain = if self.supi_type == SupiType::Imsi {
                    unpack_digits(&self.scheme_output)?
                } else {
                    String::from_utf8(self.scheme_output.clone())
                        .map_err(|_| Error::InvalidScheme("username is not UTF-8"))?
                };
                if for_nai {
                    format!("userid{plain}")
                } else {
                    plain
                }
            }
            Scheme::ProfileA | Scheme::ProfileB => {
                let p = self.scheme.profile().expect("ECIES scheme has a profile");
                if !for_nai {
                    hex::encode(&self.scheme_output)
                } else {
                    let parts = ecies::split_output(p, &self.scheme_output)?;
                    format!(
                        "ecckey{}.cip{}.mac{}",
                        hex::encode(parts.ephemeral_public),
                        hex::encode(parts.ciphertext),
                        hex::encode(parts.mac)
                    )
                }
            }
            Scheme::Proprietary(_) if !for_nai => hex::encode(&self.scheme_output),
            Scheme::Proprietary(_) => {
                return Err(Error::UnsupportedScheme(self.scheme.id()));
            }
        })
    }

    /// The SBI text `suci-0-MCC-MNC-RI-SCHEME-KEYID-OUTPUT` (**verify**: TS 23.003/29.503). IMSI-based SUCIs only. The output
    /// is the MSIN digits for the null scheme and lower-case hex otherwise.
    pub fn to_sbi_string(&self) -> Result<String, Error> {
        let plmn = match &self.home_network {
            HomeNetwork::Plmn(plmn) => plmn,
            HomeNetwork::Snpn { .. } => {
                return Err(Error::InvalidInput(
                    "the suci-… text form has no NID; use the NAI form",
                ));
            }
            HomeNetwork::Realm(_) => {
                return Err(Error::InvalidInput(
                    "the suci-… text form is defined for IMSI-based SUCIs; use the NAI form",
                ));
            }
        };
        Ok(format!(
            "suci-0-{}-{}-{}-{}-{}-{}",
            plmn.mcc(),
            plmn.mnc(),
            self.routing_indicator,
            self.scheme.id(),
            self.hn_key_id,
            self.output_text(false)?
        ))
    }

    /// The NAI form of TS 23.003 28.7.3: `type<t>.rid<RI>.schid<id>.hnkey<id>.<output>@<realm>`, and for the null scheme
    /// `type<t>.rid<RI>.schid0.userid<value>@<realm>`.
    pub fn to_nai(&self) -> Result<String, Error> {
        let realm = match &self.home_network {
            HomeNetwork::Plmn(p) => {
                format!("5gc.mnc{}.mcc{}.3gppnetwork.org", p.mnc_padded(), p.mcc())
            }
            HomeNetwork::Snpn { plmn, nid } => format!(
                "5gc.nid{nid}.mnc{}.mcc{}.3gppnetwork.org",
                plmn.mnc_padded(),
                plmn.mcc()
            ),
            HomeNetwork::Realm(r) => r.clone(),
        };
        let hn_key = match self.scheme {
            Scheme::Null => String::new(),
            _ => format!("hnkey{}.", self.hn_key_id),
        };
        Ok(format!(
            "type{}.rid{}.schid{}.{}{}@{}",
            self.supi_type.nai_value(),
            self.routing_indicator,
            self.scheme.id(),
            hn_key,
            self.output_text(true)?,
            realm
        ))
    }

    fn from_sbi(text: &str) -> Result<Self, Error> {
        let parts: Vec<&str> = text.split('-').collect();
        if parts.len() != 8 || parts[0] != "suci" || parts[1] != "0" {
            return Err(Error::Malformed(
                "expected suci-0-MCC-MNC-RI-SCHEME-KEYID-OUTPUT",
            ));
        }
        let plmn = Plmn::new(parts[2], parts[3])?;
        let scheme = Scheme::from_id(num(parts[5], 15)?)?;
        let output = match scheme {
            Scheme::Null => {
                if parts[7].is_empty() || !parts[7].bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::Malformed("null-scheme output must be MSIN digits"));
                }
                pack_digits(parts[7])
            }
            _ => hex::decode(parts[7]).map_err(|_| Error::Malformed("scheme output is not hex"))?,
        };
        Ok(Self {
            supi_type: SupiType::Imsi,
            home_network: HomeNetwork::Plmn(plmn),
            routing_indicator: RoutingIndicator::new(parts[4])?,
            scheme,
            hn_key_id: num(parts[6], 254)?,
            scheme_output: output,
        })
    }

    /// Parses the NAI form. `mnc_len` says how many digits the home network's MNC has (2 or 3) because the realm of an IMSI-based
    /// SUCI carries it padded to three digits; `None` keeps three digits. It has no effect on NAI-based SUPIs.
    pub fn from_nai_with_mnc_len(text: &str, mnc_len: Option<usize>) -> Result<Self, Error> {
        Self::from_nai(text, mnc_len)
    }

    fn from_nai(text: &str, mnc_len: Option<usize>) -> Result<Self, Error> {
        let (user, realm) = text
            .rsplit_once('@')
            .ok_or(Error::Malformed("a SUCI NAI needs @realm"))?;
        // The last part keeps its dots: a username may contain them.
        let mut fields = user.splitn(4, '.');
        let mut labelled = |label: &'static str| -> Result<&str, Error> {
            let f = fields
                .next()
                .ok_or(Error::Malformed("too few NAI fields"))?;
            match f.get(..label.len()) {
                Some(l) if l.eq_ignore_ascii_case(label) => Ok(&f[label.len()..]),
                _ => Err(Error::Malformed("unexpected NAI field")),
            }
        };
        let supi_type = SupiType::from_nai_value(num(labelled("type")?, 3)?)?;
        let routing_indicator = RoutingIndicator::new(labelled("rid")?)?;
        let scheme = Scheme::from_id(num(labelled("schid")?, 15)?)?;
        let rest = fields
            .next()
            .ok_or(Error::Malformed("NAI without scheme output"))?;
        // The null scheme has no home network public key, so its NAI has no `hnkey` field.
        let (hn_key_id, rest) = if scheme == Scheme::Null {
            (0, rest)
        } else {
            let (field, output) = rest
                .split_once('.')
                .ok_or(Error::Malformed("NAI without scheme output"))?;
            match field.get(..5) {
                Some(l) if l.eq_ignore_ascii_case("hnkey") => (num(&field[5..], 254)?, output),
                _ => return Err(Error::Malformed("unexpected NAI field")),
            }
        };
        let home_network = if supi_type == SupiType::Imsi {
            network_of_realm(realm, mnc_len)?
        } else {
            HomeNetwork::Realm(realm.to_owned())
        };
        let scheme_output = match scheme {
            Scheme::Null => {
                let plain = rest
                    .strip_prefix("userid")
                    .ok_or(Error::Malformed("null-scheme output must be userid<value>"))?;
                if supi_type == SupiType::Imsi {
                    if plain.is_empty() || !plain.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Error::Malformed("null-scheme output must be MSIN digits"));
                    }
                    pack_digits(plain)
                } else {
                    plain.as_bytes().to_vec()
                }
            }
            Scheme::ProfileA | Scheme::ProfileB => {
                let p = scheme.profile().expect("ECIES scheme has a profile");
                let mut it = rest.split('.');
                let mut part = |label: &'static str| -> Result<Vec<u8>, Error> {
                    let f = it
                        .next()
                        .ok_or(Error::Malformed("missing ecckey/cip/mac field"))?;
                    let v = f
                        .strip_prefix(label)
                        .ok_or(Error::Malformed("expected ecckey, cip, mac"))?;
                    hex::decode(v).map_err(|_| Error::Malformed("scheme output field is not hex"))
                };
                let (r, c, m) = (part("ecckey")?, part("cip")?, part("mac")?);
                if it.next().is_some() || r.len() != p.ephemeral_len() || m.len() != ecies::MAC_LEN
                {
                    return Err(Error::Malformed(
                        "ecckey/cip/mac lengths do not fit the profile",
                    ));
                }
                [r, c, m].concat()
            }
            Scheme::Proprietary(id) => return Err(Error::UnsupportedScheme(id)),
        };
        Ok(Self {
            supi_type,
            home_network,
            routing_indicator,
            scheme,
            hn_key_id,
            scheme_output,
        })
    }
}

fn num(text: &str, max: u8) -> Result<u8, Error> {
    if text.is_empty() || text.len() > 3 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Malformed("expected a decimal number"));
    }
    text.parse::<u8>()
        .ok()
        .filter(|&n| n <= max)
        .ok_or(Error::Malformed("number out of range"))
}

fn is_nid(nid: &str) -> bool {
    nid.len() == 11 && nid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `5gc.mncNNN.mccNNN.3gppnetwork.org` or, for an SNPN, `5gc.nid<NID>.mncNNN.mccNNN.3gppnetwork.org` (both also without the
/// `5gc.` label) to the home network (TS 23.003 28.2, 28.7.3).
fn network_of_realm(realm: &str, mnc_len: Option<usize>) -> Result<HomeNetwork, Error> {
    let lower = realm.to_ascii_lowercase();
    let body = lower.strip_prefix("5gc.").unwrap_or(&lower);
    let body = body
        .strip_suffix(".3gppnetwork.org")
        .ok_or(Error::Malformed(
            "realm is not of the form mncNNN.mccNNN.3gppnetwork.org",
        ))?;
    let (nid, body) = match body.strip_prefix("nid") {
        Some(rest) => {
            let (nid, body) = rest
                .split_once('.')
                .filter(|(nid, _)| is_nid(nid))
                .ok_or(Error::Malformed("a NID is 11 hexadecimal digits"))?;
            // `lower` has the octet positions of `realm`: take the NID in the case it was written
            let at = lower.find("nid").expect("the label was just found") + 3;
            (Some(&realm[at..at + nid.len()]), body)
        }
        None => (None, body),
    };
    let (mnc, mcc) = body.split_once('.').ok_or(Error::Malformed(
        "realm is not of the form mncNNN.mccNNN.3gppnetwork.org",
    ))?;
    let mnc = mnc
        .strip_prefix("mnc")
        .ok_or(Error::Malformed("realm lacks mncNNN"))?;
    let mcc = mcc
        .strip_prefix("mcc")
        .ok_or(Error::Malformed("realm lacks mccNNN"))?;
    let plmn = match mnc_len {
        None | Some(3) => Plmn::new(mcc, mnc)?,
        Some(2) if mnc.len() == 3 && mnc.starts_with('0') => Plmn::new(mcc, &mnc[1..])?,
        Some(_) => {
            return Err(Error::InvalidInput(
                "a 2-digit MNC needs a realm MNC of the form 0NN; the length must be 2 or 3",
            ));
        }
    };
    Ok(match nid {
        Some(nid) => HomeNetwork::Snpn {
            plmn,
            nid: nid.to_owned(),
        },
        None => HomeNetwork::Plmn(plmn),
    })
}

impl FromStr for Suci {
    type Err = Error;

    /// `suci-0-…` is the SBI text, anything else the NAI form.
    fn from_str(s: &str) -> Result<Self, Error> {
        if s.starts_with("suci-") {
            Self::from_sbi(s)
        } else {
            Self::from_nai(s, None)
        }
    }
}

impl fmt::Display for Suci {
    /// The SBI text for IMSI-based SUCIs, the NAI form otherwise (proprietary schemes print as the SBI-style hex when
    /// possible).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self.home_network {
            HomeNetwork::Plmn(_) => self.to_sbi_string(),
            HomeNetwork::Snpn { .. } | HomeNetwork::Realm(_) => self.to_nai(),
        };
        match s {
            Ok(s) => f.write_str(&s),
            Err(_) => f.write_str("<SUCI not representable as text>"),
        }
    }
}

impl Suci {
    /// The subscriber's clear data and scheme input are not recoverable without the key; this only reports what the SUCI
    /// states about itself, for the tool's `decode`.
    pub fn is_null_scheme(&self) -> bool {
        self.scheme == Scheme::Null
    }

    /// For the null scheme: the subscriber, without any key.
    pub fn null_subscriber(&self) -> Result<Subscriber, Error> {
        if self.scheme != Scheme::Null {
            return Err(Error::UnsupportedScheme(self.scheme.id()));
        }
        Subscriber::from_scheme_input(self.supi_type, &self.home_network, &self.scheme_output)
    }
}
